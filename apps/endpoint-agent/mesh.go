package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// The application tunnel imports the enrolled identity; it never enrolls or
// creates keys. Mesh address secrets use the same protected directory ACLs.
// It returns the verified controller acknowledgement; a rejected one is also an error.
func sendMeshEvidence(ctx context.Context, stateDir, serverKey string, controllerKey ed25519.PublicKey, regionFile string, input io.Reader) (contracts.AcknowledgementV1, error) {
	ack, _, err := sendMeshEvidenceWithCaps(ctx, stateDir, serverKey, controllerKey, regionFile, input)
	return ack, err
}

func sendMeshEvidenceWithCaps(ctx context.Context, stateDir, serverKey string, controllerKey ed25519.PublicKey, regionFile string, input io.Reader) (contracts.AcknowledgementV1, []string, error) {
	s, err := openIdentityStore(stateDir, false)
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, err
	}
	defer s.close()
	if err := s.requireNoDiagnosticJob(); err != nil {
		return contracts.AcknowledgementV1{}, nil, err
	}
	i, receipt, err := s.admitted()
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, err
	}
	var envelope contracts.EvidenceEnvelopeV1
	data, readErr := io.ReadAll(io.LimitReader(input, maxSpoolRecordBytes+1))
	if readErr != nil || len(data) > maxSpoolRecordBytes || json.Unmarshal(data, &envelope) != nil || envelope.VerifySignature(i.signing.Public().(ed25519.PublicKey)) != nil {
		return contracts.AcknowledgementV1{}, nil, errors.New("valid locally signed CT04 evidence required on stdin")
	}
	if envelope.DeploymentID != receipt.DeploymentID || envelope.DeviceID != receipt.DeviceID || envelope.SigningKeyID != receipt.SigningKeyID {
		return contracts.AcknowledgementV1{}, nil, errors.New("evidence does not match stored admission")
	}
	sender, err := newMeshEvidenceSender(s, i, serverKey, regionFile, controllerKey)
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, err
	}
	defer sender.close()
	var observedCaps []string
	sender.onCapabilities = func(caps []string) { observedCaps = caps }
	ack, err := sender.send(ctx, data, envelope)
	return ack, observedCaps, err
}

var (
	errDeliveryRetry   = errors.New("temporary evidence delivery failure")
	errDeliveryBlocked = errors.New("evidence delivery blocked")
	// errAdmissionEnded is a blocked delivery that means the controller has
	// revoked or retired the device. Retirement sets the same admission flag
	// as revocation, so the evidence rejection is revoked_key.
	errAdmissionEnded = fmt.Errorf("%w: server admission ended", errDeliveryBlocked)
)

// The sender owns a single Tailcat session. A failed request drops that
// session so retry can rediscover the peer after a controller restart.
type meshEvidenceSender struct {
	mu             sync.Mutex
	closed         bool
	config         mesh.ClientConfig
	controllerKey  ed25519.PublicKey
	client         mesh.Client
	preflight      bool
	keys           [][]byte
	keyIndex       int
	onCapabilities func([]string)
	// sessionReady, when set, can hold back desktop helper requests.
	sessionReady func() bool
}

func newMeshEvidenceSender(store *identityStore, id *identity, serverKey, regionFile string, controllerKey ed25519.PublicKey) (*meshEvidenceSender, error) {
	cfg, err := admittedMeshConfig(store, id, serverKey, regionFile)
	if err != nil {
		return nil, err
	}
	keys, err := store.meshNetworkKeys(id)
	if err != nil {
		clear(cfg.NetworkPrivateKey)
		return nil, err
	}
	cfg.NetworkPrivateKey = keys[0]
	client, err := mesh.NewClient(cfg)
	if err != nil {
		clear(cfg.NetworkPrivateKey)
		for _, key := range keys {
			clear(key)
		}
		return nil, err
	}
	return &meshEvidenceSender{config: cfg, client: client, controllerKey: controllerKey, preflight: true, keys: keys}, nil
}

func admittedMeshConfig(store *identityStore, id *identity, serverKey, regionFile string) (mesh.ClientConfig, error) {
	address, err := store.read("mesh-address")
	if err != nil {
		return mesh.ClientConfig{}, errors.New("private mesh address unavailable")
	}
	f, err := os.Open(regionFile)
	if err != nil {
		return mesh.ClientConfig{}, errors.New("read self-hosted DERP region")
	}
	defer f.Close()
	regionJSON, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil {
		return mesh.ClientConfig{}, errors.New("read self-hosted DERP region")
	}
	region, err := mesh.DecodeRegion(regionJSON)
	if err != nil {
		return mesh.ClientConfig{}, err
	}
	return mesh.ClientConfig{NetworkPrivateKey: id.network.Bytes(), ServerAddr: string(address), ServerPublicKey: serverKey, DERP: mesh.DERPConfig{Region: region}}, nil
}

func (s *meshEvidenceSender) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
	clear(s.config.NetworkPrivateKey)
	for _, key := range s.keys {
		clear(key)
	}
}

// borrowHTTPClient returns the concurrent HTTP client, or nil without a
// session. Only evidence owns reconnects, key fallback and teardown, and a
// session reset can end a borrowed request.
func (s *meshEvidenceSender) borrowHTTPClient() *http.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.client == nil {
		return nil
	}
	return s.client.HTTPClient()
}

func (s *meshEvidenceSender) send(ctx context.Context, data []byte, envelope contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ack, err := s.sendOnce(ctx, data, envelope)
	if err == nil || s.keyIndex+1 >= len(s.keys) || !meshAdmissionDenied(err) {
		return ack, err
	}
	// A committed network rotation admits the replacement key. The stored key
	// is the fallback while that commit is still absent. A superseded key is
	// not used once the replacement session is admitted.
	s.keyIndex++
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
	clear(s.config.NetworkPrivateKey)
	s.config.NetworkPrivateKey = append([]byte(nil), s.keys[s.keyIndex]...)
	s.preflight = true
	return s.sendOnce(ctx, data, envelope)
}

func meshAdmissionDenied(err error) bool {
	return errors.Is(err, errDeliveryBlocked) && strings.Contains(err.Error(), "HTTP 403")
}

func (s *meshEvidenceSender) sendOnce(ctx context.Context, data []byte, envelope contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
	if err := s.connect(ctx); err != nil {
		return contracts.AcknowledgementV1{}, err
	}
	ack, caps, err := postMeshEvidenceWithCaps(ctx, s.client.HTTPClient(), s.controllerKey, data, envelope)
	if s.onCapabilities != nil && (err == nil || len(caps) > 0 && isTelemetryDowngradeRejection(ack, caps)) {
		s.onCapabilities(caps)
	}
	s.resetOnRetry(err)
	return ack, err
}

func (s *meshEvidenceSender) connect(ctx context.Context) error {
	if s.closed {
		return errDeliveryBlocked
	}
	if s.preflight {
		if err := mesh.CheckRelay(ctx, s.config.DERP, s.config.NetworkPrivateKey); err != nil {
			reason, detail := classifyRelayError(err)
			return withDeliveryReason(reason, detail, fmt.Errorf("%w: %w", errDeliveryRetry, err))
		}
		s.preflight = false
	}
	if s.client == nil {
		client, err := mesh.NewClient(s.config)
		if err != nil {
			return err
		}
		s.client = client
	}
	return nil
}

func (s *meshEvidenceSender) resetOnRetry(err error) {
	if errors.Is(err, errDeliveryRetry) && s.client != nil {
		s.client.Close()
		s.client = nil
		s.preflight = true
	}
}

func postMeshEvidence(ctx context.Context, client *http.Client, key ed25519.PublicKey, data []byte, envelope contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
	ack, _, err := postMeshEvidenceWithCaps(ctx, client, key, data, envelope)
	return ack, err
}

func postMeshEvidenceWithCaps(ctx context.Context, client *http.Client, key ed25519.PublicKey, data []byte, envelope contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, []string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+mesh.ApplicationHost+"/v1/evidence", bytes.NewReader(data))
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, errors.New("create mesh evidence request")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(contracts.AgentVersionHeader, version.Current())
	response, err := client.Do(r)
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
			deliveryReasonControllerUnreach,
			"mesh request to controller failed",
			fmt.Errorf("%w: mesh request failed; commit outcome may be uncertain", errDeliveryRetry),
		)
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 {
		return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
			deliveryReasonControllerUnavail,
			fmt.Sprintf("controller returned HTTP %d", status),
			fmt.Errorf("%w: controller returned HTTP %d", errDeliveryRetry, status),
		)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSpoolAckBytes+1))
	if err != nil {
		return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
			deliveryReasonControllerUnreach,
			"mesh response from controller was interrupted",
			fmt.Errorf("%w: mesh response was interrupted; commit outcome may be uncertain", errDeliveryRetry),
		)
	}
	var ack contracts.AcknowledgementV1
	if parseSpoolAck(body, &ack) != nil || ack.VerifyForEvidence(key, envelope) != nil {
		if status == http.StatusForbidden {
			return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
				deliveryReasonMeshAdmissionDenied,
				"controller denied mesh admission (HTTP 403)",
				fmt.Errorf("%w: mesh admission denied (HTTP 403); check device admission or revocation", errDeliveryBlocked),
			)
		}
		return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
			deliveryReasonAckVerificationFail,
			fmt.Sprintf("missing or invalid controller acknowledgement (HTTP %d)", status),
			fmt.Errorf("%w: missing or invalid controller acknowledgement (HTTP %d)", errDeliveryBlocked, status),
		)
	}
	caps := contracts.ParseCapabilitiesHeader(response.Header.Values(contracts.ControllerCapabilitiesHeader)...)
	if ack.Status != "accepted" {
		base := errDeliveryBlocked
		if ack.RejectionReason != nil && *ack.RejectionReason == contracts.EnvelopeRejectionRevokedKey {
			base = errAdmissionEnded
		}
		reason, detail := classifyControllerRejection(*ack.RejectionReason)
		deliveryErr := withDeliveryReason(
			reason,
			detail,
			fmt.Errorf("%w: controller rejected evidence (%s)", base, *ack.RejectionReason),
		)
		if *ack.RejectionReason == contracts.EnvelopeRejectionInvalidPayload {
			return ack, caps, &telemetryRejection{cause: deliveryErr, capabilities: caps}
		}
		return ack, caps, deliveryErr
	}
	if status != http.StatusOK {
		return contracts.AcknowledgementV1{}, nil, withDeliveryReason(
			deliveryReasonAckVerificationFail,
			fmt.Sprintf("accepted acknowledgement with unexpected HTTP %d", status),
			fmt.Errorf("%w: accepted acknowledgement with unexpected HTTP %d", errDeliveryBlocked, status),
		)
	}
	return ack, caps, nil
}

func loadControllerPublicKey(path string) (ed25519.PublicKey, error) {
	key, err := loadPinnedEd25519Key(path)
	if err != nil {
		return nil, fmt.Errorf("controller %w", err)
	}
	return key, nil
}

// loadPinnedEd25519Key reads a configured Ed25519 trust root in PKIX PEM format.
func loadPinnedEd25519Key(path string) (ed25519.PublicKey, error) {
	const maxKey = 16 << 10
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("key file is unreadable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKey+1))
	if err != nil || len(data) > maxKey {
		return nil, errors.New("key file is unreadable or too large")
	}
	return parsePinnedEd25519Key(data)
}

func parsePinnedEd25519Key(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("key file must be a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("key file must hold an Ed25519 public key")
	}
	return key, nil
}
