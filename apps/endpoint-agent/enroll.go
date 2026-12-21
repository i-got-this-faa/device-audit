package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
	"golang.org/x/crypto/nacl/box"
)

// detectHardware reads the maker, model, firmware year and chassis class that
// enrollment reports. Tests replace it; nil means nothing usable was found.
var detectHardware = telemetry.HardwareProfile

func enrollmentClient(origin, caFile string) (*http.Client, string, error) {
	var pem []byte
	if caFile != "" {
		var err error
		if pem, err = os.ReadFile(caFile); err != nil {
			return nil, "", errors.New("cannot read enrollment CA. Grant the endpoint read access to the CA file")
		}
		// An empty file must not fall back to the system roots.
		if len(pem) == 0 {
			return nil, "", errors.New("invalid enrollment CA. Supply a PEM certificate from the controller administrator")
		}
	}
	return enrollmentClientPEM(origin, pem)
}

// enrollmentClientPEM builds the TLS 1.3 client for one origin. A non-empty
// caPEM replaces the system roots.
func enrollmentClientPEM(origin string, caPEM []byte) (*http.Client, string, error) {
	var pool *x509.CertPool
	if len(caPEM) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, "", errors.New("invalid enrollment CA. Supply a PEM certificate from the controller administrator")
		}
	}
	return enrollmentClientWithPool(origin, pool)
}

func enrollmentClientWithPool(origin string, roots *x509.CertPool) (*http.Client, string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, "", errors.New("invalid enrollment origin. Configure an HTTPS hostname and optional port without a path or credentials")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: config}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, "https://" + u.Host, nil
}

func readBootstrap(r io.Reader) (contracts.BootstrapTokenV1, error) {
	var token contracts.BootstrapTokenV1
	data, err := io.ReadAll(io.LimitReader(r, 16385))
	if err != nil || len(data) > 16384 {
		return token, errors.New("cannot read bootstrap credential. Provide the complete token file")
	}
	defer clear(data)
	if json.Unmarshal(data, &token) != nil || token.Validate() != nil {
		return token, errors.New("invalid bootstrap credential. Supply the original token JSON from the console")
	}
	expires, _ := time.Parse(time.RFC3339, token.ExpiresAt)
	if !expires.After(time.Now()) {
		return token, errors.New("bootstrap credential expired. Request a fresh token for this device in the console")
	}
	return token, nil
}

// A contract-valid receipt can contain a complete 16 KiB relay region plus
// the other delivery fields. Bound the wire object, not just the region.
const maxMeshEnrollmentResponseBytes = 64 << 10

func postEnrollment(ctx context.Context, client *http.Client, endpoint, token string, status int, input, output interface{ Validate() error }) (http.Header, error) {
	limit := int64(16 << 10)
	if _, ok := output.(*contracts.EnrollmentAcceptedV1); ok {
		limit = maxMeshEnrollmentResponseBytes
	}
	got, body, headers, err := enrollmentHTTP(ctx, client, endpoint, token, input, limit)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	if got != status || json.Unmarshal(body, output) != nil || output.Validate() != nil {
		return nil, errors.New("invalid enrollment response, admission uncertain. Retry with the same identity")
	}
	return headers.Clone(), nil
}

func enroll(ctx context.Context, s *identityStore, client *http.Client, origin string, token contracts.BootstrapTokenV1) (contracts.EnrollmentAcceptedV1, error) {
	accepted, _, err := enrollWithCapabilities(ctx, s, client, origin, token)
	return accepted, err
}

func enrollWithCapabilities(ctx context.Context, s *identityStore, client *http.Client, origin string, token contracts.BootstrapTokenV1) (contracts.EnrollmentAcceptedV1, []string, error) {
	i, err := s.pendingIdentity()
	if err != nil {
		return contracts.EnrollmentAcceptedV1{}, nil, err
	}
	accepted, headers, err := enrollIdentityWithHeaders(ctx, s, i, client, origin, token, false)
	return accepted, contracts.ParseCapabilitiesHeader(headers.Values(contracts.ControllerCapabilitiesHeader)...), err
}

// pendingIdentity loads the identity to enroll, creating keys on first use.
// Keys without a pinned scope mean an interrupted first provisioning.
func (s *identityStore) pendingIdentity() (*identity, error) {
	_, keyErr := s.root.Lstat(keyFile)
	_, scopeErr := s.root.Lstat("scope.json")
	if (keyErr == nil) != (scopeErr == nil) {
		return nil, errors.New("incomplete identity provisioning. Restore the matching keys and scope from the protected state backup")
	}
	if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
		return nil, errors.New("cannot inspect identity keys. Restore read access to the identity directory")
	}
	if scopeErr != nil && !errors.Is(scopeErr, os.ErrNotExist) {
		return nil, errors.New("cannot inspect identity scope. Restore read access to the identity directory")
	}
	i, err := s.load(true)
	if err != nil {
		return nil, errors.New("identity keys unavailable. Verify the protected identity directory and service account")
	}
	return i, nil
}

// pinScope binds pending keys to one deployment and device before any proof
// is sent. The file is immutable: a later call must name the same scope.
func (s *identityStore) pinScope(start contracts.EnrollmentStartV1) error {
	scope, _ := json.Marshal(start)
	if existing, err := s.read("scope.json"); errors.Is(err, os.ErrNotExist) {
		if err := s.write("scope.json", scope); err != nil {
			return errors.New("cannot pin identity scope. Restore write access to the identity directory")
		}
		return nil
	} else if err != nil || !bytes.Equal(existing, scope) {
		return errors.New("pending identity has another scope or damaged state. Restore the original deployment and device prefix")
	}
	return nil
}

func enrollIdentity(ctx context.Context, s *identityStore, i *identity, client *http.Client, origin string, token contracts.BootstrapTokenV1) (contracts.EnrollmentAcceptedV1, error) {
	accepted, _, err := enrollIdentityWithHeaders(ctx, s, i, client, origin, token, false)
	return accepted, err
}

const admissionPendingFile = "admission.pending"

func enrollIdentityWithHeaders(ctx context.Context, s *identityStore, i *identity, client *http.Client, origin string, token contracts.BootstrapTokenV1, installer bool) (contracts.EnrollmentAcceptedV1, http.Header, error) {
	var accepted contracts.EnrollmentAcceptedV1
	start := i.start(token.DeploymentID, token.DeviceID)
	if err := start.Validate(); err != nil {
		return accepted, nil, errors.New("invalid enrollment scope. Supply the credential for the retained device")
	}
	if receipt, err := s.receipt(i, token.DeploymentID, token.DeviceID); err == nil {
		return receipt, nil, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return accepted, nil, errors.New("invalid stored receipt. Restore the matching admission state from backup")
	}
	if err := s.pinScope(start); err != nil {
		return accepted, nil, err
	}
	var challenge contracts.EnrollmentChallengeV1
	if _, err := postEnrollment(ctx, client, origin+"/v1/enrollment/challenges", token.Token, http.StatusOK, start, &challenge); err != nil {
		return accepted, nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	admission, err := i.admission(start, challenge, token.ExpiresAt, now, detectHardware(now))
	if err != nil {
		return accepted, nil, err
	}
	// Setup may purge unadmitted keys on rollback. Persist the uncertainty
	// before the first request that can commit, including across retries.
	if installer {
		_, err := s.read(admissionPendingFile)
		if errors.Is(err, os.ErrNotExist) {
			err = s.write(admissionPendingFile, []byte("pending"))
		}
		if err != nil {
			return accepted, nil, errors.New("cannot mark admission pending. Restore write access to the identity directory and rerun Setup")
		}
	}
	headers, err := postEnrollment(ctx, client, origin+"/v1/enrollment", token.Token, http.StatusCreated, admission, &accepted)
	if err != nil {
		return accepted, nil, err
	}
	saved, err := s.saveAcceptance(start, accepted)
	if err != nil {
		return saved, nil, err
	}
	return saved, headers, nil
}

func (s *identityStore) saveAcceptance(start contracts.EnrollmentStartV1, accepted contracts.EnrollmentAcceptedV1) (contracts.EnrollmentAcceptedV1, error) {
	if err := verifyAcceptance(accepted, start); err != nil {
		return contracts.EnrollmentAcceptedV1{}, errors.New("admission receipt does not match the retained identity. Reconcile both keys with the controller administrator")
	}
	if accepted.MeshDelivery != nil {
		if err := s.saveMeshDelivery(*accepted.MeshDelivery); err != nil {
			return contracts.EnrollmentAcceptedV1{}, err
		}
		// Never persist or print the mesh PSK in the public receipt.
		accepted.MeshDelivery = nil
	}
	// Sequence state precedes the receipt: an admitted identity can never
	// sign evidence from a silently reset high-water mark.
	if err := s.initSequence(accepted); err != nil {
		return accepted, errors.New("admission committed but sequence state was not saved. Reconcile the retained sequence with the operator")
	}
	data, _ := json.Marshal(accepted)
	if err := s.write(receiptFile, data); err != nil {
		return accepted, errors.New("admission committed but the receipt was not saved. Restore write access to the identity directory")
	}
	_ = s.root.Remove(admissionPendingFile) // The durable receipt now protects rollback.
	return accepted, nil
}

const (
	provisionedMeshKeyFile    = "controller-mesh.pub"
	provisionedAckKeyFile     = "controller-ack.pub"
	provisionedDERPRegionFile = "derp-region.json"
)

// saveMeshDelivery writes each delivery file that is absent. A file that
// already holds the same bytes is kept, so an interrupted save can resume; one
// that holds other bytes is an error, never silently replaced.
func (s *identityStore) saveMeshDelivery(cfg contracts.MeshDeliveryConfigV1) error {
	files := []struct {
		name string
		data []byte
	}{
		{"mesh-address", []byte(cfg.MeshAddress + "\n")},
		{provisionedMeshKeyFile, []byte(cfg.MeshServerKey + "\n")},
		{provisionedAckKeyFile, []byte(cfg.ControllerAckKeyPEM)},
		{provisionedDERPRegionFile, append(bytes.TrimSpace(cfg.DERPRegion), '\n')},
	}
	for _, f := range files {
		limit := int64(16 << 10)
		if f.name == provisionedDERPRegionFile {
			// The normalized file includes one trailing newline after the region.
			limit++
		}
		existing, err := s.readBounded(f.name, limit)
		if err == nil && len(existing) != 0 {
			if !bytes.Equal(existing, f.data) {
				return fmt.Errorf("%s differs from the controller's mesh delivery. Verify the existing file with the controller administrator", f.name)
			}
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot read %s. Restore read access to the protected delivery files", f.name)
		}
		// Leave either the old file or the full replacement visible. Empty
		// files may be left by the former non-atomic writer.
		if err := s.replace(f.name, f.name+".provisioning", f.data); err != nil {
			return fmt.Errorf("cannot save %s. Restore write access to the identity directory", f.name)
		}
	}
	return nil
}

// admission signs the enrollment proof and, when present, the detected
// hardware profile, so the controller records it as endpoint-reported.
func (i *identity) admission(start contracts.EnrollmentStartV1, challenge contracts.EnrollmentChallengeV1, tokenExpiry string, now time.Time, hardware *contracts.HardwareProfileV1) (contracts.EnrollmentAdmissionV1, error) {
	var result contracts.EnrollmentAdmissionV1
	id, _ := contracts.SigningKeyIDV1(i.signing.Public().(ed25519.PublicKey))
	expires, _ := time.Parse(time.RFC3339, challenge.ExpiresAt)
	tokenExpires, _ := time.Parse(time.RFC3339, tokenExpiry)
	if challenge.Validate() != nil || challenge.DeploymentID != start.DeploymentID || challenge.DeviceID != start.DeviceID || challenge.SigningKeyID != id || challenge.NetworkPublicKey != start.NetworkPublicKey || !expires.After(now) || expires.After(tokenExpires) || expires.After(now.Add(contracts.EnrollmentMaxLifetimeV1)) {
		return result, errors.New("challenge does not match identity, scope or expiry. Retry with the original controller and retained keys")
	}
	sealed, _ := base64.StdEncoding.DecodeString(challenge.NetworkChallenge)
	public := [32]byte(i.network.PublicKey().Bytes())
	private := [32]byte(i.network.Bytes())
	defer clear(private[:])
	proof, ok := box.OpenAnonymous(nil, sealed, &public, &private)
	if !ok || len(proof) != 32 {
		return result, errors.New("network possession challenge failed. Restore the matching network key")
	}
	defer clear(proof)
	inner := contracts.EnrollmentEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EnrollmentV1Version, DeploymentID: start.DeploymentID, DeviceID: start.DeviceID, SigningKeyID: id, Sequence: contracts.EnrollmentSequenceV1, IssuedAt: now.Format(time.RFC3339), ExpiresAt: challenge.ExpiresAt}, PublicKey: start.PublicKey, ChallengeID: challenge.ChallengeID}
	message, err := inner.SigningBytes()
	if err != nil {
		return result, errors.New("cannot build enrollment proof. Verify the deployment and device ID with the operator")
	}
	inner.Signature = hex.EncodeToString(ed25519.Sign(i.signing, message))
	result = contracts.EnrollmentAdmissionV1{SchemaVersion: contracts.EnrollmentAdmissionV1Version, Enrollment: inner, NetworkPublicKey: start.NetworkPublicKey, NetworkProof: hex.EncodeToString(proof), Hardware: hardware}
	message, err = result.SigningBytes()
	if err != nil {
		return result, errors.New("cannot build network admission proof. Verify the network key with the operator")
	}
	result.Signature = hex.EncodeToString(ed25519.Sign(i.signing, message))
	return result, nil
}
