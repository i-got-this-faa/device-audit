package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/networking/relay"
	"github.com/i-got-this-faa/device-audit/networking/relay/relaytest"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestDeliveryDiagnosticsHTTPAndControllerRejections(t *testing.T) {
	cases := []struct {
		name         string
		wantReason   string
		retryable    bool
		status       int
		transportErr error
		readErr      bool
		rawBody      []byte
		changeAck    func(*contracts.AcknowledgementV1)
		badSig       bool
	}{
		{
			name:         "controller unreachable on transport dial error",
			wantReason:   "controller_unreachable",
			retryable:    true,
			transportErr: errors.New("dial tcp: i/o timeout"),
		},
		{
			name:       "controller unreachable on interrupted response body",
			wantReason: "controller_unreachable",
			retryable:  true,
			status:     http.StatusOK,
			readErr:    true,
		},
		{
			name:       "controller unavailable HTTP 503",
			wantReason: "controller_unavailable",
			retryable:  true,
			status:     http.StatusServiceUnavailable,
		},
		{
			name:       "controller unavailable HTTP 429",
			wantReason: "controller_unavailable",
			retryable:  true,
			status:     http.StatusTooManyRequests,
		},
		{
			name:       "controller unavailable HTTP 408",
			wantReason: "controller_unavailable",
			retryable:  true,
			status:     http.StatusRequestTimeout,
		},
		{
			name:       "mesh admission denied HTTP 403",
			wantReason: "mesh_admission_denied",
			status:     http.StatusForbidden,
			rawBody:    []byte("forbidden"),
		},
		{
			name:       "ack verification failed on bad signature",
			wantReason: "ack_verification_failed",
			status:     http.StatusOK,
			badSig:     true,
		},
		{
			name:       "ack verification failed on non-JSON body",
			wantReason: "ack_verification_failed",
			status:     http.StatusBadRequest,
			rawBody:    []byte("not json"),
		},
		{
			name:       "ack verification failed on accepted with non-200 status",
			wantReason: "ack_verification_failed",
			status:     http.StatusCreated,
		},
		{
			name:       "clock skew expired",
			wantReason: "clock_skew_or_expired",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionExpired
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "clock skew future timestamp",
			wantReason: "clock_skew_or_expired",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionFutureTimestamp
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "signature rejected invalid signature",
			wantReason: "signature_rejected",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionInvalidSignature
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "signature rejected payload digest mismatch",
			wantReason: "signature_rejected",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionPayloadDigestMismatch
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "signature rejected key mismatch",
			wantReason: "signature_rejected",
			status:     http.StatusForbidden,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionKeyMismatch
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "device revoked",
			wantReason: "device_revoked",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionRevokedKey
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
		{
			name:       "sequence replay",
			wantReason: "sequence_replay",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionReplay
				a.Status, a.RejectionReason = "rejected", &r
			},
		},
		{
			name:       "invalid payload",
			wantReason: "invalid_payload",
			status:     http.StatusBadRequest,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionInvalidPayload
				a.Status, a.RejectionReason, a.LastSequence = "rejected", &r, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spool, envelopes, _ := newDrainTestSpool(t)
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			body := tc.rawBody
			if body == nil && tc.transportErr == nil && !tc.readErr {
				ack := spoolTestAck(t, priv, envelopes[0])
				if tc.changeAck != nil {
					tc.changeAck(&ack)
					msg, err := ack.SigningBytes()
					if err != nil {
						t.Fatal(err)
					}
					ack.Signature = hex.EncodeToString(ed25519.Sign(priv, msg))
				}
				if tc.badSig {
					ack.Signature = strings.Repeat("0", 128)
				}
				body, _ = json.Marshal(ack)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var mu sync.Mutex
			var lines []string
			logf := func(format string, args ...any) {
				line := fmt.Sprintf(format, args...)
				mu.Lock()
				lines = append(lines, line)
				mu.Unlock()
				if tc.retryable && strings.Contains(line, "retained, retry in") {
					cancel()
				}
			}

			client := &http.Client{Transport: drainTestTransport(func(req *http.Request) (*http.Response, error) {
				if tc.transportErr != nil {
					return nil, tc.transportErr
				}
				if tc.readErr {
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}

			err = drainEvidence(ctx, spool, pub, func(ctx context.Context, data []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
				return postMeshEvidence(ctx, client, pub, data, e)
			}, nil, logf)
			if tc.retryable && err != nil {
				t.Fatalf("retryable case returned unexpected error: %v", err)
			}
			if !tc.retryable && err == nil {
				t.Fatal("blocked case unexpectedly succeeded")
			}

			wantPrefix := "delivery failed reason=" + tc.wantReason + ":"
			matched := false
			for _, line := range lines {
				if strings.HasPrefix(line, wantPrefix) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("missing log line with prefix %q; got logs:\n%s", wantPrefix, strings.Join(lines, "\n"))
			}
		})
	}
}

func TestDeliveryDiagnosticsRelayPreflightFailures(t *testing.T) {
	dir := t.TempDir()
	ca := relaytest.NewCA(t, dir)
	certFile, keyFile := ca.Valid(t, dir, relaytest.Hostname)
	nodeKeyPath := filepath.Join(dir, "relay.key")
	admissionPath := filepath.Join(dir, "admission.json")
	if err := relay.InitializeNodeKey(nodeKeyPath); err != nil {
		t.Fatal(err)
	}
	admittedNode := key.NewNode()
	unadmittedNode := key.NewNode()
	relaytest.WriteAdmission(t, admissionPath, admittedNode.Public().UntypedHexString())

	r, err := relay.New(relay.Config{
		Hostname:      relaytest.Hostname,
		CertFile:      certFile,
		KeyFile:       keyFile,
		NodeKeyFile:   nodeKeyPath,
		AdmissionFile: admissionPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	done := make(chan error, 1)
	go func() { done <- r.Serve(ln) }()
	t.Cleanup(func() {
		r.Close()
		<-done
	})

	// Compute the real leaf cert SHA-256 so the admission-denied case passes TLS.
	cert, err := relay.LoadCertificate(certFile, keyFile, relaytest.Hostname, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	goodPin := fmt.Sprintf("sha256-raw:%02x", sha256.Sum256(cert.Certificate[0]))
	badPin := "sha256-raw:" + strings.Repeat("00", 32)

	// Allocate and immediately close a loopback port for relay_unreachable.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()

	// Ensure private network key bytes never appear in logged diagnostics.
	unadmittedRaw := unadmittedNode.Raw32()
	unadmittedHex := hex.EncodeToString(unadmittedRaw[:])
	admittedRaw := admittedNode.Raw32()
	admittedHex := hex.EncodeToString(admittedRaw[:])

	cases := []struct {
		name       string
		region     *tailcfg.DERPRegion
		privKey    []byte
		secretHex  string
		wantReason string
	}{
		{
			name:       "relay certificate pin mismatch",
			region:     relay.Region(900, relaytest.Hostname, "127.0.0.1", port, badPin),
			privKey:    admittedRaw[:],
			secretHex:  admittedHex,
			wantReason: "relay_cert_pin_mismatch",
		},
		{
			name:       "relay TLS untrusted CA",
			region:     relay.Region(900, relaytest.Hostname, "127.0.0.1", port, ""),
			privKey:    admittedRaw[:],
			secretHex:  admittedHex,
			wantReason: "relay_tls_failed",
		},
		{
			name:       "relay port unreachable",
			region:     relay.Region(900, relaytest.Hostname, "127.0.0.1", closedPort, goodPin),
			privKey:    admittedRaw[:],
			secretHex:  admittedHex,
			wantReason: "relay_unreachable",
		},
		{
			name:       "relay admission denied for unadmitted network key",
			region:     relay.Region(900, relaytest.Hostname, "127.0.0.1", port, goodPin),
			privKey:    unadmittedRaw[:],
			secretHex:  unadmittedHex,
			wantReason: "relay_admission_denied",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spool, _, _ := newDrainTestSpool(t)
			sender := &meshEvidenceSender{
				config: mesh.ClientConfig{
					NetworkPrivateKey: append([]byte(nil), tc.privKey...),
					DERP:              mesh.DERPConfig{Region: tc.region},
				},
				preflight: true,
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var lines []string
			logf := func(format string, args ...any) {
				line := fmt.Sprintf(format, args...)
				lines = append(lines, line)
				if strings.Contains(line, "retained, retry in") {
					cancel()
				}
			}

			err := drainEvidence(ctx, spool, nil, func(ctx context.Context, _ []byte, _ contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
				return contracts.AcknowledgementV1{}, sender.connect(ctx)
			}, nil, logf)
			if err != nil {
				t.Fatalf("drainEvidence returned unexpected error: %v", err)
			}

			wantPrefix := "delivery failed reason=" + tc.wantReason + ":"
			matched := false
			for _, line := range lines {
				if strings.Contains(line, tc.secretHex) {
					t.Fatalf("delivery log leaked private key material: %s", line)
				}
				if strings.HasPrefix(line, wantPrefix) {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("missing log line with prefix %q; got logs:\n%s", wantPrefix, strings.Join(lines, "\n"))
			}
		})
	}
}

func TestDeliveryDiagnosticsDiagnosticLoopLogsReason(t *testing.T) {
	spool, envelopes, _ := newDrainTestSpool(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ack := spoolTestAck(t, priv, envelopes[0])
	reason := contracts.EnvelopeRejectionExpired
	ack.Status, ack.RejectionReason, ack.LastSequence = "rejected", &reason, nil
	msg, err := ack.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	ack.Signature = hex.EncodeToString(ed25519.Sign(priv, msg))
	body, _ := json.Marshal(ack)

	client := &http.Client{Transport: drainTestTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	d := &diagnosticDelivery{
		store:    store,
		identity: id,
		receipt:  receipt,
		nextPoll: time.Now().Add(time.Hour),
	}

	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	err = d.run(t.Context(), spool, pub, func(ctx context.Context, data []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
		return postMeshEvidence(ctx, client, pub, data, e)
	}, nil, logf)
	if !errors.Is(err, errDeliveryBlocked) {
		t.Fatalf("expected errDeliveryBlocked, got %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "delivery failed reason=clock_skew_or_expired:") {
		t.Fatalf("diagnosticDelivery.run did not emit reason line; got:\n%s", strings.Join(lines, "\n"))
	}
	_ = os.DevNull
}
