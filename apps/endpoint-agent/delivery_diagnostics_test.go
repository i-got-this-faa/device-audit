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
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
		{
			name:       "enrollment rejected",
			wantReason: "enrollment_rejected",
			status:     http.StatusConflict,
			changeAck: func(a *contracts.AcknowledgementV1) {
				r := contracts.EnvelopeRejectionEnrollmentConflict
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

func astStringConstants(t *testing.T, path, prefix string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]string{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, prefix) || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquote %s.%s: %v", path, name.Name, err)
				}
				out[name.Name] = val
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s* string constants found in %s", prefix, path)
	}
	return out
}

func TestDeliveryDiagnosticsCoversAllRejectionsAndSurfaces(t *testing.T) {
	reasons := astStringConstants(t, "delivery_diagnostics.go", "deliveryReason")
	knownReasons := map[string]bool{}
	for _, v := range reasons {
		knownReasons[v] = true
	}

	// Every EnvelopeRejection* constant must classify to a specific non-unknown delivery reason.
	rejections := astStringConstants(t, filepath.Join("..", "..", "packages", "contracts", "envelopes_v1.go"), "EnvelopeRejection")
	for name, code := range rejections {
		got, detail := classifyControllerRejection(code)
		if got == deliveryReasonUnknown || !knownReasons[got] || strings.TrimSpace(detail) == "" {
			t.Errorf("classifyControllerRejection(%s=%q) = (%q, %q); want known non-unknown delivery reason", name, code, got, detail)
		}
	}
	if got, _ := classifyControllerRejection(contracts.EnvelopeRejectionStorageUnavailable); got != deliveryReasonControllerUnavail {
		t.Errorf("storage_unavailable classified as %q, want %q", got, deliveryReasonControllerUnavail)
	}

	readFile := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}

	// 1. Windows Setup (packaging/windows/Distribution.ps1)
	ps1 := readFile("packaging/windows/Distribution.ps1")
	psStart := strings.Index(ps1, "function Get-EndpointDeliveryDiagnosis")
	if psStart < 0 {
		t.Fatal("Get-EndpointDeliveryDiagnosis not found in Distribution.ps1")
	}
	psBody := ps1[psStart:]
	if end := strings.Index(psBody, "\n}"); end > 0 {
		psBody = psBody[:end]
	}
	psArm := regexp.MustCompile(`'([a-z0-9_]+)'\s*\{\s*return\s+(?:"([^"]+)"|'([^']+)')\s*\}`)
	psMapped := map[string]string{}
	for _, m := range psArm.FindAllStringSubmatch(psBody, -1) {
		val := m[2]
		if val == "" {
			val = m[3]
		}
		psMapped[m[1]] = strings.TrimSpace(val)
	}

	// 2. Linux onboarding script (apps/web-console/dashboard/src/lib/installer-files.ts)
	ts := readFile("apps/web-console/dashboard/src/lib/installer-files.ts")
	tsStart := strings.Index(ts, "diagnose_delivery()")
	if tsStart < 0 {
		t.Fatal("diagnose_delivery() not found in installer-files.ts")
	}
	tsBody := ts[tsStart:]
	if end := strings.Index(tsBody, "\n}"); end > 0 {
		tsBody = tsBody[:end]
	}
	tsArm := regexp.MustCompile(`([a-z0-9_]+)\)\s*\n?\s*printf '%s\\\\n' "([^"]+)" ;;`)
	tsMapped := map[string]string{}
	for _, m := range tsArm.FindAllStringSubmatch(tsBody, -1) {
		tsMapped[m[1]] = strings.TrimSpace(m[2])
	}

	// 3. Docs troubleshooting table (docs/operations/endpoint-troubleshooting.md)
	doc := readFile("docs/operations/endpoint-troubleshooting.md")
	docStart := strings.Index(doc, "## Delivery failure codes")
	if docStart < 0 {
		t.Fatal("## Delivery failure codes section not found in endpoint-troubleshooting.md")
	}
	docSection := doc[docStart:]
	if next := strings.Index(docSection[3:], "\n## "); next > 0 {
		docSection = docSection[:next+3]
	}
	docRow := regexp.MustCompile("(?m)^\\|\\s*`([a-z0-9_]+)`\\s*\\|([^|]+)\\|([^|]+)\\|")
	docMapped := map[string]string{}
	for _, m := range docRow.FindAllStringSubmatch(docSection, -1) {
		docMapped[m[1]] = strings.TrimSpace(m[3])
	}

	for name, code := range reasons {
		if code == deliveryReasonUnknown {
			if docMapped[code] == "" {
				t.Errorf("endpoint-troubleshooting.md missing fix for %s (%q)", name, code)
			}
			continue
		}
		if psMapped[code] == "" {
			t.Errorf("Distribution.ps1 Get-EndpointDeliveryDiagnosis missing fix for %s (%q)", name, code)
		}
		if tsMapped[code] == "" {
			t.Errorf("installer-files.ts diagnose_delivery missing fix for %s (%q)", name, code)
		}
		if docMapped[code] == "" {
			t.Errorf("docs/operations/endpoint-troubleshooting.md missing Delivery failure codes fix for %s (%q)", name, code)
		}
	}
}
