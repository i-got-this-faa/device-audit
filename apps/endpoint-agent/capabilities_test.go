package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

func writeServerCertPEM(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServicePipelineComponentPartNumberCompatibilityGate(t *testing.T) {
	components := []contracts.ComponentV2{
		{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", Model: "ddr4 16384 mib 3200 mts", PartNumber: "CT16G4SFRA32A.M8FR"},
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung", PartNumber: "MZVL2512HCJQ-00B00"},
		{ID: "battery:0", Type: "battery", Manufacturer: "hp", Model: "wk04070xl"},
	}

	runOnce := func(t *testing.T, discoveryHeader string, plantStaleDiskCap bool) contracts.TelemetryV2 {
		t.Helper()
		s, stateDir, i, receipt := admittedStore(t)
		if plantStaleDiskCap {
			// Simulate a stale capabilities file left on disk from before a
			// controller downgrade: startup must NOT trust it.
			stale := []byte(`{"schema_version":"device-audit.controller-capabilities.v1","capabilities":["component_part_number"]}`)
			if err := s.replace(controllerCapabilitiesFile, controllerCapabilitiesTempFile, stale); err != nil {
				t.Fatal(err)
			}
		}
		s.close()

		discServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/enrollment/discovery" {
				http.NotFound(w, r)
				return
			}
			if discoveryHeader != "" {
				w.Header().Set(contracts.ControllerCapabilitiesHeader, discoveryHeader)
			}
			_ = json.NewEncoder(w).Encode(contracts.EnrollmentDiscoveryV1{
				SchemaVersion:    contracts.EnrollmentDiscoveryV1Version,
				DeploymentSHA256: contracts.DeploymentDigestV1(receipt.DeploymentID),
			})
		}))
		defer discServer.Close()
		caFile := writeServerCertPEM(t, discServer)

		cfg := testServiceConfig(t, stateDir)
		cfg.Enrollment = &serviceEnrollment{
			Origin:        discServer.URL,
			CAFile:        &caFile,
			BootstrapFile: filepath.Join(t.TempDir(), "unused-bootstrap.json"),
		}
		var broken atomic.Bool
		ctx, cancel := context.WithCancel(context.Background())
		reader := &telemetry.ComponentReader{
			Read: func(context.Context) ([]contracts.ComponentV2, error) {
				return components, nil
			},
			Interval: time.Minute,
		}
		done := make(chan error, 1)
		go func() {
			done <- runServicePipelineWithComponents(ctx, cfg, cpuSource(&broken, false), nil, nil, reader, telemetry.ErrorCollector{}, func(string, ...any) {}, executeInferenceWorker)
		}()
		waitFor(t, "first spooled sample", 10*time.Second, func() bool {
			files, _ := filepath.Glob(filepath.Join(cfg.EvidenceDir, "spool-*.json"))
			return len(files) >= 1
		})
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("service pipeline failed: %v", err)
		}
		envelopes := readEnvelopes(t, i, receipt, cfg.EvidenceDir)
		if len(envelopes) == 0 {
			t.Fatal("expected at least one spooled envelope")
		}
		raw, err := base64.StdEncoding.DecodeString(envelopes[0].PayloadBase64)
		if err != nil {
			t.Fatal(err)
		}
		var payload contracts.TelemetryV2
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}

	// Downgraded controller omits header on discovery: even with a stale disk
	// capabilities file present, startup drops the capability before signing.
	withoutCap := runOnce(t, "", true)
	if len(withoutCap.Inventory.Components) != 0 {
		t.Fatalf("without capability emitted %d components, want 0: %+v", len(withoutCap.Inventory.Components), withoutCap.Inventory.Components)
	}
	wireWithout, _ := json.Marshal(withoutCap)
	if strings.Contains(string(wireWithout), "part_number") {
		t.Fatalf("without capability leaked part_number: %s", wireWithout)
	}

	// Controller advertising only installer_token_request_v2 must NOT enable
	// component_part_number emission.
	installerOnly := runOnce(t, contracts.CapabilityInstallerTokenRequestV2, false)
	if len(installerOnly.Inventory.Components) != 0 {
		t.Fatalf("installer-only capability emitted %d components, want 0: %+v", len(installerOnly.Inventory.Components), installerOnly.Inventory.Components)
	}

	// Upgraded controller advertises component_part_number on TLS-verified discovery.
	withCap := runOnce(t, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...), false)
	if len(withCap.Inventory.Components) != 3 {
		t.Fatalf("with capability emitted %d components, want 3: %+v", len(withCap.Inventory.Components), withCap.Inventory.Components)
	}
	if withCap.Inventory.Components[0].PartNumber != "CT16G4SFRA32A.M8FR" ||
		withCap.Inventory.Components[1].PartNumber != "MZVL2512HCJQ-00B00" ||
		withCap.Inventory.Components[2].PartNumber != "" {
		t.Fatalf("unexpected emitted components: %+v", withCap.Inventory.Components)
	}
}

func TestMeshEvidenceAndDiscoveryCapabilityLearning(t *testing.T) {
	// 1. Discovery header extraction.
	discServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/enrollment/discovery" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...))
		_ = json.NewEncoder(w).Encode(contracts.EnrollmentDiscoveryV1{
			SchemaVersion:    contracts.EnrollmentDiscoveryV1Version,
			DeploymentSHA256: contracts.DeploymentDigestV1("deployment:test"),
		})
	}))
	defer discServer.Close()

	caps, err := probeControllerWithCapabilities(context.Background(), discServer.Client(), discServer.URL, "deployment:test", false)
	if err != nil {
		t.Fatalf("probeControllerWithCapabilities: %v", err)
	}
	if !slices.Equal(caps, contracts.ControllerCapabilities()) {
		t.Fatalf("discovered caps = %v, want %v", caps, contracts.ControllerCapabilities())
	}

	// 2. Mesh evidence ack header only trusted when signature verifies.
	_, controllerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	controllerPub := controllerKey.Public().(ed25519.PublicKey)
	controllerKeyID, _ := contracts.SigningKeyIDV1(controllerPub)

	s, _, _, receipt := admittedStore(t)
	defer s.close()
	payload := []byte(`{"schema_version":"device-audit.telemetry.v2","device_id":"` + receipt.DeviceID + `","collected_at":"2026-12-14T12:00:00Z","source":"endpoint","metrics":{"memory_percent":{"value":40,"unit":"percent"}},"inventory":{"components":[]},"log_references":[]}`)
	env, err := s.signEvidence(payload, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	envBytes, _ := json.Marshal(env)
	signingBytes, _ := env.SigningBytes()
	reqDigest, _ := contracts.EnvelopeRequestSHA256V1(signingBytes, env.Signature)

	var advertiseHeader atomic.Bool
	advertiseHeader.Store(true)
	var badSig atomic.Bool
	evidenceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seq := env.Sequence
		ack := contracts.AcknowledgementV1{
			SchemaVersion:        contracts.AcknowledgementV1Version,
			DeploymentID:         env.DeploymentID,
			DeviceID:             env.DeviceID,
			ControllerKeyID:      controllerKeyID,
			RequestSchemaVersion: env.SchemaVersion,
			RequestKeyID:         env.SigningKeyID,
			RequestSequence:      env.Sequence,
			RequestSHA256:        reqDigest,
			ReceivedAt:           "2026-12-14T12:00:01Z",
			Status:               "accepted",
			LastSequence:         &seq,
		}
		msg, _ := ack.SigningBytes()
		if badSig.Load() {
			ack.Signature = strings.Repeat("00", ed25519.SignatureSize)
		} else {
			ack.Signature = hex.EncodeToString(ed25519.Sign(controllerKey, msg))
		}
		if advertiseHeader.Load() {
			w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.CapabilityComponentPartNumber)
		}
		if got := r.Header.Get(contracts.AgentVersionHeader); !version.Valid(got) {
			t.Errorf("agent version header=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ack)
	}))
	defer evidenceServer.Close()

	// Route mesh.ApplicationHost to the local test server.
	client := evidenceServer.Client()
	origTransport := client.Transport
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		clone := req.Clone(req.Context())
		clone.URL.Scheme = "http"
		clone.URL.Host = strings.TrimPrefix(evidenceServer.URL, "http://")
		return origTransport.RoundTrip(clone)
	})

	// Bad signature must fail and return no capabilities.
	badSig.Store(true)
	if _, gotCaps, err := postMeshEvidenceWithCaps(context.Background(), client, controllerPub, envBytes, env); err == nil || len(gotCaps) != 0 {
		t.Fatalf("bad signature returned caps=%v err=%v", gotCaps, err)
	}

	// Valid signature with header learns component_part_number.
	badSig.Store(false)
	_, gotCaps, err := postMeshEvidenceWithCaps(context.Background(), client, controllerPub, envBytes, env)
	if err != nil {
		t.Fatalf("postMeshEvidenceWithCaps: %v", err)
	}
	if len(gotCaps) != 1 || gotCaps[0] != contracts.CapabilityComponentPartNumber {
		t.Fatalf("gotCaps = %v", gotCaps)
	}

	// Verify retention purge still classifies any legacy controller-capabilities.json cleanly.
	if kind, ok := identityClass(controllerCapabilitiesFile); !ok || kind != classKeys {
		t.Fatalf("identityClass(%s) = (%q, %v), want (%q, true)", controllerCapabilitiesFile, kind, ok, classKeys)
	}

	// Absence of header on a verified response returns empty capabilities (drops capability).
	advertiseHeader.Store(false)
	_, emptyCaps, err := postMeshEvidenceWithCaps(context.Background(), client, controllerPub, envBytes, env)
	if err != nil {
		t.Fatalf("postMeshEvidenceWithCaps without header: %v", err)
	}
	if len(emptyCaps) != 0 {
		t.Fatalf("expected empty caps when header is absent, got %v", emptyCaps)
	}
}

func TestControllerDowngradeRecoversQueuedSpoolAndDisablesCapability(t *testing.T) {
	testQueuedDowngrade(t, false)
}

func TestStartupDowngradePreservesQueuedPartsWithoutRejectionHeader(t *testing.T) {
	testQueuedDowngrade(t, true)
}

func testQueuedDowngrade(t *testing.T, supportsParts bool) {
	_, controllerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	controllerPub := controllerKey.Public().(ed25519.PublicKey)
	controllerKeyID, _ := contracts.SigningKeyIDV1(controllerPub)

	s, stateDir, id, receipt := admittedStore(t)
	defer s.close()
	cfg := testServiceConfig(t, stateDir)
	spool, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, id.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.close()

	baseNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	makePayload := func(collectedAt time.Time, mem float64, withPartNumber bool) []byte {
		comps := []contracts.ComponentV2{}
		if withPartNumber {
			comps = []contracts.ComponentV2{
				{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", Model: "ddr4 16384 mib 3200 mts", PartNumber: "CT16G4SFRA32A.M8FR"},
				{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung", PartNumber: "MZVL2512HCJQ-00B00"},
			}
		}
		p := contracts.TelemetryV2{
			SchemaVersion: contracts.TelemetryV2Version,
			DeviceID:      receipt.DeviceID,
			CollectedAt:   collectedAt,
			Source:        "endpoint",
			Metrics:       contracts.MetricsV2{MemoryPercent: &contracts.MetricV2{Value: &mem, Unit: "percent"}},
			Inventory:     contracts.InventoryV2{Components: comps},
			LogReferences: []contracts.LogReferenceV2{},
		}
		if supportsParts && withPartNumber {
			p.Startup = &contracts.StartupV1{SchemaVersion: contracts.StartupV1Version, StartedAt: collectedAt.Add(-time.Hour), Restart: "unknown"}
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Queue two signed MPN records (seq 2, 3) and one plain record (seq 4) as if
	// collected while talking to an upgraded controller before a downgrade.
	t1 := baseNow
	t2 := baseNow.Add(time.Minute)
	t3 := baseNow.Add(2 * time.Minute)
	env2, err := s.signEvidence(makePayload(t1, 41, true), baseNow)
	if err != nil {
		t.Fatal(err)
	}
	env3, err := s.signEvidence(makePayload(t2, 42, true), baseNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	env4, err := s.signEvidence(makePayload(t3, 43, false), baseNow.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []contracts.EvidenceEnvelopeV1{env2, env3, env4} {
		if err := spool.append(env); err != nil {
			t.Fatal(err)
		}
	}

	// Both generations omit capabilities on rejection. Only the newer
	// controller accepts part numbers and advertises them on success.
	unsupported := `"part_number"`
	if supportsParts {
		unsupported = `"startup"`
	}
	var lastAcceptedSeq uint64 = 1
	var acceptedPayloads []contracts.TelemetryV2
	var acceptedSeqs []uint64
	var rejectedSeqs []uint64

	signAck := func(env contracts.EvidenceEnvelopeV1, status string, reason *string, lastSeq *uint64) contracts.AcknowledgementV1 {
		signingBytes, _ := env.SigningBytes()
		reqDigest, _ := contracts.EnvelopeRequestSHA256V1(signingBytes, env.Signature)
		ack := contracts.AcknowledgementV1{
			SchemaVersion:        contracts.AcknowledgementV1Version,
			DeploymentID:         env.DeploymentID,
			DeviceID:             env.DeviceID,
			ControllerKeyID:      controllerKeyID,
			RequestSchemaVersion: env.SchemaVersion,
			RequestKeyID:         env.SigningKeyID,
			RequestSequence:      env.Sequence,
			RequestSHA256:        reqDigest,
			ReceivedAt:           baseNow.Add(3 * time.Minute).Format(time.RFC3339),
			Status:               status,
			RejectionReason:      reason,
			LastSequence:         lastSeq,
		}
		msg, _ := ack.SigningBytes()
		ack.Signature = hex.EncodeToString(ed25519.Sign(controllerKey, msg))
		return ack
	}

	downgradedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env contracts.EvidenceEnvelopeV1
		if err := json.Unmarshal(body, &env); err != nil {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		rawPayload, err := base64.StdEncoding.Strict().DecodeString(env.PayloadBase64)
		if err != nil {
			http.Error(w, "bad base64", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(rawPayload), unsupported) {
			rejectedSeqs = append(rejectedSeqs, env.Sequence)
			reason := contracts.EnvelopeRejectionInvalidPayload
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(signAck(env, "rejected", &reason, nil))
			return
		}
		if env.Sequence <= lastAcceptedSeq {
			reason := contracts.EnvelopeRejectionReplay
			last := lastAcceptedSeq
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(signAck(env, "rejected", &reason, &last))
			return
		}
		var payload contracts.TelemetryV2
		if err := json.Unmarshal(rawPayload, &payload); err != nil {
			t.Fatalf("downgraded server decode failed: %v", err)
		}
		if supportsParts {
			w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.CapabilityComponentPartNumber)
		}
		lastAcceptedSeq = env.Sequence
		acceptedSeqs = append(acceptedSeqs, env.Sequence)
		acceptedPayloads = append(acceptedPayloads, payload)
		seq := env.Sequence
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(signAck(env, "accepted", nil, &seq))
	}))
	defer downgradedServer.Close()

	client := downgradedServer.Client()
	origTransport := client.Transport
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		clone := req.Clone(req.Context())
		clone.URL.Scheme = "http"
		clone.URL.Host = strings.TrimPrefix(downgradedServer.URL, "http://")
		return origTransport.RoundTrip(clone)
	})

	var emitComponents, emitStartup atomic.Bool
	emitStartup.Store(supportsParts)
	emitComponents.Store(true)
	var seqMu sync.Mutex
	recoverNow := baseNow.Add(3 * time.Minute)
	recoverDowngrade := newSpoolDowngradeRecovery(s, &seqMu, spool, controllerPub, &emitComponents, &emitStartup, func() time.Time { return recoverNow }, func(string, ...any) {})

	send := func(ctx context.Context, data []byte, env contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
		ack, _, err := postMeshEvidenceWithCaps(ctx, client, controllerPub, data, env)
		return ack, err
	}

	if err := drainEvidenceWithRecovery(context.Background(), spool, controllerPub, send, nil, func(string, ...any) {}, recoverDowngrade); err != nil {
		t.Fatalf("drainEvidenceWithRecovery failed during downgrade: %v", err)
	}

	if emitStartup.Load() {
		t.Fatal("startup emission still enabled")
	}
	if emitComponents.Load() != supportsParts {
		t.Fatal("component emission disagrees with controller support")
	}
	if len(rejectedSeqs) != 2 || rejectedSeqs[0] != 2 || rejectedSeqs[1] != 3 {
		t.Fatalf("rejectedSeqs = %v, want [2 3]", rejectedSeqs)
	}
	// Delivery order must be strictly monotonic: plain seq 4, then re-signed seq 5 & seq 6.
	if len(acceptedSeqs) != 3 || acceptedSeqs[0] != 4 || acceptedSeqs[1] != 5 || acceptedSeqs[2] != 6 {
		t.Fatalf("acceptedSeqs = %v, want [4 5 6]", acceptedSeqs)
	}
	// All three original telemetry snapshots must be delivered with their original collection time.
	wantTimes := []time.Time{t3, t1, t2}
	for idx, got := range acceptedPayloads {
		if !got.CollectedAt.Equal(wantTimes[idx]) {
			t.Fatalf("accepted[%d].CollectedAt = %v, want %v", idx, got.CollectedAt, wantTimes[idx])
		}
		if got.Startup != nil {
			t.Fatal("unsupported startup remained")
		}
		if supportsParts && idx > 0 {
			if len(got.Inventory.Components) != 2 || got.Inventory.Components[0].PartNumber != "CT16G4SFRA32A.M8FR" {
				t.Fatal("lost supported components")
			}
		} else if len(got.Inventory.Components) != 0 {
			t.Fatalf("accepted[%d] still had components: %+v", idx, got.Inventory.Components)
		}
	}
	// Spool must be completely drained and recoverable after restart.
	if _, _, err := spool.head(); !errors.Is(err, io.EOF) {
		t.Fatalf("spool should be empty after recovery drain, got err=%v", err)
	}
	spool.close()
	reopened, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, id.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		t.Fatalf("reopen spool after downgrade recovery: %v", err)
	}
	defer reopened.close()
	if reopened.lastSequence() != 6 {
		t.Fatalf("reopened lastSequence = %d, want 6", reopened.lastSequence())
	}

	// Boundedness check 1: an already-stripped (non-MPN) envelope rejected with
	// invalid_payload must NOT be re-signed and must fail with errDeliveryBlocked.
	plainEnv, err := s.signEvidence(makePayload(t3.Add(time.Minute), 50, false), recoverNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.append(plainEnv); err != nil {
		t.Fatal(err)
	}
	alwaysRejectSend := func(ctx context.Context, data []byte, env contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
		reason := contracts.EnvelopeRejectionInvalidPayload
		return signAck(env, "rejected", &reason, nil), &telemetryRejection{cause: errDeliveryBlocked}
	}
	boundedRecover := newSpoolDowngradeRecovery(s, &seqMu, reopened, controllerPub, &emitComponents, &emitStartup, func() time.Time { return recoverNow }, func(string, ...any) {})
	if err := drainEvidenceWithRecovery(context.Background(), reopened, controllerPub, alwaysRejectSend, nil, func(string, ...any) {}, boundedRecover); !errors.Is(err, errDeliveryBlocked) {
		t.Fatalf("non-MPN invalid_payload should block without re-signing, got err=%v", err)
	}

	// Boundedness check 2: an expired MPN envelope must NOT be re-signed (never extend expiry).
	expiredEnv, err := s.signEvidence(makePayload(baseNow, 51, true), baseNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, replaced, err := reSignCompatibleTelemetry(s, expiredEnv, baseNow.Add(2*evidenceLifetime), nil); err != nil || replaced != (telemetryRemoval{}) {
		t.Fatalf("expired envelope should not be re-signed: removed=%v err=%v", replaced, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStartupOnlyDowngradeKeepsMetricsAndInventory(t *testing.T) {
	now := time.Now().UTC()
	mem := 33.0
	payload := contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: "device:startup", CollectedAt: now, Source: "endpoint",
		Metrics:       contracts.MetricsV2{MemoryPercent: &contracts.MetricV2{Value: &mem, Unit: "percent"}},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", PartNumber: "CT16G4SFRA32A.M8FR"}}},
		LogReferences: []contracts.LogReferenceV2{}, Startup: &contracts.StartupV1{SchemaVersion: contracts.StartupV1Version, StartedAt: now.Add(-time.Hour), Restart: "unknown"}}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	env := contracts.EvidenceEnvelopeV1{PayloadBase64: base64.StdEncoding.EncodeToString(raw)}
	if _, changed := stripOptionalTelemetry(env, []string{contracts.CapabilityComponentPartNumber, contracts.CapabilityStartupV1}); changed != (telemetryRemoval{}) {
		t.Fatal("stripped supported telemetry")
	}
	startupOnly, changed := stripOptionalTelemetry(env, []string{contracts.CapabilityStartupV1})
	var recovered contracts.TelemetryV2
	if !changed.components || changed.startup || json.Unmarshal(startupOnly, &recovered) != nil || recovered.Startup == nil || len(recovered.Inventory.Components) != 0 {
		t.Fatal("lost supported startup or retained unsupported components")
	}
	stripped, ok := stripOptionalTelemetry(env, []string{contracts.CapabilityComponentPartNumber})
	if !ok.startup || ok.components {
		t.Fatal("did not strip startup observation")
	}
	payload.Startup = nil
	want, err := json.Marshal(payload)
	if err != nil || string(want) != string(stripped) {
		t.Fatalf("changed unrelated fields: %s %v", stripped, err)
	}
	env.PayloadBase64 = base64.StdEncoding.EncodeToString(stripped)
	if _, changed := stripOptionalTelemetry(env, []string{contracts.CapabilityComponentPartNumber}); changed != (telemetryRemoval{}) {
		t.Fatal("unbounded downgrade retry")
	}
}

func TestStartupReceiptUncertainAfterRestart(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "recover receipt", true: "archive expired"}[expired], func(t *testing.T) {
			store, state, id, receipt := admittedStore(t)
			defer store.close()
			cfg := testServiceConfig(t, state)
			open := func() *evidenceSpool {
				s, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, id.signing.Public().(ed25519.PublicKey), receipt)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			at := time.Now().UTC().Truncate(time.Second)
			mem := 33.0
			p := contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: receipt.DeviceID, CollectedAt: at, Source: "endpoint",
				Metrics:   contracts.MetricsV2{MemoryPercent: &contracts.MetricV2{Value: &mem, Unit: "percent"}},
				Inventory: contracts.InventoryV2{Components: []contracts.ComponentV2{}}, LogReferences: []contracts.LogReferenceV2{},
				Startup: &contracts.StartupV1{SchemaVersion: contracts.StartupV1Version, StartedAt: at.Add(-time.Hour), Restart: "unknown"}}
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			e, err := store.signEvidence(raw, at)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.append(e); err != nil {
				t.Fatal(err)
			}
			original, _, err := s.head()
			if err != nil {
				t.Fatal(err)
			}
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			accepted := spoolTestAck(t, priv, e)
			_, err = s.sendHead(t.Context(), func(context.Context, []byte, contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
				return contracts.AcknowledgementV1{}, errDeliveryRetry
			}, original, e)
			if !errors.Is(err, errDeliveryRetry) {
				t.Fatal(err)
			}
			s.close()
			s = open()
			defer s.close()
			reject := func(context.Context, []byte, contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
				a := accepted
				reason := contracts.EnvelopeRejectionInvalidPayload
				a.Status, a.LastSequence, a.RejectionReason = "rejected", nil, &reason
				b, err := a.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				a.Signature = hex.EncodeToString(ed25519.Sign(priv, b))
				return a, &telemetryRejection{cause: errDeliveryBlocked}
			}
			now := at.Add(time.Minute)
			recoverHead := newSpoolDowngradeRecovery(store, nil, s, pub, nil, nil, func() time.Time { return now }, t.Logf)
			ack, sendErr := s.sendHead(t.Context(), reject, original, e)
			if ok, err := recoverHead(e, ack, sendErr); ok || !errors.Is(err, errDeliveryRetry) {
				t.Fatalf("uncertain outcome: %v %v", ok, err)
			}
			if data, _, err := s.head(); err != nil || string(data) != string(original) || s.lastSequence() != e.Sequence {
				t.Fatal("changed uncertain head")
			}
			if expired {
				now = at.Add(2 * evidenceLifetime)
				if err := drainEvidenceWithRecovery(t.Context(), s, pub, reject, nil, t.Logf, recoverHead); err != nil {
					t.Fatal(err)
				}
				archived, err := os.ReadFile(filepath.Join(cfg.EvidenceDir, fmt.Sprintf("expired-%016d.json", e.Sequence)))
				if err != nil || string(archived) != string(original) {
					t.Fatalf("archive changed: %v", err)
				}
			} else if err := s.acknowledge(pub, accepted); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.head(); !errors.Is(err, io.EOF) {
				t.Fatalf("head still queued: %v", err)
			}
		})
	}
}

func TestStartupJournalAndRefresh(t *testing.T) {
	dir := t.TempDir()
	if upgradeJournalPending(dir) {
		t.Fatal("clean install has pending journal")
	}
	if err := os.WriteFile(filepath.Join(dir, "upgrade-pending.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !upgradeJournalPending(dir) {
		t.Fatal("missed upgrade journal")
	}
	var pending atomic.Pointer[contracts.StartupV1]
	boot := &contracts.StartupV1{Restart: "unknown"}
	retainStartup(&pending, boot)
	retainStartup(&pending, nil)
	if pending.Load() != boot {
		t.Fatal("nil refresh discarded pending observation")
	}
}
