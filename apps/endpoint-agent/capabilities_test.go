package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

func TestServicePipelineComponentPartNumberCompatibilityGate(t *testing.T) {
	components := []contracts.ComponentV2{
		{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", Model: "ddr4 16384 mib 3200 mts", PartNumber: "CT16G4SFRA32A.M8FR"},
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung", PartNumber: "MZVL2512HCJQ-00B00"},
		{ID: "battery:0", Type: "battery", Manufacturer: "hp", Model: "wk04070xl"},
	}

	runOnce := func(t *testing.T, advertiseCapability bool) contracts.TelemetryV2 {
		t.Helper()
		s, stateDir, i, receipt := admittedStore(t)
		if advertiseCapability {
			if err := s.saveControllerCapabilities([]string{contracts.CapabilityComponentPartNumber}); err != nil {
				t.Fatal(err)
			}
		}
		s.close()

		cfg := testServiceConfig(t, stateDir)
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
			done <- runServicePipelineWithComponents(ctx, cfg, cpuSource(&broken, false), nil, reader, telemetry.ErrorCollector{}, func(string, ...any) {}, executeInferenceWorker)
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

	// Without controller capability advertisement, agent emits empty components (exact pre-WP6 payload).
	withoutCap := runOnce(t, false)
	if len(withoutCap.Inventory.Components) != 0 {
		t.Fatalf("without capability emitted %d components, want 0: %+v", len(withoutCap.Inventory.Components), withoutCap.Inventory.Components)
	}
	wireWithout, _ := json.Marshal(withoutCap)
	if strings.Contains(string(wireWithout), "part_number") {
		t.Fatalf("without capability leaked part_number: %s", wireWithout)
	}

	// With controller capability advertisement, agent emits collected components including part_number.
	withCap := runOnce(t, true)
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

	caps, err := probeControllerWithCapabilities(context.Background(), discServer.Client(), discServer.URL, "deployment:test")
	if err != nil {
		t.Fatalf("probeControllerWithCapabilities: %v", err)
	}
	if len(caps) != 1 || caps[0] != contracts.CapabilityComponentPartNumber {
		t.Fatalf("discovered caps = %v, want [%s]", caps, contracts.CapabilityComponentPartNumber)
	}

	// 2. Mesh evidence ack header only trusted when signature verifies and status is accepted.
	_, controllerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	controllerPub := controllerKey.Public().(ed25519.PublicKey)
	controllerKeyID, _ := contracts.SigningKeyIDV1(controllerPub)

	s, stateDir, _, receipt := admittedStore(t)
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
	if err := s.saveControllerCapabilities(gotCaps); err != nil {
		t.Fatal(err)
	}
	if !s.hasControllerCapability(contracts.CapabilityComponentPartNumber) {
		t.Fatal("expected saved capability to be readable")
	}

	// Verify retention purge classifies controller-capabilities.json cleanly.
	if kind, ok := identityClass(controllerCapabilitiesFile); !ok || kind != classKeys {
		t.Fatalf("identityClass(%s) = (%q, %v), want (%q, true)", controllerCapabilitiesFile, kind, ok, classKeys)
	}

	// Absence of header on a verified response clears a previously saved capability.
	advertiseHeader.Store(false)
	_, emptyCaps, err := postMeshEvidenceWithCaps(context.Background(), client, controllerPub, envBytes, env)
	if err != nil {
		t.Fatalf("postMeshEvidenceWithCaps without header: %v", err)
	}
	if err := s.saveControllerCapabilities(emptyCaps); err != nil {
		t.Fatal(err)
	}
	if s.hasControllerCapability(contracts.CapabilityComponentPartNumber) {
		t.Fatal("capability should be cleared when controller stops advertising it")
	}
	if _, err := os.Stat(filepath.Join(stateDir, controllerCapabilitiesFile)); err != nil {
		t.Fatalf("capabilities file check: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
