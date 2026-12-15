package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func seedEnrolledDeviceWithEvidence(
	t *testing.T,
	repo *controller.PostgresRepository,
	deploymentID, deviceID string,
	seedByte byte,
	source string,
	collectedAt time.Time,
	withSample bool,
	condition *contracts.ConditionV1,
) {
	t.Helper()
	ctx := context.Background()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	keyID, err := contracts.SigningKeyIDV1(pub)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := repo.CreateEnrollmentChallenge(ctx, deviceID, pub, "ticket:wp15")
	if err != nil {
		t.Fatalf("create challenge %s: %v", deviceID, err)
	}
	now := collectedAt.UTC()
	enrollEnv := contracts.EnrollmentEnvelopeV1{
		EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
			SchemaVersion: contracts.EnrollmentV1Version,
			DeploymentID:  deploymentID,
			DeviceID:      deviceID,
			SigningKeyID:  keyID,
			Sequence:      contracts.EnrollmentSequenceV1,
			IssuedAt:      now.Format(time.RFC3339),
			ExpiresAt:     now.Add(5 * time.Minute).Format(time.RFC3339),
		},
		ChallengeID: challenge.ID,
		PublicKey:   hex.EncodeToString(pub),
	}
	enrollSign, err := enrollEnv.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	enrollEnv.Signature = hex.EncodeToString(ed25519.Sign(priv, enrollSign))
	if err := repo.Enroll(ctx, enrollEnv); err != nil {
		t.Fatalf("enroll %s: %v", deviceID, err)
	}
	if !withSample {
		return
	}
	cpu := 18.5
	mem := 44.0
	telemetry := contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version,
		DeviceID:      deviceID,
		Source:        source,
		CollectedAt:   now,
		Metrics: contracts.MetricsV2{
			CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
			MemoryPercent:  &contracts.MetricV2{Value: &mem, Unit: "percent"},
		},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		Condition:     condition,
		LogReferences: []contracts.LogReferenceV2{},
	}
	payload, err := json.Marshal(telemetry)
	if err != nil {
		t.Fatal(err)
	}
	payloadSum := sha256.Sum256(payload)
	evEnv := contracts.EvidenceEnvelopeV1{
		EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
			SchemaVersion: contracts.EvidenceEnvelopeV1Version,
			DeploymentID:  deploymentID,
			DeviceID:      deviceID,
			SigningKeyID:  keyID,
			Sequence:      2,
			IssuedAt:      now.Format(time.RFC3339),
			ExpiresAt:     now.Add(5 * time.Minute).Format(time.RFC3339),
		},
		PayloadSchemaVersion: contracts.TelemetryV2Version,
		PayloadSHA256:        hex.EncodeToString(payloadSum[:]),
		PayloadBase64:        base64.StdEncoding.EncodeToString(payload),
	}
	evSign, err := evEnv.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	evEnv.Signature = hex.EncodeToString(ed25519.Sign(priv, evSign))
	if _, err := repo.AcceptEvidence(ctx, evEnv); err != nil {
		t.Fatalf("accept evidence %s: %v", deviceID, err)
	}
}

func TestRunRecordsPredictionsThroughProductionWiring(t *testing.T) {
	databaseURL := testDatabase(t)
	ctx := context.Background()
	db, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	deploymentID := "deployment:wp15-wiring"
	repo, err := controller.NewPostgresRepository(ctx, db, controller.RepositoryConfig{DeploymentID: deploymentID})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	designCap := 50000.0
	fullCap := 34000.0 // 68% health -> degraded battery condition
	degradedCond := &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{{
			ID:                 "bat0",
			DesignCapacity:     &contracts.MetricV2{Value: &designCap, Unit: "milliwatt_hours"},
			FullChargeCapacity: &contracts.MetricV2{Value: &fullCap, Unit: "milliwatt_hours"},
		}},
		Storage: []contracts.StorageConditionV1{},
	}
	seedEnrolledDeviceWithEvidence(t, repo, deploymentID, "device:wp15-endpoint", 11, "endpoint", now, true, degradedCond)
	seedEnrolledDeviceWithEvidence(t, repo, deploymentID, "device:wp15-fixture", 12, "fixture", now, true, nil)
	seedEnrolledDeviceWithEvidence(t, repo, deploymentID, "device:wp15-revoked", 13, "endpoint", now, true, degradedCond)
	seedEnrolledDeviceWithEvidence(t, repo, deploymentID, "device:wp15-no-evidence", 14, "endpoint", now, false, nil)

	if _, _, err := repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{
		SchemaVersion:   contracts.DeviceRevocationRequestV1Version,
		DeviceID:        "device:wp15-revoked",
		ReasonReference: "ticket:wp15-revoke",
	}, "https://github.com", "admin:wp15"); err != nil {
		t.Fatalf("revoke device: %v", err)
	}

	certificateServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certificateServer.TLS.Certificates[0]
	client := certificateServer.Client()
	certificateServer.Close()
	private, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certFile, keyFile := filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "private.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600); err != nil {
		t.Fatal(err)
	}

	address := freeAddress(t)
	origin := "https://" + address
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		finished <- run(runCtx, []string{"--listen", address}, environment{
			DatabaseURL:        databaseURL,
			GitHubClientID:     "test-client",
			GitHubClientSecret: "test-only",
			GitHubOrg:          "acme",
			GitHubAdminTeam:    "console-admins",
			GitHubRedirectURL:  origin + "/auth/callback",
			PublicOrigin:       origin,
			DeploymentID:       deploymentID,
			TLSCertFile:        certFile,
			TLSKeyFile:         keyFile,
		})
	}()

	client.Timeout = time.Second
	var endpointPred, fixturePred contracts.LatestPredictionV1
	var gotEndpoint, gotFixture bool
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if !gotEndpoint {
			if p, err := repo.LatestDevicePrediction(ctx, "device:wp15-endpoint"); err == nil {
				endpointPred = p
				gotEndpoint = true
			}
		}
		if !gotFixture {
			if p, err := repo.LatestDevicePrediction(ctx, "device:wp15-fixture"); err == nil {
				fixturePred = p
				gotFixture = true
			}
		}
		if gotEndpoint && gotFixture {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("controller exited early: %v", err)
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("controller shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("controller did not stop")
	}

	if !gotEndpoint {
		t.Fatal("production controller wiring never recorded a prediction for endpoint-sourced device")
	}
	if endpointPred.Record.Health.Status != health.HealthStatusUnknown ||
		endpointPred.Record.Health.UnknownReason != health.UnknownReasonModelUnavailable ||
		endpointPred.Record.ModelStatus != "unavailable" ||
		endpointPred.Record.ModelError != "no_active_model" {
		t.Fatalf("unexpected model-unavailable prediction: %+v", endpointPred.Record)
	}
	if endpointPred.Record.DeterministicStatus != health.HealthStatusDegraded ||
		endpointPred.Record.DeterministicReason != "hardware_condition_degraded" {
		t.Fatalf("expected deterministic hardware_condition_degraded, got status=%q reason=%q",
			endpointPred.Record.DeterministicStatus, endpointPred.Record.DeterministicReason)
	}
	if endpointPred.Record.SignalCoverage == nil || len(endpointPred.Record.SignalCoverage.MissingGroups) == 0 {
		t.Fatalf("expected explicit signal coverage with missing groups, got %+v", endpointPred.Record.SignalCoverage)
	}
	if endpointPred.Record.Evidence == nil || endpointPred.Record.Evidence.Source != "endpoint" {
		t.Fatalf("expected endpoint evidence source, got %+v", endpointPred.Record.Evidence)
	}

	if !gotFixture {
		t.Fatal("production controller wiring never recorded a prediction for fixture-sourced device")
	}
	if fixturePred.Record.Evidence == nil || fixturePred.Record.Evidence.Source != "fixture" {
		t.Fatalf("expected fixture evidence source label preserved, got %+v", fixturePred.Record.Evidence)
	}
	if fixturePred.Record.DeterministicStatus != health.HealthStatusUnknown {
		t.Fatalf("device with missing condition signals must not claim healthy: got %q (%q)",
			fixturePred.Record.DeterministicStatus, fixturePred.Record.DeterministicReason)
	}

	if _, err := repo.LatestDevicePrediction(ctx, "device:wp15-revoked"); !errors.Is(err, controller.ErrRepositoryNotFound) {
		t.Fatalf("revoked device must not receive a recorded prediction: err=%v", err)
	}
	if _, err := repo.LatestDevicePrediction(ctx, "device:wp15-no-evidence"); !errors.Is(err, controller.ErrRepositoryNotFound) {
		t.Fatalf("device without accepted evidence must not receive a recorded prediction: err=%v", err)
	}
}

func TestRunRejectsInvalidPredictionIntervals(t *testing.T) {
	for _, args := range [][]string{
		{"--prediction-min-interval=0"},
		{"--prediction-min-interval=-5m"},
		{"--prediction-min-interval=2h"},
		{"--prediction-sweep-interval=0"},
		{"--prediction-sweep-interval=2h"},
	} {
		t.Run(args[0], func(t *testing.T) {
			if err := run(context.Background(), append(args, "--listen", freeAddress(t)), environment{}); err == nil {
				t.Fatalf("run accepted invalid prediction flag %v", args)
			}
		})
	}
}
