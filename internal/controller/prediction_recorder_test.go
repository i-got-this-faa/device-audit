package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func buildSignedTelemetryEnvelope(
	t *testing.T,
	b *enrollmentTestBed,
	deviceID string,
	keys enrollmentKeys,
	seq uint64,
	collected time.Time,
	source string,
	condition *contracts.ConditionV1,
) contracts.EvidenceEnvelopeV1 {
	t.Helper()
	cpuVal, memVal := 22.0, 46.5
	payloadBytes, err := json.Marshal(contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version,
		DeviceID:      deviceID,
		CollectedAt:   collected.UTC(),
		Source:        source,
		Metrics: contracts.MetricsV2{
			CPUUtilization: &contracts.MetricV2{Value: &cpuVal, Unit: "percent"},
			MemoryPercent:  &contracts.MetricV2{Value: &memVal, Unit: "percent"},
		},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		LogReferences: []contracts.LogReferenceV2{},
		Condition:     condition,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := contracts.SigningKeyIDV1(keys.signing.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	issued := b.clock.Now().UTC()
	env := contracts.EvidenceEnvelopeV1{
		EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
			SchemaVersion: contracts.EvidenceEnvelopeV1Version,
			DeploymentID:  b.repo.deploymentID,
			DeviceID:      deviceID,
			SigningKeyID:  keyID,
			Sequence:      seq,
			IssuedAt:      issued.Format(time.RFC3339),
			ExpiresAt:     issued.Add(time.Hour).Format(time.RFC3339),
		},
		PayloadSchemaVersion: contracts.TelemetryV2Version,
		PayloadBase64:        base64.StdEncoding.EncodeToString(payloadBytes),
		PayloadSHA256:        sha256DigestHex(payloadBytes),
	}
	msg, err := env.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = hex.EncodeToString(ed25519.Sign(keys.signing, msg))
	return env
}

func degradedBatteryCondition() *contracts.ConditionV1 {
	designCap := 50000.0
	fullCap := 34000.0
	return &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{{
			ID:                 "bat0",
			DesignCapacity:     &contracts.MetricV2{Value: &designCap, Unit: "milliwatt_hours"},
			FullChargeCapacity: &contracts.MetricV2{Value: &fullCap, Unit: "milliwatt_hours"},
		}},
		Storage: []contracts.StorageConditionV1{},
	}
}

func countDevicePredictions(t *testing.T, b *enrollmentTestBed, deviceID string) int {
	t.Helper()
	var n int
	if err := b.db.QueryRow(`SELECT count(*) FROM device_predictions WHERE deployment_id=$1 AND device_id=$2`,
		b.repo.deploymentID, deviceID).Scan(&n); err != nil {
		t.Fatalf("count device_predictions for %s: %v", deviceID, err)
	}
	return n
}

func waitForDevicePrediction(t *testing.T, repo *PostgresRepository, deviceID string, minCount int, timeout time.Duration) contracts.LatestPredictionV1 {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var n int
		if err := repo.db.QueryRowContext(ctx, `SELECT count(*) FROM device_predictions WHERE deployment_id=$1 AND device_id=$2`,
			repo.deploymentID, deviceID).Scan(&n); err == nil && n >= minCount {
			latest, err := repo.LatestDevicePrediction(ctx, deviceID)
			if err == nil {
				return latest
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d prediction record(s) for %s", minCount, deviceID)
	return contracts.LatestPredictionV1{}
}

func TestPredictionRecorderRecordsAfterMeshAcceptedEvidence(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	endpointDev := "device:mesh-endpoint"
	fixtureDev := "device:mesh-fixture"
	endpointKeys := enrollTestDevice(t, b, endpointDev)
	fixtureKeys := enrollTestDevice(t, b, fixtureDev)

	// Long sweep interval ensures recording happens from async Notify after
	// MeshHTTPServer accepts evidence, not from a periodic sweep tick.
	recorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health:        HealthConfig{EvaluationReports: b.repo},
		MinInterval:   15 * time.Minute,
		SweepInterval: time.Hour,
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewPredictionRecorder: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		recorder.Run(runCtx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Wait briefly for the initial empty startup sweep to settle before sending evidence.
	time.Sleep(50 * time.Millisecond)

	meshServer := newMeshTestServer(t, MeshConfig{
		Node:       &meshTestNode{},
		Repository: b.repo,
		Now:        b.clock.Now,
	})

	now := b.clock.Now().UTC()
	epEnv := buildSignedTelemetryEnvelope(t, b, endpointDev, endpointKeys, 2, now, "endpoint", degradedBatteryCondition())
	status, ack := serveMeshEvidence(t, meshServer, hex.EncodeToString(endpointKeys.networkPublic[:]), epEnv)
	if status != http.StatusOK || ack == nil || ack.Status != "accepted" {
		t.Fatalf("endpoint mesh evidence failed: status=%d ack=%+v", status, ack)
	}

	fixEnv := buildSignedTelemetryEnvelope(t, b, fixtureDev, fixtureKeys, 2, now, "fixture", nil)
	status, ack = serveMeshEvidence(t, meshServer, hex.EncodeToString(fixtureKeys.networkPublic[:]), fixEnv)
	if status != http.StatusOK || ack == nil || ack.Status != "accepted" {
		t.Fatalf("fixture mesh evidence failed: status=%d ack=%+v", status, ack)
	}

	epPred := waitForDevicePrediction(t, b.repo, endpointDev, 1, 3*time.Second)
	if epPred.Record.Health.Status != health.HealthStatusUnknown ||
		epPred.Record.Health.UnknownReason != health.UnknownReasonModelUnavailable ||
		epPred.Record.ModelStatus != "unavailable" ||
		epPred.Record.ModelError != "no_active_model" ||
		epPred.Record.Health.Probability != nil ||
		epPred.Record.Health.HorizonHours != nil {
		t.Fatalf("unexpected endpoint prediction with no active model: %+v", epPred.Record)
	}
	if epPred.Record.DeterministicStatus != health.HealthStatusDegraded ||
		epPred.Record.DeterministicReason != "hardware_condition_degraded" {
		t.Fatalf("unexpected deterministic result: status=%q reason=%q",
			epPred.Record.DeterministicStatus, epPred.Record.DeterministicReason)
	}
	if epPred.Record.Evidence == nil || epPred.Record.Evidence.Source != "endpoint" || epPred.Record.Evidence.Sequence != 2 {
		t.Fatalf("unexpected endpoint evidence ref: %+v", epPred.Record.Evidence)
	}
	if epPred.Record.SignalCoverage == nil {
		t.Fatal("expected signal coverage on recorded prediction")
	}
	hasModelUnavailable := false
	for _, m := range epPred.Record.SignalCoverage.MissingGroups {
		if m.Group == contracts.SignalGroupModelForecast && m.Reason == contracts.SignalMissingModelUnavailable {
			hasModelUnavailable = true
		}
	}
	if !hasModelUnavailable {
		t.Fatalf("expected model_forecast missing with model_unavailable, got %+v", epPred.Record.SignalCoverage)
	}

	fixPred := waitForDevicePrediction(t, b.repo, fixtureDev, 1, 3*time.Second)
	if fixPred.Record.Evidence == nil || fixPred.Record.Evidence.Source != "fixture" {
		t.Fatalf("fixture device must remain explicitly labelled: %+v", fixPred.Record.Evidence)
	}
	if fixPred.Record.DeterministicStatus != health.HealthStatusUnknown ||
		fixPred.Record.Health.UnknownReason != health.UnknownReasonModelUnavailable {
		t.Fatalf("fixture device with missing condition must not claim healthy: %+v", fixPred.Record)
	}
}

func TestPredictionRecorderLoadsPromotedModelFromRepository(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	publisher := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{57}, ed25519.SeedSize))
	pubKey := publisher.Public().(ed25519.PublicKey)
	actor := contracts.ModelActorV1{Issuer: "https://github.com", Subject: "admin:wp15"}

	artifact := artifactWithVersion(t, loadBaselineModelBytes(t), "baseline.wp15.v1")
	manifest := buildSignedControllerManifest(t, publisher, artifact, health.ControllerInferenceRuntime())
	if _, _, err := b.repo.PutModelArtifact(ctx, contracts.ModelArtifactUploadV1{
		SchemaVersion:   contracts.ModelArtifactUploadV1Version,
		Manifest:        manifest,
		Artifact:        artifact,
		SourceReference: "eval:wp15",
	}, pubKey, actor); err != nil {
		t.Fatalf("PutModelArtifact: %v", err)
	}
	if _, err := b.repo.SetModelReference(ctx, contracts.ModelSlotCandidate, contracts.ModelReferenceRequestV1{
		SchemaVersion:  contracts.ModelReferenceRequestV1Version,
		ModelVersion:   manifest.ModelVersion,
		ArtifactSHA256: manifest.ArtifactSHA256,
	}, actor); err != nil {
		t.Fatalf("SetModelReference candidate: %v", err)
	}
	reportBytes, evalDigest := passingReport(t, manifest)
	if _, _, err := b.repo.PutModelEvaluation(ctx, signEvaluation(manifest, reportBytes, publisher), pubKey, actor); err != nil {
		t.Fatalf("PutModelEvaluation: %v", err)
	}
	if decision, _, err := b.repo.PromoteModel(ctx, promotionRequestFor(manifest, evalDigest), actor); err != nil || decision.Outcome != contracts.ModelPromotionPromoted {
		t.Fatalf("PromoteModel: decision=%+v err=%v", decision, err)
	}

	dev := "device:mesh-promoted-model"
	keys := enrollTestDevice(t, b, dev)
	recorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health: HealthConfig{
			PublisherKey:      pubKey,
			EvaluationReports: b.repo,
		},
		MinInterval:   15 * time.Minute,
		SweepInterval: time.Hour,
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewPredictionRecorder: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		recorder.Run(runCtx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(50 * time.Millisecond)

	meshServer := newMeshTestServer(t, MeshConfig{
		Node:       &meshTestNode{},
		Repository: b.repo,
		Now:        b.clock.Now,
	})
	env := buildSignedTelemetryEnvelope(t, b, dev, keys, 2, b.clock.Now().UTC(), "endpoint", nil)
	status, ack := serveMeshEvidence(t, meshServer, hex.EncodeToString(keys.networkPublic[:]), env)
	if status != http.StatusOK || ack == nil || ack.Status != "accepted" {
		t.Fatalf("mesh evidence failed: status=%d ack=%+v", status, ack)
	}

	pred := waitForDevicePrediction(t, b.repo, dev, 1, 3*time.Second)
	if pred.Record.ModelStatus != "ready" || pred.Record.ModelError != "" {
		t.Fatalf("expected active promoted model ready from PostgresRepository.EvaluationReport, got status=%q error=%q",
			pred.Record.ModelStatus, pred.Record.ModelError)
	}
	if pred.Record.ModelProvenance == nil ||
		pred.Record.ModelProvenance.Version != "baseline.wp15.v1" ||
		pred.Record.ModelProvenance.EvaluationSHA256 != evalDigest {
		t.Fatalf("unexpected model provenance: %+v", pred.Record.ModelProvenance)
	}
	// Only one sample exists -> incomplete 7-day feature vector -> must stay unknown (insufficient_evidence).
	if pred.Record.Health.Status != health.HealthStatusUnknown ||
		pred.Record.Health.UnknownReason != health.UnknownReasonInsufficientEvidence {
		t.Fatalf("expected unknown (insufficient_evidence) for incomplete history, got %+v", pred.Record.Health)
	}
}

func TestPredictionRecorderMinimumIntervalAndSkipsInactiveDevices(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	activeDev := "device:sched-active"
	revokedDev := "device:sched-revoked"
	retiredDev := "device:sched-retired"
	removedDev := "device:sched-removed"
	noEvDev := "device:sched-no-evidence"

	activeKeys := enrollTestDevice(t, b, activeDev)
	revokedKeys := enrollTestDevice(t, b, revokedDev)
	retiredKeys := enrollTestDevice(t, b, retiredDev)
	removedKeys := enrollTestDevice(t, b, removedDev)
	_ = enrollTestDevice(t, b, noEvDev)

	t0 := b.clock.Now().UTC()
	for _, item := range []struct {
		id   string
		keys enrollmentKeys
	}{
		{activeDev, activeKeys},
		{revokedDev, revokedKeys},
		{retiredDev, retiredKeys},
		{removedDev, removedKeys},
	} {
		env := buildSignedTelemetryEnvelope(t, b, item.id, item.keys, 2, t0, "endpoint", degradedBatteryCondition())
		if _, err := b.repo.AcceptEvidence(ctx, env); err != nil {
			t.Fatalf("AcceptEvidence %s: %v", item.id, err)
		}
	}

	if _, _, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{
		SchemaVersion:   contracts.DeviceRevocationRequestV1Version,
		DeviceID:        revokedDev,
		ReasonReference: "ticket:revoke-1",
	}, "https://github.com", "admin:test"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if _, _, err := b.repo.RetireDevice(ctx, contracts.DeviceLifecycleRequestV1{
		SchemaVersion:   contracts.DeviceLifecycleRequestV1Version,
		DeviceID:        retiredDev,
		ReasonReference: "ticket:retire-1",
	}, "https://github.com", "admin:test"); err != nil {
		t.Fatalf("RetireDevice: %v", err)
	}
	if _, _, err := b.repo.RetireDevice(ctx, contracts.DeviceLifecycleRequestV1{
		SchemaVersion:   contracts.DeviceLifecycleRequestV1Version,
		DeviceID:        removedDev,
		ReasonReference: "ticket:retire-2",
	}, "https://github.com", "admin:test"); err != nil {
		t.Fatalf("RetireDevice for removal: %v", err)
	}
	if _, _, err := b.repo.RemoveDevice(ctx, contracts.DeviceLifecycleRequestV1{
		SchemaVersion:   contracts.DeviceLifecycleRequestV1Version,
		DeviceID:        removedDev,
		ReasonReference: "ticket:remove-2",
	}, "https://github.com", "admin:test"); err != nil {
		t.Fatalf("RemoveDevice: %v", err)
	}

	minInterval := 15 * time.Minute
	recorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health:        HealthConfig{EvaluationReports: b.repo},
		MinInterval:   minInterval,
		SweepInterval: 5 * time.Minute,
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewPredictionRecorder: %v", err)
	}

	res, err := recorder.Sweep(ctx)
	if err != nil {
		t.Fatalf("initial sweep: %v", err)
	}
	if res.Recorded != 1 || res.Failed != 0 || res.HasMore {
		t.Fatalf("expected 1 active device recorded, got %+v", res)
	}
	for _, skipped := range []string{revokedDev, retiredDev, removedDev, noEvDev} {
		if n := countDevicePredictions(t, b, skipped); n != 0 {
			t.Fatalf("inactive or no-evidence device %s should have 0 predictions, got %d", skipped, n)
		}
		// Even a direct notification for a revoked/retired/removed device must be skipped.
		recorded, evalErr := recorder.evaluateOne(ctx, skipped)
		if evalErr != nil || recorded {
			t.Fatalf("direct evaluation of skipped device %s: recorded=%v err=%v", skipped, recorded, evalErr)
		}
		if n := countDevicePredictions(t, b, skipped); n != 0 {
			t.Fatalf("direct evaluation wrote prediction for %s", skipped)
		}
	}

	// Send newer evidence 5m later (< 15m minInterval): both Notify and Sweep must hold.
	b.clock.Advance(5 * time.Minute)
	env3 := buildSignedTelemetryEnvelope(t, b, activeDev, activeKeys, 3, b.clock.Now(), "endpoint", degradedBatteryCondition())
	if _, err := b.repo.AcceptEvidence(ctx, env3); err != nil {
		t.Fatalf("AcceptEvidence seq=3: %v", err)
	}
	recorder.drainPending(ctx)
	res, err = recorder.Sweep(ctx)
	if err != nil {
		t.Fatalf("debounced sweep: %v", err)
	}
	if res.Recorded != 0 || countDevicePredictions(t, b, activeDev) != 1 {
		t.Fatalf("minimum interval was violated at +5m: res=%+v count=%d", res, countDevicePredictions(t, b, activeDev))
	}

	// Simulate controller restart at +10m (fresh recorder with empty in-memory cache): DB still enforces minInterval.
	b.clock.Advance(5 * time.Minute)
	restarted, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health:        HealthConfig{EvaluationReports: b.repo},
		MinInterval:   minInterval,
		SweepInterval: 5 * time.Minute,
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("restarted recorder: %v", err)
	}
	res, err = restarted.Sweep(ctx)
	if err != nil {
		t.Fatalf("restarted sweep at +10m: %v", err)
	}
	if res.Recorded != 0 || countDevicePredictions(t, b, activeDev) != 1 {
		t.Fatalf("minimum interval was violated after restart at +10m: res=%+v count=%d", res, countDevicePredictions(t, b, activeDev))
	}

	// At +15m (exact minimum interval), sweep picks up the pending seq=3 evidence.
	b.clock.Advance(5 * time.Minute)
	res, err = restarted.Sweep(ctx)
	if err != nil {
		t.Fatalf("sweep at +15m: %v", err)
	}
	if res.Recorded != 1 || countDevicePredictions(t, b, activeDev) != 2 {
		t.Fatalf("expected 2nd prediction at +15m: res=%+v count=%d", res, countDevicePredictions(t, b, activeDev))
	}
	latest, err := b.repo.LatestDevicePrediction(ctx, activeDev)
	if err != nil || latest.Record.Evidence == nil || latest.Record.Evidence.Sequence != 3 {
		t.Fatalf("expected 2nd prediction to reference seq=3: latest=%+v err=%v", latest, err)
	}

	// Advancing another 20m WITHOUT new evidence must not write redundant duplicate records.
	b.clock.Advance(20 * time.Minute)
	res, err = restarted.Sweep(ctx)
	if err != nil {
		t.Fatalf("idle sweep at +35m: %v", err)
	}
	if res.Recorded != 0 || countDevicePredictions(t, b, activeDev) != 2 {
		t.Fatalf("idle device without new evidence should not record duplicate prediction: res=%+v count=%d",
			res, countDevicePredictions(t, b, activeDev))
	}

	// Sending seq=4 at +35m (past minInterval) records immediately through Notify + drainPending.
	env4 := buildSignedTelemetryEnvelope(t, b, activeDev, activeKeys, 4, b.clock.Now(), "endpoint", degradedBatteryCondition())
	if _, err := b.repo.AcceptEvidence(ctx, env4); err != nil {
		t.Fatalf("AcceptEvidence seq=4: %v", err)
	}
	restarted.drainPending(ctx)
	if countDevicePredictions(t, b, activeDev) != 3 {
		t.Fatalf("expected 3rd prediction after seq=4 past minInterval, got %d", countDevicePredictions(t, b, activeDev))
	}
}

func TestPredictionRecorderIsolatesFailingDeviceAndLogsActionableReason(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	devA := "device:iso-alpha"
	devBad := "device:iso-bravo-corrupt"
	devC := "device:iso-charlie"
	keysA := enrollTestDevice(t, b, devA)
	keysBad := enrollTestDevice(t, b, devBad)
	keysC := enrollTestDevice(t, b, devC)

	t0 := b.clock.Now().UTC()
	for _, item := range []struct {
		id   string
		keys enrollmentKeys
	}{
		{devA, keysA},
		{devBad, keysBad},
		{devC, keysC},
	} {
		env := buildSignedTelemetryEnvelope(t, b, item.id, item.keys, 2, t0, "endpoint", degradedBatteryCondition())
		if _, err := b.repo.AcceptEvidence(ctx, env); err != nil {
			t.Fatalf("AcceptEvidence %s: %v", item.id, err)
		}
	}

	const rawSentinel = "SENSITIVE_RAW_PAYLOAD_DO_NOT_LOG"
	corruptPayload := []byte(`{"secret":"` + rawSentinel + `"`)
	if _, err := b.db.ExecContext(ctx, `UPDATE device_evidence SET payload_bytes=$1 WHERE deployment_id=$2 AND device_id=$3`,
		corruptPayload, b.repo.deploymentID, devBad); err != nil {
		t.Fatalf("corrupt payload for %s: %v", devBad, err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	recorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health:        HealthConfig{EvaluationReports: b.repo},
		MinInterval:   15 * time.Minute,
		SweepInterval: 5 * time.Minute,
		PageSize:      2, // exercises keyset pagination across 3 devices
		MaxPerSweep:   10,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("NewPredictionRecorder: %v", err)
	}

	res, err := recorder.Sweep(ctx)
	if err != nil {
		t.Fatalf("Sweep returned fatal error despite isolating failing device: %v", err)
	}
	if res.Recorded != 2 || res.Failed != 1 || res.HasMore {
		t.Fatalf("expected Recorded=2 Failed=1 HasMore=false, got %+v", res)
	}
	if countDevicePredictions(t, b, devA) != 1 {
		t.Fatalf("expected prediction for %s", devA)
	}
	if countDevicePredictions(t, b, devBad) != 0 {
		t.Fatalf("corrupt device %s should have 0 predictions", devBad)
	}
	if countDevicePredictions(t, b, devC) != 1 {
		t.Fatalf("failing %s blocked subsequent device %s", devBad, devC)
	}

	logs := logBuf.String()
	if strings.Contains(logs, rawSentinel) {
		t.Fatalf("failure log leaked raw payload bytes:\n%s", logs)
	}
	for _, want := range []string{
		`"event":"prediction_record_failed"`,
		`"device_id":"` + devBad + `"`,
		`"reason":"corrupt_telemetry_payload"`,
		`"action":"inspect stored device_evidence payloads`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("failure log missing %s:\n%s", want, logs)
		}
	}

	// Verify per-device timeout isolation and MaxPerSweep cursor advancement when
	// early devices fail: devD times out, devE still succeeds in the same sweep.
	devD := "device:iso-delta-slow"
	devE := "device:iso-echo-ok"
	keysD := enrollTestDevice(t, b, devD)
	keysE := enrollTestDevice(t, b, devE)
	for _, item := range []struct {
		id   string
		keys enrollmentKeys
	}{
		{devD, keysD},
		{devE, keysE},
	} {
		env := buildSignedTelemetryEnvelope(t, b, item.id, item.keys, 2, t0, "endpoint", degradedBatteryCondition())
		if _, err := b.repo.AcceptEvidence(ctx, env); err != nil {
			t.Fatalf("AcceptEvidence %s: %v", item.id, err)
		}
	}

	logBuf.Reset()
	timeoutRecorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health:        HealthConfig{EvaluationReports: b.repo},
		MinInterval:   15 * time.Minute,
		SweepInterval: 5 * time.Minute,
		PageSize:      2,
		MaxPerSweep:   2, // cap sweep to 2 devices (devBad + devD), then resume cursor for devE
		EvalTimeout:   40 * time.Millisecond,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("timeout recorder: %v", err)
	}
	origRecord := timeoutRecorder.recordDevice
	var slowCalls atomic.Int32
	timeoutRecorder.recordDevice = func(evalCtx context.Context, deviceID string) (bool, time.Time, error) {
		if deviceID == devD {
			slowCalls.Add(1)
			<-evalCtx.Done()
			return false, time.Time{}, evalCtx.Err()
		}
		return origRecord(evalCtx, deviceID)
	}

	res1, err := timeoutRecorder.Sweep(ctx)
	if err != nil {
		t.Fatalf("capped sweep 1: %v", err)
	}
	if res1.Failed != 2 || !res1.HasMore {
		t.Fatalf("expected capped sweep 1 to hit devBad+devD and report HasMore=true, got %+v", res1)
	}
	if slowCalls.Load() != 1 {
		t.Fatalf("expected slow device called once, got %d", slowCalls.Load())
	}
	if !strings.Contains(logBuf.String(), `"reason":"evaluation_timeout"`) {
		t.Fatalf("expected evaluation_timeout log entry:\n%s", logBuf.String())
	}

	// Second sweep resumes cursor past devD so devE is not starved by earlier failing devices!
	res2, err := timeoutRecorder.Sweep(ctx)
	if err != nil {
		t.Fatalf("capped sweep 2: %v", err)
	}
	if res2.Recorded != 1 || res2.Failed != 0 || res2.HasMore {
		t.Fatalf("expected sweep 2 to resume cursor and record devE, got %+v", res2)
	}
	if countDevicePredictions(t, b, devE) != 1 {
		t.Fatalf("expected %s to be recorded after cursor advancement", devE)
	}
}

func TestPredictionRecorderConfigValidation(t *testing.T) {
	if _, err := NewPredictionRecorder(nil, PredictionRecorderConfig{}); err == nil {
		t.Fatal("expected error for nil repository")
	}
	repo := &PostgresRepository{deploymentID: "deployment:validation"}
	for name, cfg := range map[string]PredictionRecorderConfig{
		"negative min interval":   {MinInterval: -time.Minute},
		"min interval over 1h":    {MinInterval: 61 * time.Minute},
		"negative sweep interval": {SweepInterval: -time.Second},
		"sweep interval over 1h":  {SweepInterval: 2 * time.Hour},
		"page size too large":     {PageSize: MaxPredictionPageSize + 1},
		"negative page size":      {PageSize: -1},
		"negative max per sweep":  {MaxPerSweep: -1},
		"negative eval timeout":   {EvalTimeout: -time.Second},
		"negative sweep timeout":  {SweepTimeout: -time.Second},
		"negative max evidence":   {Health: HealthConfig{MaxEvidenceAge: -time.Second}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewPredictionRecorder(repo, cfg); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

// A page query that fails after earlier pages must not discard their progress:
// the next sweep resumes after the last processed device.
func TestPredictionRecorderSweepResumesAfterPageQueryFailure(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	t0 := b.clock.Now().UTC()
	devices := []string{"device:resume-a", "device:resume-b", "device:resume-c"}
	for _, id := range devices {
		keys := enrollTestDevice(t, b, id)
		if _, err := b.repo.AcceptEvidence(ctx, buildSignedTelemetryEnvelope(t, b, id, keys, 2, t0, "endpoint", degradedBatteryCondition())); err != nil {
			t.Fatalf("AcceptEvidence %s: %v", id, err)
		}
	}
	recorder, err := NewPredictionRecorder(b.repo, PredictionRecorderConfig{
		Health: HealthConfig{EvaluationReports: b.repo}, MinInterval: 15 * time.Minute, SweepInterval: 5 * time.Minute,
		PageSize: 1, MaxPerSweep: 10, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	broken := false
	recorder.recordDevice = func(ctx context.Context, deviceID string) (bool, time.Time, error) {
		seen = append(seen, deviceID)
		if !broken {
			// The next page query reads this table and fails.
			if _, err := b.db.ExecContext(ctx, `ALTER TABLE device_lifecycle_events RENAME TO lifecycle_events_hidden`); err != nil {
				t.Fatal(err)
			}
			broken = true
		}
		return false, time.Time{}, nil
	}
	if _, err := recorder.Sweep(ctx); err == nil {
		t.Fatal("sweep with an unreadable table reported success")
	}
	if _, err := b.db.ExecContext(ctx, `ALTER TABLE lifecycle_events_hidden RENAME TO device_lifecycle_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := recorder.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, devices) {
		t.Fatalf("sweeps processed %v, want each device once in order %v", seen, devices)
	}
}
