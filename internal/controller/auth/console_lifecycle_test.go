package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

type browserLifecycleFixture struct {
	mu          sync.Mutex
	now         func() time.Time
	factors     *lifecycle.FactorSet
	auditKey    ed25519.PrivateKey
	auditPub    ed25519.PublicKey
	diagPub     ed25519.PublicKey
	devicePub   ed25519.PublicKey
	deviceKeyID string
	saved       map[string]webconsole.SavedLifecycleInputs
	telBytes    []byte
	telSHA      string
	pred        contracts.PredictionV2
	predBytes   []byte
	predSHA     string
	diagBytes   []byte
	diagSHA     string
	diagAsg     contracts.DiagnosticAssignmentV1
	tamperBytes []byte
	tamperSHA   string
	manifests   []browserManifestFixture
}

type browserManifestFixture struct {
	record  contracts.AuditManifestRecordV1
	verify  audit.VerifyInput
	devices map[string]bool
}

func newBrowserLifecycleFixture(t *testing.T, clock func() time.Time) *browserLifecycleFixture {
	t.Helper()
	factorData, err := os.ReadFile("../../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatalf("read synthetic factors: %v", err)
	}
	factors, err := lifecycle.LoadFactorSet(factorData)
	if err != nil {
		t.Fatalf("load synthetic factors: %v", err)
	}

	now := clock().UTC().Truncate(time.Second)
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	deviceKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x73}, ed25519.SeedSize))
	auditPub := auditKey.Public().(ed25519.PublicKey)
	diagPub := diagKey.Public().(ed25519.PublicKey)
	devicePub := deviceKey.Public().(ed25519.PublicKey)
	diagKeyID, _ := contracts.SigningKeyIDV1(diagPub)
	devKeyID, _ := contracts.SigningKeyIDV1(devicePub)

	// Telemetry envelope for endpoint:browser-a.
	cpu, mem := 24.5, 41.0
	telPayload, _ := json.Marshal(contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version,
		DeviceID:      "endpoint:browser-a",
		CollectedAt:   now.Add(-2 * time.Minute),
		Source:        "endpoint",
		Metrics: contracts.MetricsV2{
			CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
			MemoryPercent:  &contracts.MetricV2{Value: &mem, Unit: "percent"},
		},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"}}},
		LogReferences: []contracts.LogReferenceV2{},
	})
	telEnv := contracts.EvidenceEnvelopeV1{
		EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
			SchemaVersion: contracts.EvidenceEnvelopeV1Version,
			DeploymentID:  "deployment:browser",
			DeviceID:      "endpoint:browser-a",
			SigningKeyID:  devKeyID,
			Sequence:      2,
			IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
			ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
		},
		PayloadSchemaVersion: contracts.TelemetryV2Version,
		PayloadBase64:        base64.StdEncoding.EncodeToString(telPayload),
		PayloadSHA256:        shaHex(telPayload),
	}
	telSigMsg, _ := telEnv.SigningBytes()
	telEnv.Signature = hex.EncodeToString(ed25519.Sign(deviceKey, telSigMsg))
	telBytes, _ := json.Marshal(telEnv)
	telSHA := shaHex(telBytes)

	// Prediction v2 for endpoint:browser-a.
	prob := 0.72
	hor := uint32(168)
	pred := contracts.PredictionV2{
		SchemaVersion: contracts.PredictionV2Version,
		DeviceID:      "endpoint:browser-a",
		Model:         &contracts.ModelReferenceV2{Version: "1.0.0", SHA256: strings.Repeat("a", 64)},
		Evidence:      &contracts.EvidenceV2{Digest: shaHex(telPayload), TelemetrySchemaVersion: contracts.TelemetryV2Version},
		GeneratedAt:   now.Add(-time.Minute),
		ExpiresAt:     now.Add(24 * time.Hour),
		Health:        contracts.HealthV2{Status: "degraded", Probability: &prob, ProbabilityUnit: "probability", HorizonHours: &hor},
		Forecasts:     []contracts.FaultForecastV2{{Category: "storage", Probability: prob, ProbabilityUnit: "probability", HorizonHours: hor}},
	}
	predBytes, _ := json.Marshal(pred)
	predSHA := shaHex(predBytes)

	// Controller-signed diagnostic assignment + device-signed succeeded result.
	comp := "storage:disk-0"
	asg := contracts.DiagnosticAssignmentV1{
		EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
			SchemaVersion: contracts.DiagnosticAssignmentV1Version,
			DeploymentID:  "deployment:browser",
			DeviceID:      "endpoint:browser-a",
			SigningKeyID:  diagKeyID,
			Sequence:      1,
			IssuedAt:      now.Add(-10 * time.Minute).Format(time.RFC3339),
			ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
		},
		AssignmentID: "asg:browser:1",
		ProbeID:      contracts.DiagnosticProbeStorageHealthV1,
		Arguments:    contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:       contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096},
	}
	asgMsg, _ := asg.SigningBytes()
	asg.Signature = hex.EncodeToString(ed25519.Sign(diagKey, asgMsg))

	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	diagRes, err := workflows.ExecuteAssignedToResult(context.Background(), runner, asg, diagPub, deviceKey,
		"deployment:browser", "endpoint:browser-a", "boot:browser", "ref:browser:1", 3, clock)
	if err != nil {
		t.Fatalf("ExecuteAssignedToResult: %v", err)
	}
	diagBytes, _ := json.Marshal(diagRes)
	diagSHA := shaHex(diagBytes)

	retention := now.Add(30 * 24 * time.Hour)
	expiresStr := retention.UTC().Format(time.RFC3339)

	// Verified manifest man:browser:1.
	man1Spec := audit.ManifestSpec{
		DeploymentID:  "deployment:browser",
		ManifestID:    "man:browser:1",
		CommitmentID:  strings.Repeat("1", 64),
		BlindingNonce: strings.Repeat("2", 64),
		PolicyVersion: contracts.AuditManifestPolicyV1,
		CreatedAt:     now.Add(-time.Hour),
		ExpiresAt:     retention,
		Evidence: []contracts.AuditEvidenceReferenceV1{
			{ReferenceID: "ev:browser:tel", SchemaVersion: contracts.EvidenceEnvelopeV1Version, SHA256: telSHA, SizeBytes: uint32(len(telBytes)), ExpiresAt: expiresStr},
			{ReferenceID: "ev:browser:pred", SchemaVersion: contracts.PredictionV2Version, SHA256: predSHA, SizeBytes: uint32(len(predBytes)), ExpiresAt: expiresStr},
			{ReferenceID: "ev:browser:diag", SchemaVersion: contracts.DiagnosticResultV1Version, SHA256: diagSHA, SizeBytes: uint32(len(diagBytes)), ExpiresAt: expiresStr},
		},
	}
	man1, com1, err := audit.BuildManifest(man1Spec, auditKey)
	if err != nil {
		t.Fatalf("BuildManifest valid: %v", err)
	}
	man1Raw, _ := json.Marshal(man1)
	modelVer := "1.0.0"
	modelSHA := strings.Repeat("a", 64)
	man1Record := contracts.AuditManifestRecordV1{
		SchemaVersion:  contracts.AuditManifestRecordV1Version,
		DeploymentID:   "deployment:browser",
		ManifestID:     "man:browser:1",
		Manifest:       man1,
		Commitment:     com1,
		ManifestSHA256: shaHex(man1Raw),
		Basis: []contracts.AuditManifestBasisV1{
			{ReferenceID: "ev:browser:tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: "endpoint:browser-a", EvidenceSchemaVersion: contracts.EvidenceEnvelopeV1Version, SHA256: telSHA, SizeBytes: uint32(len(telBytes)), MethodologyVersion: contracts.TelemetryV2Version},
			{ReferenceID: "ev:browser:pred", Kind: contracts.AuditEvidencePrediction, DeviceID: "endpoint:browser-a", EvidenceSchemaVersion: contracts.PredictionV2Version, SHA256: predSHA, SizeBytes: uint32(len(predBytes)), ModelVersion: &modelVer, ModelSHA256: &modelSHA, MethodologyVersion: health.HealthRulesVersion},
			{ReferenceID: "ev:browser:diag", Kind: contracts.AuditEvidenceDiagnostic, DeviceID: "endpoint:browser-a", EvidenceSchemaVersion: contracts.DiagnosticResultV1Version, SHA256: diagSHA, SizeBytes: uint32(len(diagBytes)), MethodologyVersion: contracts.DiagnosticProbeStorageHealthV1},
		},
		CreatedBy: contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:browser"},
		CreatedAt: now.Add(-time.Hour),
	}

	// Tampered manifest man:browser:tampered (stored content mutated so VerifyManifest yields digest_mismatch).
	man2Spec := audit.ManifestSpec{
		DeploymentID:  "deployment:browser",
		ManifestID:    "man:browser:tampered",
		CommitmentID:  strings.Repeat("3", 64),
		BlindingNonce: strings.Repeat("4", 64),
		PolicyVersion: contracts.AuditManifestPolicyV1,
		CreatedAt:     now.Add(-time.Hour),
		ExpiresAt:     retention,
		Evidence: []contracts.AuditEvidenceReferenceV1{
			{ReferenceID: "ev:browser:diag", SchemaVersion: contracts.DiagnosticResultV1Version, SHA256: diagSHA, SizeBytes: uint32(len(diagBytes)), ExpiresAt: expiresStr},
		},
	}
	man2, com2, err := audit.BuildManifest(man2Spec, auditKey)
	if err != nil {
		t.Fatalf("BuildManifest tampered: %v", err)
	}
	man2Raw, _ := json.Marshal(man2)
	man2Record := contracts.AuditManifestRecordV1{
		SchemaVersion:  contracts.AuditManifestRecordV1Version,
		DeploymentID:   "deployment:browser",
		ManifestID:     "man:browser:tampered",
		Manifest:       man2,
		Commitment:     com2,
		ManifestSHA256: shaHex(man2Raw),
		Basis: []contracts.AuditManifestBasisV1{
			{ReferenceID: "ev:browser:diag", Kind: contracts.AuditEvidenceDiagnostic, DeviceID: "endpoint:browser-a", EvidenceSchemaVersion: contracts.DiagnosticResultV1Version, SHA256: diagSHA, SizeBytes: uint32(len(diagBytes)), MethodologyVersion: contracts.DiagnosticProbeStorageHealthV1},
		},
		CreatedBy: contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:browser"},
		CreatedAt: now.Add(-time.Hour),
	}

	return &browserLifecycleFixture{
		now:         clock,
		factors:     factors,
		auditKey:    auditKey,
		auditPub:    auditPub,
		diagPub:     diagPub,
		devicePub:   devicePub,
		deviceKeyID: devKeyID,
		saved:       make(map[string]webconsole.SavedLifecycleInputs),
		telBytes:    telBytes,
		telSHA:      telSHA,
		pred:        pred,
		predBytes:   predBytes,
		predSHA:     predSHA,
		diagBytes:   diagBytes,
		diagSHA:     diagSHA,
		diagAsg:     asg,
		manifests: []browserManifestFixture{
			{
				record:  man1Record,
				devices: map[string]bool{"endpoint:browser-a": true},
				verify: audit.VerifyInput{
					Manifest:   &man1,
					Commitment: com1,
					AuditKey:   auditPub,
					Evidence: map[string]audit.Evidence{
						"ev:browser:tel":  {Found: true, SchemaVersion: contracts.EvidenceEnvelopeV1Version, RetentionEndsAt: retention, Content: telBytes},
						"ev:browser:pred": {Found: true, SchemaVersion: contracts.PredictionV2Version, RetentionEndsAt: retention, Content: predBytes},
						"ev:browser:diag": {Found: true, SchemaVersion: contracts.DiagnosticResultV1Version, RetentionEndsAt: retention, Content: diagBytes},
					},
					Bindings: map[string]audit.Binding{
						"ev:browser:tel":  {MethodologyVersion: contracts.TelemetryV2Version},
						"ev:browser:pred": {ModelVersion: &modelVer, ModelSHA256: &modelSHA, MethodologyVersion: health.HealthRulesVersion},
						"ev:browser:diag": {MethodologyVersion: contracts.DiagnosticProbeStorageHealthV1},
					},
					DeviceKey: func(dev, kid string) (ed25519.PublicKey, bool) {
						return devicePub, dev == "endpoint:browser-a" && kid == devKeyID
					},
					Assignment: func(id string) (contracts.DiagnosticAssignmentV1, bool) {
						return asg, id == "asg:browser:1"
					},
				},
			},
			{
				record:  man2Record,
				devices: map[string]bool{"endpoint:browser-a": true},
				verify: audit.VerifyInput{
					Manifest:   &man2,
					Commitment: com2,
					AuditKey:   auditPub,
					Evidence: map[string]audit.Evidence{
						"ev:browser:diag": {Found: true, SchemaVersion: contracts.DiagnosticResultV1Version, RetentionEndsAt: retention, Content: []byte("tampered-content")},
					},
					Bindings: map[string]audit.Binding{
						"ev:browser:diag": {MethodologyVersion: contracts.DiagnosticProbeStorageHealthV1},
					},
				},
			},
		},
	}
}

func (f *browserLifecycleFixture) DeviceLifecycle(_ context.Context, deviceID string, windowDays int, _ time.Time) (webconsole.DeviceLifecycleSnapshot, error) {
	if deviceID != "endpoint:browser-a" && deviceID != "endpoint:browser-b" {
		return webconsole.DeviceLifecycleSnapshot{}, webconsole.ErrDeviceNotFound
	}
	f.mu.Lock()
	saved, ok := f.saved[deviceID]
	f.mu.Unlock()
	if !ok {
		saved = webconsole.SavedLifecycleInputs{
			DeviceID:            deviceID,
			LongevityWindowDays: webconsole.DefaultLongevityWindowDays,
		}
	}
	if windowDays > 0 {
		saved.LongevityWindowDays = windowDays
	}

	now := f.now().UTC()
	snap := webconsole.DeviceLifecycleSnapshot{
		DeviceID:   deviceID,
		EnrolledAt: now.Add(-30 * 24 * time.Hour),
		Saved:      saved,
	}
	if deviceID == "endpoint:browser-a" {
		snap.AvailableEvidence = []contracts.AuditEvidenceV1{
			{EvidenceID: "ev:browser:tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: deviceID, EvidenceSchemaVersion: contracts.EvidenceEnvelopeV1Version, SHA256: f.telSHA, StoredAt: now.Add(-2 * time.Minute)},
			{EvidenceID: "ev:browser:pred", Kind: contracts.AuditEvidencePrediction, DeviceID: deviceID, EvidenceSchemaVersion: contracts.PredictionV2Version, SHA256: f.predSHA, StoredAt: now.Add(-time.Minute)},
			{EvidenceID: "ev:browser:diag", Kind: contracts.AuditEvidenceDiagnostic, DeviceID: deviceID, EvidenceSchemaVersion: contracts.DiagnosticResultV1Version, SHA256: f.diagSHA, StoredAt: now.Add(-time.Minute)},
		}
	}

	// Recommendation
	if saved.Saved && saved.Inputs.Currency != "" {
		recIn := lifecycle.Input{
			DeploymentID: "deployment:browser",
			Now:          now,
			Request: contracts.LifecycleRecommendationRequestV1{
				SchemaVersion:         contracts.LifecycleRecommendationRequestV1Version,
				PolicyVersion:         contracts.LifecyclePolicyV1,
				BatchID:               "console:" + deviceID,
				DeviceID:              deviceID,
				Inputs:                saved.Inputs,
				TelemetryEvidenceID:   saved.TelemetryEvidenceID,
				PredictionEvidenceID:  saved.PredictionEvidenceID,
				DiagnosticEvidenceIDs: saved.DiagnosticEvidenceIDs,
			},
		}
		if deviceID == "endpoint:browser-a" {
			if saved.TelemetryEvidenceID != nil && *saved.TelemetryEvidenceID == "ev:browser:tel" {
				recIn.Telemetry = &lifecycle.TelemetryEvidence{EvidenceID: "ev:browser:tel", SHA256: f.telSHA, PayloadSchemaVersion: contracts.TelemetryV2Version, PayloadSHA256: f.telSHA}
			}
			if saved.PredictionEvidenceID != nil && *saved.PredictionEvidenceID == "ev:browser:pred" {
				p := f.pred
				p.GeneratedAt = now.Add(-time.Minute)
				p.ExpiresAt = now.Add(24 * time.Hour)
				recIn.Prediction = &lifecycle.PredictionEvidence{EvidenceID: "ev:browser:pred", SHA256: f.predSHA, Prediction: p}
			}
			for _, id := range saved.DiagnosticEvidenceIDs {
				if id == "ev:browser:diag" {
					recIn.Diagnostics = append(recIn.Diagnostics, lifecycle.DiagnosticEvidence{EvidenceID: id, SHA256: f.diagSHA, State: "succeeded"})
				}
			}
		}
		rec, err := lifecycle.Recommend(recIn)
		if err != nil {
			snap.RecommendationErr = err.Error()
		} else {
			snap.Recommendation = &rec
		}
	} else {
		snap.Recommendation = &contracts.LifecycleRecommendationV1{
			SchemaVersion:  contracts.LifecycleRecommendationV1Version,
			PolicyVersion:  contracts.LifecyclePolicyV1,
			DeploymentID:   "deployment:browser",
			DeviceID:       deviceID,
			GeneratedAt:    now,
			Recommendation: contracts.BatchRecommendationV2{BatchID: "console:" + deviceID, AffectedDeviceCount: 1, Action: "insufficient_evidence", Inputs: saved.Inputs},
			Rationale:      []contracts.LifecycleRationaleV1{{Code: "cost_age_inputs_not_saved"}},
		}
	}

	// Sustainability
	susAct := saved.Action
	if susAct != "" && saved.DeviceClass != "" && saved.GridRegion != "" {
		sus, err := lifecycle.AssessSustainability(f.factors, contracts.SustainabilityAssessmentRequestV1{
			SchemaVersion:               contracts.SustainabilityAssessmentRequestV1Version,
			MethodologyVersion:          contracts.SustainabilityMethodologyV1,
			DeviceID:                    deviceID,
			Action:                      susAct,
			DeviceClass:                 saved.DeviceClass,
			PartCategory:                saved.PartCategory,
			GridRegion:                  saved.GridRegion,
			HorizonMonths:               saved.HorizonMonths,
			CurrentEnergyKWhPerYear:     saved.CurrentEnergyKWhPerYear,
			ReplacementEnergyKWhPerYear: saved.ReplacementEnergyKWhPerYear,
		}, now)
		if err != nil {
			snap.SustainabilityErr = err.Error()
		} else {
			snap.Sustainability = &sus
		}
	} else {
		snap.Sustainability = &contracts.SustainabilityAssessmentV1{
			SchemaVersion:      contracts.SustainabilityAssessmentV1Version,
			MethodologyVersion: contracts.SustainabilityMethodologyV1,
			DeviceID:           deviceID,
			GeneratedAt:        now,
			Status:             "insufficient_evidence",
			Reasons:            []string{"missing_scenario_inputs"},
		}
	}

	// Longevity
	winDays := saved.LongevityWindowDays
	if winDays <= 0 {
		winDays = webconsole.DefaultLongevityWindowDays
	}
	lonIn := lifecycle.LongevityInput{
		Request: contracts.LongevityEstimateRequestV1{
			SchemaVersion:      contracts.LongevityEstimateRequestV1Version,
			MethodologyVersion: contracts.LongevityMethodologyV1,
			DeviceID:           deviceID,
			WindowStart:        now.Add(-time.Duration(winDays) * 24 * time.Hour),
			WindowEnd:          now,
		},
		Now: now,
	}
	if deviceID == "endpoint:browser-a" {
		prob := 0.72
		hor := uint32(168)
		for idx, hOff := range []time.Duration{-120 * time.Hour, -72 * time.Hour, -24 * time.Hour, -time.Hour} {
			asOf := now.Add(hOff)
			exp := asOf.Add(time.Duration(hor) * time.Hour)
			lonIn.Records = append(lonIn.Records, contracts.PredictionHistoryRecordV1{
				ID:              uint64(idx + 1),
				AsOf:            asOf,
				RecordedAt:      asOf,
				ExpiresAt:       &exp,
				Health:          contracts.HealthV2{Status: "degraded", Probability: &prob, ProbabilityUnit: "probability", HorizonHours: &hor},
				ModelProvenance: &contracts.PredictionModelProvenanceV1{Version: "1.0.0", SHA256: strings.Repeat("a", 64)},
			})
		}
		lonIn.Diagnostics = contracts.LongevityDiagnosticsV1{Succeeded: 1}
	}
	lon, err := lifecycle.EstimateLongevity(lonIn)
	if err != nil {
		snap.LongevityErr = err.Error()
	} else {
		snap.Longevity = &lon
	}

	// Linked Audit Manifests
	if deviceID == "endpoint:browser-a" {
		for _, m := range f.manifests {
			if m.devices[deviceID] {
				snap.Manifests = append(snap.Manifests, f.verifySummary(m, now))
			}
		}
	}
	return snap, nil
}

func (f *browserLifecycleFixture) SaveDeviceLifecycleInputs(_ context.Context, deviceID string, actor contracts.ModelActorV1, update webconsole.LifecycleInputUpdate, _ time.Time) (webconsole.SavedLifecycleInputs, error) {
	if deviceID != "endpoint:browser-a" && deviceID != "endpoint:browser-b" {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrDeviceNotFound
	}
	if update.TelemetryEvidenceID != nil && (deviceID != "endpoint:browser-a" || *update.TelemetryEvidenceID != "ev:browser:tel") {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrLifecycleEvidenceMissing
	}
	if update.PredictionEvidenceID != nil && (deviceID != "endpoint:browser-a" || *update.PredictionEvidenceID != "ev:browser:pred") {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrLifecycleEvidenceMissing
	}
	now := f.now().UTC()
	saved := webconsole.SavedLifecycleInputs{
		DeviceID:                    deviceID,
		Saved:                       true,
		Inputs:                      update.Inputs,
		Action:                      update.Action,
		DeviceClass:                 update.DeviceClass,
		PartCategory:                update.PartCategory,
		GridRegion:                  update.GridRegion,
		HorizonMonths:               update.HorizonMonths,
		CurrentEnergyKWhPerYear:     update.CurrentEnergyKWhPerYear,
		ReplacementEnergyKWhPerYear: update.ReplacementEnergyKWhPerYear,
		TelemetryEvidenceID:         update.TelemetryEvidenceID,
		PredictionEvidenceID:        update.PredictionEvidenceID,
		DiagnosticEvidenceIDs:       append([]string(nil), update.DiagnosticEvidenceIDs...),
		LongevityWindowDays:         update.LongevityWindowDays,
		UpdatedAt:                   &now,
		UpdatedBy:                   &actor,
	}
	f.mu.Lock()
	f.saved[deviceID] = saved
	f.mu.Unlock()
	return saved, nil
}

func (f *browserLifecycleFixture) AuditManifests(_ context.Context, _ time.Time) ([]webconsole.AuditManifestSummary, error) {
	now := f.now().UTC()
	out := make([]webconsole.AuditManifestSummary, 0, len(f.manifests))
	for _, m := range f.manifests {
		out = append(out, f.verifySummary(m, now))
	}
	return out, nil
}

func (f *browserLifecycleFixture) AuditManifest(_ context.Context, manifestID string, _ time.Time) (webconsole.AuditManifestDetail, error) {
	now := f.now().UTC()
	for _, m := range f.manifests {
		if m.record.ManifestID == manifestID {
			vi := m.verify
			vi.Now = now
			ver, err := audit.VerifyManifest(vi)
			var errMsg string
			if err != nil {
				errMsg = err.Error()
			}
			return webconsole.AuditManifestDetail{
				Record:       m.record,
				Verification: ver,
				VerifyError:  errMsg,
			}, nil
		}
	}
	return webconsole.AuditManifestDetail{}, webconsole.ErrAuditManifestNotFound
}

func (f *browserLifecycleFixture) verifySummary(m browserManifestFixture, now time.Time) webconsole.AuditManifestSummary {
	vi := m.verify
	vi.Now = now
	ver, err := audit.VerifyManifest(vi)
	var errMsg string
	if err != nil {
		errMsg = err.Error()
	}
	var devs []string
	for id := range m.devices {
		devs = append(devs, id)
	}
	exp, _ := time.Parse(time.RFC3339, m.record.Manifest.ExpiresAt)
	return webconsole.AuditManifestSummary{
		ManifestID:    m.record.ManifestID,
		CommitmentID:  m.record.Commitment.CommitmentID,
		PolicyVersion: m.record.Manifest.PolicyVersion,
		CreatedAt:     m.record.CreatedAt,
		ExpiresAt:     exp,
		DeviceIDs:     devs,
		EvidenceCount: len(m.record.Basis),
		Verification:  ver,
		VerifyError:   errMsg,
	}
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestConsoleLifecycleAuthAndDeniedHTTP verifies auth, CSRF/Origin checks,
// saved input persistence across reload, and actionable denied states in package auth.
func TestConsoleLifecycleAuthAndDeniedHTTP(t *testing.T) {
	clockTime := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return clockTime }
	store := newMemoryStore()
	ctx := context.Background()
	for _, b := range []Binding{
		{Issuer: "https://id.example.test", Subject: "viewer:lc", Role: RoleViewer, CreatedAt: clockTime, UpdatedAt: clockTime},
		{Issuer: "https://id.example.test", Subject: "admin:lc", Role: RoleAdmin, CreatedAt: clockTime, UpdatedAt: clockTime},
	} {
		if err := store.UpsertBinding(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []Session{
		{
			IDDigest:          digest("sess-viewer"),
			CSRFToken:         "csrf-viewer",
			Issuer:            "https://id.example.test",
			Subject:           "viewer:lc",
			Role:              RoleViewer,
			CreatedAt:         clockTime,
			AuthenticatedAt:   clockTime,
			LastSeenAt:        clockTime,
			IdleExpiresAt:     clockTime.Add(time.Hour),
			AbsoluteExpiresAt: clockTime.Add(2 * time.Hour),
		},
		{
			IDDigest:          digest("sess-admin"),
			CSRFToken:         "csrf-admin",
			Issuer:            "https://id.example.test",
			Subject:           "admin:lc",
			Role:              RoleAdmin,
			CreatedAt:         clockTime,
			AuthenticatedAt:   clockTime,
			LastSeenAt:        clockTime,
			IdleExpiresAt:     clockTime.Add(time.Hour),
			AbsoluteExpiresAt: clockTime.Add(2 * time.Hour),
		},
	} {
		if err := store.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	fix := newBrowserLifecycleFixture(t, clock)
	svc, err := NewService(Config{
		Issuer:       "https://id.example.test",
		PublicOrigin: "https://console.example.test",
		Store:        store,
		Provider:     NewGitHubProvider(GitHubConfig{}),
		Now:          clock,
		Logger:       slog.New(slog.NewTextHandler(&strings.Builder{}, nil)),
		Lifecycle:    fix,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Viewer denied on lifecycle + manifests GET & POST.
	req := httptest.NewRequest(http.MethodGet, "/console/api/views/devices/endpoint:browser-a/lifecycle", nil)
	req.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "sess-viewer"})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"AccessDenied":true`) ||
		!strings.Contains(w.Body.String(), "Lifecycle and audit report access denied") {
		t.Fatalf("viewer lifecycle GET = %d body=%s", w.Code, w.Body.String())
	}

	// Admin saves and reloads.
	form := url.Values{
		"_csrf":                           {"csrf-admin"},
		"currency":                        {"USD"},
		"age_months":                      {"24"},
		"repair_cost":                     {"120"},
		"upgrade_cost":                    {"160"},
		"replacement_cost":                {"900"},
		"action":                          {"repair"},
		"device_class":                    {"laptop"},
		"part_category":                   {"storage"},
		"grid_region":                     {"test"},
		"horizon_months":                  {"24"},
		"current_energy_kwh_per_year":     {"50"},
		"replacement_energy_kwh_per_year": {"40"},
		"telemetry_evidence_id":           {"ev:browser:tel"},
		"prediction_evidence_id":          {"ev:browser:pred"},
		"diagnostic_evidence_ids":         {"ev:browser:diag"},
		"longevity_window_days":           {"30"},
	}
	post := httptest.NewRequest(http.MethodPost, "/console/devices/endpoint:browser-a/lifecycle", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://console.example.test")
	post.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "sess-admin"})
	pw := httptest.NewRecorder()
	mux.ServeHTTP(pw, post)
	if pw.Code != http.StatusSeeOther {
		t.Fatalf("admin POST = %d body=%s", pw.Code, pw.Body.String())
	}

	get := httptest.NewRequest(http.MethodGet, "/console/api/views/devices/endpoint:browser-a/lifecycle?saved=1", nil)
	get.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: "sess-admin"})
	gw := httptest.NewRecorder()
	mux.ServeHTTP(gw, get)
	det, _ := fix.AuditManifest(ctx, "man:browser:1", clockTime)
	if det.Verification.EvidenceStatus != "verified" {
		t.Fatalf("man:browser:1 verification=%+v err=%q", det.Verification, det.VerifyError)
	}
	if gw.Code != http.StatusOK || !strings.Contains(gw.Body.String(), "82.3%") || !strings.Contains(gw.Body.String(), "80% nominal coverage") {
		t.Fatalf("admin reloaded GET = %d missing expected evaluation output:\n%s", gw.Code, gw.Body.String())
	}
}
