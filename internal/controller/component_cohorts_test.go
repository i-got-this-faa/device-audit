package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

func TestComponentCohortsHTTPIntegrationDeduplicationMetadataAndRestart(t *testing.T) {
	b := newForecastDiagnosticBed(t, "dev-pm-1", "dev-pm-2", "dev-pm-3", "dev-wd-1", "dev-wd-2", "dev-no-inv")
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x52}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:cohort"}

	setInventory := func(dev string, at time.Time, rev uint64, inv contracts.InventoryV2) {
		t.Helper()
		_, err := b.repo.UpdateInventory(ctx, contracts.InventoryUpdateV1{
			SchemaVersion:    contracts.InventoryUpdateV1Version,
			DeviceID:         dev,
			ExpectedRevision: rev,
			ObservedAt:       at,
			SourceReference:  "inventory:test",
			Inventory:        inv,
		}, actor.Issuer, actor.Subject)
		if err != nil {
			t.Fatalf("UpdateInventory(%s): %v", dev, err)
		}
	}

	pmInv := contracts.InventoryV2{
		GroupID:          "lab-east",
		NetworkSegmentID: "vlan-10",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Model: "Samsung PM9A3"},
			{ID: "battery:0", Type: "battery", Model: "Dell-97Wh"},
		},
	}
	invTime := b.startDay.AddDate(0, 0, 1)
	setInventory("dev-pm-1", invTime, 0, pmInv)
	setInventory("dev-pm-2", invTime, 0, pmInv)
	setInventory("dev-pm-3", invTime, 0, pmInv)
	setInventory("dev-wd-1", invTime, 0, contracts.InventoryV2{
		GroupID:          "lab-east",
		NetworkSegmentID: "vlan-10",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Model: "WD SN840"},
			{ID: "storage:disk-1", Type: "storage", Model: "WD SN840"},
			{ID: "fan-0", Type: "fan", Model: ""}, // missing model metadata
		},
	})
	setInventory("dev-wd-2", invTime, 0, contracts.InventoryV2{
		GroupID:          "lab-east",
		NetworkSegmentID: "vlan-10",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Model: "WD SN840"},
		},
	})
	// dev-no-inv intentionally has no inventory revisions.

	baseStart := b.startDay.AddDate(0, 0, 26)
	baseEnd := b.startDay.AddDate(0, 0, 27).Add(30 * time.Minute)
	winStart := baseEnd
	winEnd := b.startDay.AddDate(0, 0, 27).Add(2 * time.Hour)

	// Baseline failure on dev-pm-3 inside [baseStart, baseEnd).
	baseEvalAt := b.startDay.AddDate(0, 0, 27).Add(10 * time.Minute)
	b.clock.Advance(baseEvalAt.Sub(b.clock.Now()))
	baseEval3, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, "dev-pm-3", baseEvalAt, makeSMARTMapReader(forecastDegradedSMART))
	if err != nil || baseEval3.Prediction == nil {
		t.Fatalf("evaluateAndRecordDeviceHealth(dev-pm-3): %v", err)
	}
	if _, err := b.repo.TriggerForecastDiagnostics(ctx, "dev-pm-3", diagKey, workflows.Actor(actor)); err != nil {
		t.Fatal(err)
	}
	poll3Base, err := b.repo.PollDiagnosticAssignments(ctx, "dev-pm-3", time.Minute)
	if err != nil || len(poll3Base.Assignments) != 1 {
		t.Fatalf("poll baseline dev-pm-3: %+v err=%v", poll3Base, err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","smart":"degraded"}`), nil
	})
	res3Base, err := workflows.ExecuteAssignedToResult(ctx, runner, poll3Base.Assignments[0], diagKey.Public().(ed25519.PublicKey), b.devices["dev-pm-3"].signing,
		b.repo.deploymentID, "dev-pm-3", "boot:pm3:base", "ref:pm3:base", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, res3Base); err != nil {
		t.Fatal(err)
	}

	// Current window [winStart, winEnd).
	curEvalAt := b.startDay.AddDate(0, 0, 27).Add(45 * time.Minute)
	b.clock.Advance(curEvalAt.Sub(b.clock.Now()))

	runCorroboratedStorageDiag := func(dev, ref string, payload []byte) contracts.DiagnosticResultV1 {
		t.Helper()
		if _, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, dev, curEvalAt, makeSMARTMapReader(forecastDegradedSMART)); err != nil {
			t.Fatalf("eval(%s): %v", dev, err)
		}
		if _, err := b.repo.TriggerForecastDiagnostics(ctx, dev, diagKey, workflows.Actor(actor)); err != nil {
			t.Fatalf("trigger(%s): %v", dev, err)
		}
		poll, err := b.repo.PollDiagnosticAssignments(ctx, dev, time.Minute)
		if err != nil || len(poll.Assignments) != 1 {
			t.Fatalf("poll(%s): %+v err=%v", dev, poll, err)
		}
		r := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) { return payload, nil })
		res, err := workflows.ExecuteAssignedToResult(ctx, r, poll.Assignments[0], diagKey.Public().(ed25519.PublicKey), b.devices[dev].signing,
			b.repo.deploymentID, dev, "boot:"+dev, ref, 30, b.clock.Now)
		if err != nil {
			t.Fatalf("exec(%s): %v", dev, err)
		}
		if _, _, err := b.repo.SubmitDiagnosticResult(ctx, res); err != nil {
			t.Fatalf("submit(%s): %v", dev, err)
		}
		return res
	}

	diagPayload1 := []byte(`{"schema_version":"device-audit.probe-evidence.v1","sector_errors":19}`)
	_ = runCorroboratedStorageDiag("dev-pm-1", "ref:pm1:cur", diagPayload1)
	_ = runCorroboratedStorageDiag("dev-pm-2", "ref:pm2:cur", []byte(`{"schema_version":"device-audit.probe-evidence.v1","sector_errors":8}`))

	// Submit a duplicate manual diagnostic assignment referencing the exact same
	// evidence digest as dev-pm-1's triggered diagnostic to verify report deduplication,
	// and bind dev-pm-1's triggered diagnostic to an audit_evidence + audit_manifest record.
	links1, err := b.repo.ForecastDiagnosticTrace(ctx, "dev-pm-1", 10)
	if err != nil || len(links1.Links) == 0 {
		t.Fatalf("ForecastDiagnosticTrace(dev-pm-1): %+v err=%v", links1, err)
	}
	trigAsgID := links1.Links[0].AssignmentID

	disk0Dup := "storage:disk-0"
	dupAsg, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID:     "asg:pm1:dup",
		DeviceID:         "dev-pm-1",
		ProbeID:          contracts.DiagnosticProbeStorageHealthV1,
		Arguments:        contracts.DiagnosticArgumentsV1{ComponentID: &disk0Dup},
		Budget:           contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096},
		ExpiresInSeconds: 300,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, "dev-pm-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	dupRunner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) { return diagPayload1, nil })
	dupRes, err := workflows.ExecuteAssignedToResult(ctx, dupRunner, dupAsg.SignedAssignment, diagKey.Public().(ed25519.PublicKey), b.devices["dev-pm-1"].signing,
		b.repo.deploymentID, "dev-pm-1", "boot:dev-pm-1", "ref:pm1:cur", 31, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, dupRes); err != nil {
		t.Fatal(err)
	}

	retention := b.clock.Now().Add(30 * 24 * time.Hour)
	if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{
		SchemaVersion:      contracts.AuditEvidenceStoreV1Version,
		EvidenceID:         "ev:pm1:orig",
		Kind:               contracts.AuditEvidenceDiagnostic,
		DeviceID:           "dev-pm-1",
		AssignmentID:       trigAsgID,
		RetentionExpiresAt: retention,
	}, actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{
		SchemaVersion: contracts.AuditManifestRequestV1Version,
		ManifestID:    "man:pm1:1",
		PolicyVersion: contracts.AuditManifestPolicyV1,
		ExpiresAt:     retention,
		EvidenceIDs:   []string{"ev:pm1:orig"},
	}, auditKey, actor); err != nil {
		t.Fatal(err)
	}

	// Isolated battery degraded prediction on dev-pm-3 during current window (only 1 of 3 Dell-97Wh devices).
	batPred := *baseEval3.Prediction
	batPred.GeneratedAt = curEvalAt.Add(time.Minute)
	batPred.ExpiresAt = curEvalAt.Add(25 * time.Hour)
	batPred.Health = contracts.HealthV2{Status: "degraded", Probability: ptrFloat(0.76), ProbabilityUnit: "probability", HorizonHours: ptrUint32(72)}
	batPred.Forecasts = []contracts.FaultForecastV2{{Category: "battery", Probability: 0.76, ProbabilityUnit: "probability", HorizonHours: 72}}
	isolatedPredBytes, _ := json.Marshal(batPred)
	if _, err := b.db.Exec(`
INSERT INTO device_predictions (
	deployment_id, device_id, as_of, expires_at, recorded_at, rules_version, rule_reason,
	health_status, probability, probability_unit, horizon_hours, model_status,
	model_version, model_sha256, policy_version, policy_sha256, evaluation_sha256,
	evidence_sequence, evidence_collected_at, evidence_received_at, evidence_payload_sha256, evidence_request_sha256,
	evidence_source, evidence_telemetry_schema_version, feature_version, feature_window_start, feature_window_end,
	feature_status, feature_count, feature_samples_read, feature_last_sequence, feature_vector,
	fault_current_from, fault_current_to, fault_current_days, fault_current_sampled_days, fault_current_sufficient,
	fault_baseline_from, fault_baseline_to, fault_baseline_days, fault_baseline_sampled_days, fault_baseline_sufficient,
	fault_observation_note, fault_summary, fault_samples_read, fault_last_sequence, prediction
)
SELECT deployment_id, 'dev-pm-3', $2, $3, $2, rules_version, 'battery_risk',
	'degraded', 0.76, 'probability', 72, model_status,
	model_version, model_sha256, policy_version, policy_sha256, evaluation_sha256,
	evidence_sequence, evidence_collected_at, evidence_received_at, evidence_payload_sha256, evidence_request_sha256,
	evidence_source, evidence_telemetry_schema_version, feature_version, feature_window_start, feature_window_end,
	'complete', feature_count, feature_samples_read, feature_last_sequence, feature_vector,
	fault_current_from, fault_current_to, 7, fault_current_sampled_days, fault_current_sufficient,
	fault_baseline_from, fault_baseline_to, 21, fault_baseline_sampled_days, fault_baseline_sufficient,
	'battery fault forecast', fault_summary, fault_samples_read, fault_last_sequence, $4
FROM device_predictions
WHERE deployment_id=$1 AND device_id='dev-pm-3'
ORDER BY id DESC LIMIT 1`,
		b.repo.deploymentID, curEvalAt.Add(time.Minute), curEvalAt.Add(25*time.Hour), isolatedPredBytes); err != nil {
		t.Fatal(err)
	}

	// Ambiguous storage prediction on dev-wd-1 (has storage:disk-0 & storage:disk-1, no component_id).
	if _, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, "dev-wd-1", curEvalAt, makeSMARTMapReader(forecastDegradedSMART)); err != nil {
		t.Fatal(err)
	}

	// Failed diagnostic probe on dev-wd-2 must NOT count as a WD SN840 failure.
	disk0 := "storage:disk-0"
	asgFail, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID:     "asg:wd2:fail",
		DeviceID:         "dev-wd-2",
		ProbeID:          contracts.DiagnosticProbeStorageHealthV1,
		Arguments:        contracts.DiagnosticArgumentsV1{ComponentID: &disk0},
		Budget:           contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096},
		ExpiresInSeconds: 300,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, "dev-wd-2", time.Minute); err != nil {
		t.Fatal(err)
	}
	failRunner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return nil, context.DeadlineExceeded
	})
	failRes, err := workflows.ExecuteAssignedToResult(ctx, failRunner, asgFail.SignedAssignment, diagKey.Public().(ed25519.PublicKey), b.devices["dev-wd-2"].signing,
		b.repo.deploymentID, "dev-wd-2", "boot:wd2", "ref:wd2:fail", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if failRes.State != "failed" {
		t.Fatalf("expected failed diagnostic result, got %q", failRes.State)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, failRes); err != nil {
		t.Fatal(err)
	}

	// Advance clock past winEnd and update inventory AFTER winEnd (point-in-time test: should stay excluded!).
	b.clock.Advance(winEnd.Add(time.Minute).Sub(b.clock.Now()))
	setInventory("dev-wd-2", winEnd.Add(30*time.Second), 1, contracts.InventoryV2{
		GroupID:          "lab-east",
		NetworkSegmentID: "vlan-10",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Model: "Replaced-Future-Model"},
		},
	})

	// HTTP endpoint checks.
	deviceStateSvc, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: deviceStateSvc}).Handler()
	viewer, viewerCSRF := b.addSession(t, "viewer:cohort", auth.RoleViewer, 0)
	admin, adminCSRF := b.addSession(t, "admin:cohort", auth.RoleAdmin, 0)

	postCohort := func(h http.Handler, session, csrf, origin string, rawBody []byte, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/console/api/fleet/component-cohorts"+query, bytes.NewReader(rawBody))
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	postBatchRecommendation := func(h http.Handler, session, csrf, origin string, rawBody []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/console/api/fleet/component-batch-recommendations", bytes.NewReader(rawBody))
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	reqBody, _ := json.Marshal(contracts.ComponentCohortsRequestV1{
		Schema:              contracts.ComponentCohortsRequestSchemaV1,
		BaselineWindowStart: &baseStart,
		BaselineWindowEnd:   &baseEnd,
		WindowStart:         winStart,
		WindowEnd:           winEnd,
		GroupBy:             contracts.ComponentCohortGroupByGroupAndComponent,
	})

	if w := postCohort(handler, "", "", "", reqBody, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", w.Code)
	}
	if w := postCohort(handler, viewer, viewerCSRF, "https://console.example.test", reqBody, ""); w.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d, want 403", w.Code)
	}
	if w := postCohort(handler, admin, "wrong-csrf", "https://console.example.test", reqBody, ""); w.Code != http.StatusForbidden {
		t.Fatalf("bad csrf status = %d, want 403", w.Code)
	}
	if w := postCohort(handler, admin, adminCSRF, "https://attacker.example", reqBody, ""); w.Code != http.StatusForbidden {
		t.Fatalf("bad origin status = %d, want 403", w.Code)
	}
	if w := postCohort(handler, admin, adminCSRF, "https://console.example.test", []byte(`{"schema":"wrong"}`), ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad request status = %d, want 400", w.Code)
	}
	if w := postCohort(handler, admin, adminCSRF, "https://console.example.test", reqBody, "?deployment_id=other"); w.Code != http.StatusForbidden {
		t.Fatalf("wrong deployment status = %d, want 403", w.Code)
	}

	w := postCohort(handler, admin, adminCSRF, "https://console.example.test", reqBody, "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin cohort request status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var report contracts.ComponentCohortsV1
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if w := postBatchRecommendation(handler, "", "", "", reqBody); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated batch status = %d, want 401", w.Code)
	}
	batchResponse := postBatchRecommendation(handler, admin, adminCSRF, "https://console.example.test", reqBody)
	if batchResponse.Code != http.StatusOK {
		t.Fatalf("admin batch recommendation status = %d, want 200: %s", batchResponse.Code, batchResponse.Body.String())
	}
	var batch contracts.ComponentBatchRecommendationsV1
	if err := json.Unmarshal(batchResponse.Body.Bytes(), &batch); err != nil {
		t.Fatalf("unmarshal batch response: %v", err)
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("batch Validate: %v", err)
	}
	var storageBatch *contracts.ComponentBatchRecommendationV1
	for i := range batch.Recommendations {
		if batch.Recommendations[i].ComponentModel == "Samsung PM9A3" {
			storageBatch = &batch.Recommendations[i]
			break
		}
	}
	if storageBatch == nil || storageBatch.CurrentSamplingCoverage.Devices != 3 || storageBatch.CurrentSamplingCoverage.InsufficientlySampledDevices != 3 || storageBatch.Action != contracts.ComponentBatchRecommendationActionInsufficientEvidence {
		t.Fatalf("batch did not preserve insufficient endpoint sampling evidence: %+v", storageBatch)
	}

	coveredStart := b.startDay.AddDate(0, 0, 4)
	coveredBody, _ := json.Marshal(contracts.ComponentCohortsRequestV1{
		Schema: contracts.ComponentCohortsRequestSchemaV1, WindowStart: coveredStart,
		WindowEnd: coveredStart.AddDate(0, 0, 2), GroupBy: contracts.ComponentCohortGroupByComponent,
	})
	coveredResponse := postBatchRecommendation(handler, admin, adminCSRF, "https://console.example.test", coveredBody)
	if coveredResponse.Code != http.StatusOK {
		t.Fatalf("covered batch recommendation status = %d, want 200: %s", coveredResponse.Code, coveredResponse.Body.String())
	}
	var coveredBatch contracts.ComponentBatchRecommendationsV1
	if err := json.Unmarshal(coveredResponse.Body.Bytes(), &coveredBatch); err != nil {
		t.Fatalf("unmarshal covered batch response: %v", err)
	}
	if err := coveredBatch.Validate(); err != nil {
		t.Fatalf("covered batch Validate: %v", err)
	}
	for _, recommendation := range coveredBatch.Recommendations {
		if recommendation.ComponentModel == "Samsung PM9A3" && (recommendation.CurrentSamplingCoverage.Devices != 3 || recommendation.CurrentSamplingCoverage.MinimumSampledDaysPerDevice != 2 || recommendation.CurrentSamplingCoverage.InsufficientlySampledDevices != 0 || recommendation.Action != contracts.ComponentBatchRecommendationActionNoAction) {
			t.Fatalf("adequately sampled quiet cohort did not return no_action: %+v", recommendation)
		}
	}

	if report.Denominators.MissingInventoryDevices != 1 {
		t.Fatalf("MissingInventoryDevices = %d, want 1 (denominators=%+v)", report.Denominators.MissingInventoryDevices, report.Denominators)
	}
	if report.Denominators.AmbiguousComponentReports != 1 {
		t.Fatalf("AmbiguousComponentReports = %d, want 1 (denominators=%+v cohorts=%+v)", report.Denominators.AmbiguousComponentReports, report.Denominators, report.Cohorts)
	}
	if report.Denominators.FailedDiagnosticProbesExcluded != 1 {
		t.Fatalf("FailedDiagnosticProbesExcluded = %d, want 1", report.Denominators.FailedDiagnosticProbesExcluded)
	}
	if report.Denominators.CurrentDuplicateReportsRemoved != 1 {
		t.Fatalf("CurrentDuplicateReportsRemoved = %d, want 1", report.Denominators.CurrentDuplicateReportsRemoved)
	}
	if report.Denominators.ComponentsWithoutModelCount != 1 {
		t.Fatalf("ComponentsWithoutModelCount = %d, want 1", report.Denominators.ComponentsWithoutModelCount)
	}

	byID := make(map[string]contracts.ComponentCohortV1, len(report.Cohorts))
	for _, c := range report.Cohorts {
		byID[c.CohortID] = c
	}

	pmCohort, ok := byID["lab-east|storage|Samsung PM9A3"]
	if !ok {
		t.Fatalf("missing Samsung PM9A3 cohort in %+v", report.Cohorts)
	}
	if pmCohort.Classification != contracts.ComponentCohortClassSharedFailure || pmCohort.InventoriedDevices != 3 ||
		pmCohort.CurrentAffectedDevices != 2 || pmCohort.CurrentDuplicateReportsRemoved != 1 {
		t.Fatalf("unexpected Samsung PM9A3 cohort: %+v", pmCohort)
	}
	hasManifestLink := false
	for _, ev := range pmCohort.Evidence {
		if ev.ManifestID == "man:pm1:1" {
			hasManifestLink = true
		}
	}
	if !hasManifestLink {
		t.Fatalf("expected audit manifest provenance link man:pm1:1 on PM9A3 evidence: %+v", pmCohort.Evidence)
	}

	batCohort, ok := byID["lab-east|battery|Dell-97Wh"]
	if !ok || batCohort.Classification != contracts.ComponentCohortClassIsolatedIncident || batCohort.CurrentAffectedDevices != 1 {
		t.Fatalf("unexpected Dell-97Wh cohort: %+v", batCohort)
	}

	wdCohort, ok := byID["lab-east|storage|WD SN840"]
	if !ok || wdCohort.Classification != contracts.ComponentCohortClassNoFailures || wdCohort.InventoriedDevices != 2 {
		t.Fatalf("unexpected WD SN840 cohort (point-in-time inventory + failed probe excluded): %+v", wdCohort)
	}

	// Reproducibility across controller restart (fresh repository instance reading Postgres).
	repo2, err := NewPostgresRepository(ctx, b.db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	report2, err := repo2.AggregateComponentCohorts(ctx, contracts.ComponentCohortsRequestV1{
		Schema:              contracts.ComponentCohortsRequestSchemaV1,
		BaselineWindowStart: &baseStart,
		BaselineWindowEnd:   &baseEnd,
		WindowStart:         winStart,
		WindowEnd:           winEnd,
		GroupBy:             contracts.ComponentCohortGroupByGroupAndComponent,
	})
	if err != nil {
		t.Fatalf("restarted AggregateComponentCohorts: %v", err)
	}
	if len(report2.Cohorts) != len(report.Cohorts) || report2.Denominators.CurrentFailureReportsDeduplicated != report.Denominators.CurrentFailureReportsDeduplicated {
		t.Fatalf("restarted report diverged: got %+v vs %+v", report2, report)
	}

	// Fail closed if persisted inventory JSON is corrupted (bypass constraint isn't possible on jsonb, so test audit_evidence digest corruption via trigger disable).
	if _, err := b.db.Exec(`ALTER TABLE audit_evidence DISABLE TRIGGER audit_evidence_immutable; ALTER TABLE audit_evidence DROP CONSTRAINT audit_evidence_check; UPDATE audit_evidence SET content = '\x00' WHERE evidence_id = 'ev:pm1:orig'`); err != nil {
		t.Fatal(err)
	}
	if wTampered := postCohort(handler, admin, adminCSRF, "https://console.example.test", reqBody, ""); wTampered.Code != http.StatusInternalServerError {
		t.Fatalf("tampered audit evidence status = %d, want 500", wTampered.Code)
	}
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func ptrFloat(v float64) *float64 { return &v }
func ptrUint32(v uint32) *uint32  { return &v }
