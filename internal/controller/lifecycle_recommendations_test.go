package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

func TestLifecycleRecommendationsResolveStoredEvidence(t *testing.T) {
	const device, other = "device:lc-a", "device:lc-b"
	b := newForecastDiagnosticBed(t, device, other)
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x52}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:lc"}

	// Real evidence: a signed telemetry envelope, the prediction a promoted
	// model made from it and a device-signed diagnostic result.
	asOf := b.startDay.AddDate(0, 0, 27).Add(20 * time.Minute)
	if delta := asOf.Sub(b.clock.Now()); delta > 0 {
		b.clock.Advance(delta)
	}
	recorded, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, device, asOf, makeSMARTMapReader(forecastDegradedSMART))
	if err != nil || recorded.Prediction == nil || recorded.Prediction.Health.Probability == nil {
		t.Fatalf("prediction setup: %+v err=%v", recorded, err)
	}
	launched, err := b.repo.TriggerForecastDiagnostics(ctx, device, diagKey, workflows.Actor(actor))
	if err != nil || len(launched.Decisions) != 1 {
		t.Fatalf("diagnostic setup: %+v err=%v", launched, err)
	}
	poll, err := b.repo.PollDiagnosticAssignments(ctx, device, time.Minute)
	if err != nil || len(poll.Assignments) != 1 {
		t.Fatalf("poll: %+v err=%v", poll, err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	result, err := workflows.ExecuteAssignedToResult(ctx, runner, poll.Assignments[0], diagKey.Public().(ed25519.PublicKey), b.devices[device].signing,
		b.repo.deploymentID, device, "boot:lc:1", "ref:lc:1", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	retention := b.clock.Now().Add(60 * 24 * time.Hour)
	store := func(id string, kind contracts.AuditEvidenceKindV1, owner string, retention time.Time, fill func(*contracts.AuditEvidenceStoreRequestV1)) {
		t.Helper()
		request := contracts.AuditEvidenceStoreRequestV1{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: id, Kind: kind, DeviceID: owner, RetentionExpiresAt: retention}
		fill(&request)
		if _, _, err := b.repo.StoreAuditEvidence(ctx, request, actor); err != nil {
			t.Fatalf("store %s: %v", id, err)
		}
	}
	store("evidence:lc:telemetry", contracts.AuditEvidenceTelemetry, device, retention, func(r *contracts.AuditEvidenceStoreRequestV1) { r.Sequence = 29 })
	store("evidence:lc:old-telemetry", contracts.AuditEvidenceTelemetry, device, retention, func(r *contracts.AuditEvidenceStoreRequestV1) { r.Sequence = 20 })
	store("evidence:lc:prediction", contracts.AuditEvidencePrediction, device, retention, func(r *contracts.AuditEvidenceStoreRequestV1) { r.PredictionID = recorded.ID })
	store("evidence:lc:diagnostic", contracts.AuditEvidenceDiagnostic, device, retention, func(r *contracts.AuditEvidenceStoreRequestV1) {
		r.AssignmentID = launched.Decisions[0].AssignmentID
	})
	store("evidence:lc:other", contracts.AuditEvidenceTelemetry, other, retention, func(r *contracts.AuditEvidenceStoreRequestV1) { r.Sequence = 27 })
	store("evidence:lc:short", contracts.AuditEvidenceTelemetry, device, b.clock.Now().Add(time.Minute), func(r *contracts.AuditEvidenceStoreRequestV1) { r.Sequence = 28 })
	meta := func(id string) contracts.AuditEvidenceV1 {
		m, err := b.repo.AuditEvidenceMetadata(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	f := func(v float64) *float64 { return &v }
	id := func(v string) *string { return &v }
	request := func() contracts.LifecycleRecommendationRequestV1 {
		return contracts.LifecycleRecommendationRequestV1{
			SchemaVersion: contracts.LifecycleRecommendationRequestV1Version, PolicyVersion: contracts.LifecyclePolicyV1,
			BatchID: "batch:lc", DeviceID: device,
			Inputs:                contracts.CostAgeInputsV2{AgeMonths: f(30), Currency: "USD", RepairCostMajor: f(500), UpgradeCostMajor: f(150), ReplacementCostMajor: f(800)},
			TelemetryEvidenceID:   id("evidence:lc:telemetry"),
			PredictionEvidenceID:  id("evidence:lc:prediction"),
			DiagnosticEvidenceIDs: []string{"evidence:lc:diagnostic"},
		}
	}
	risk := *recorded.Prediction.Health.Probability
	t.Logf("recorded prediction: status=%s risk=%.4f forecasts=%+v", recorded.Prediction.Health.Status, risk, recorded.Prediction.Forecasts)

	// Complete evidence: the action follows the policy and cites stored digests.
	got, err := b.repo.RecommendLifecycle(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	if risk < 0.2 {
		t.Fatalf("fixture must be at risk for the corroboration path, got %.4f", risk)
	}
	wantAction := "replace" // repair costs 500 of an 800 replacement
	r := got.Recommendation
	if got.Validate() != nil || r.Action != wantAction || got.DeploymentID != b.repo.deploymentID || len(got.Evidence) != 3 ||
		*r.Evidence.TelemetryDigest != meta("evidence:lc:telemetry").SHA256 || *r.Evidence.PredictionDigest != meta("evidence:lc:prediction").SHA256 ||
		got.Evidence[2].SHA256 != meta("evidence:lc:diagnostic").SHA256 {
		t.Fatalf("complete recommendation: %+v", got)
	}
	again, err := b.repo.RecommendLifecycle(ctx, request())
	if err != nil || again.Recommendation.Action != r.Action || len(again.Rationale) != len(got.Rationale) {
		t.Fatalf("repeat changed the recommendation: %+v %v", again, err)
	}

	sparse := func(name string, edit func(*contracts.LifecycleRecommendationRequestV1), code string) {
		t.Helper()
		req := request()
		edit(&req)
		got, err := b.repo.RecommendLifecycle(ctx, req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := false
		for _, reason := range got.Rationale {
			found = found || reason.Code == code
		}
		if got.Recommendation.Action != "insufficient_evidence" || !found || got.Validate() != nil {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	sparse("no costs", func(r *contracts.LifecycleRecommendationRequestV1) { r.Inputs.RepairCostMajor = nil }, contracts.RationaleCostAgeMissing)
	sparse("no prediction", func(r *contracts.LifecycleRecommendationRequestV1) { r.PredictionEvidenceID = nil }, contracts.RationalePredictionMissing)
	sparse("prediction from other telemetry", func(r *contracts.LifecycleRecommendationRequestV1) {
		r.TelemetryEvidenceID = id("evidence:lc:old-telemetry")
	}, contracts.RationalePredictionUnbound)
	sparse("no corroborating diagnostic", func(r *contracts.LifecycleRecommendationRequestV1) { r.DiagnosticEvidenceIDs = []string{} }, contracts.RationaleCorroborationMissing)

	// Refusals: invalid costs, wrong kinds, other devices and retired evidence.
	refuse := func(name string, edit func(*contracts.LifecycleRecommendationRequestV1), want error) {
		t.Helper()
		req := request()
		edit(&req)
		if _, err := b.repo.RecommendLifecycle(ctx, req); !errors.Is(err, want) {
			t.Fatalf("%s: got %v want %v", name, err, want)
		}
	}
	refuse("negative cost", func(r *contracts.LifecycleRecommendationRequestV1) { r.Inputs.ReplacementCostMajor = f(-800) }, contracts.LifecycleRejectionInvalidInputs)
	refuse("telemetry in prediction slot", func(r *contracts.LifecycleRecommendationRequestV1) {
		r.PredictionEvidenceID = id("evidence:lc:old-telemetry")
	}, contracts.LifecycleRejectionEvidenceKind)
	refuse("another device's evidence", func(r *contracts.LifecycleRecommendationRequestV1) { r.TelemetryEvidenceID = id("evidence:lc:other") }, contracts.AuditEvidenceRejectionWrongScope)
	refuse("unknown evidence", func(r *contracts.LifecycleRecommendationRequestV1) {
		r.DiagnosticEvidenceIDs = []string{"evidence:lc:none"}
	}, contracts.AuditEvidenceRejectionNotFound)
	b.clock.Advance(2 * time.Minute)
	refuse("retention ended", func(r *contracts.LifecycleRecommendationRequestV1) { r.TelemetryEvidenceID = id("evidence:lc:short") }, contracts.AuditEvidenceRejectionExpired)

	// A prediction that expired is never a basis for an action.
	if delta := recorded.Prediction.ExpiresAt.Sub(b.clock.Now()); delta >= 0 {
		b.clock.Advance(delta + time.Second)
	}
	sparse("stale prediction", func(*contracts.LifecycleRecommendationRequestV1) {}, contracts.RationalePredictionStale)

	// Route: administrator only, path and body device must agree, nothing stored.
	service, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: service}).Handler()
	admin, csrf := b.addSession(t, "admin:lc-route", auth.RoleAdmin, 0)
	viewer, viewerCSRF := b.addSession(t, "viewer:lc-route", auth.RoleViewer, 0)
	call := func(path string, body any, cookie, token string, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if token != "" {
			req.Header.Set("Origin", "https://console.example.test")
			req.Header.Set("X-CSRF-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("POST %s: %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	path := "/console/api/devices/" + device + "/lifecycle-recommendations"
	var before int
	if err := b.repo.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_evidence`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	call(path, request(), "", "", http.StatusUnauthorized)
	call(path, request(), viewer, viewerCSRF, http.StatusForbidden)
	call("/console/api/devices/"+other+"/lifecycle-recommendations", request(), admin, csrf, http.StatusBadRequest)
	call(path+"?x=1", request(), admin, csrf, http.StatusBadRequest)
	call(path, map[string]any{"schema_version": contracts.LifecycleRecommendationRequestV1Version, "evidence_bytes": "AAAA"}, admin, csrf, http.StatusBadRequest)
	bad := request()
	bad.Inputs.RepairCostMajor = f(-1)
	call(path, bad, admin, csrf, http.StatusBadRequest)
	scoped := request()
	scoped.TelemetryEvidenceID = id("evidence:lc:other")
	call(path, scoped, admin, csrf, http.StatusForbidden)
	var served contracts.LifecycleRecommendationV1
	if err := json.Unmarshal(call(path, request(), admin, csrf, http.StatusOK), &served); err != nil || served.Validate() != nil || served.Recommendation.Action != "insufficient_evidence" {
		t.Fatalf("served recommendation: %+v err=%v", served, err)
	}
	var after int
	if err := b.repo.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_evidence`).Scan(&after); err != nil || after != before {
		t.Fatalf("recommendation wrote evidence rows: %d -> %d (%v)", before, after, err)
	}
}
