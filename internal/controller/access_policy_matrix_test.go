package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// TestRouteAccessPolicyAndIsolationMatrix verifies the selected admin,
// fresh-admin, device-scope, tenant-deployment, and indirect-reference access
// policies route by route and loader by loader without leaking cross-scope data.
func TestRouteAccessPolicyAndIsolationMatrix(t *testing.T) {
	const devA, devB = "device:sec-a", "device:sec-b"
	b := newForecastDiagnosticBed(t, devA, devB)
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:matrix"}

	factorBytes, err := os.ReadFile("../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	factors, err := lifecycle.LoadFactorSet(factorBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Seed inventory, prediction, diagnostic assignment + result, audit evidence, and manifest on devA & devB.
	for i, dev := range []string{devA, devB} {
		inv := contracts.InventoryUpdateV1{
			SchemaVersion:    contracts.InventoryUpdateV1Version,
			DeviceID:         dev,
			ExpectedRevision: 0,
			ObservedAt:       b.clock.Now().UTC(),
			SourceReference:  "inv-matrix:" + dev,
			Inventory: contracts.InventoryV2{
				GroupID:          "group:" + string(rune('a'+i)),
				NetworkSegmentID: "segment:" + string(rune('a'+i)),
				Components:       []contracts.ComponentV2{{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"}},
			},
		}
		if _, err := b.repo.UpdateInventory(ctx, inv, actor.Issuer, actor.Subject); err != nil {
			t.Fatalf("inventory %s: %v", dev, err)
		}
	}

	asOf := b.startDay.AddDate(0, 0, 27).Add(20 * time.Minute)
	b.clock.Advance(asOf.Sub(b.clock.Now()))
	predA, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, devA, asOf, makeSMARTMapReader(forecastDegradedSMART))
	if err != nil {
		t.Fatalf("predict %s: %v", devA, err)
	}
	comp := "storage:disk-0"
	asgA, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID:     "asg:matrix-a",
		DeviceID:         devA,
		ProbeID:          contracts.DiagnosticProbeStorageHealthV1,
		Arguments:        contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:           contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096},
		ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatalf("create diagnostic a: %v", err)
	}
	asgB, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID:     "asg:matrix-b",
		DeviceID:         devB,
		ProbeID:          contracts.DiagnosticProbeStorageHealthV1,
		Arguments:        contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:           contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096},
		ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatalf("create diagnostic b: %v", err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, devA, time.Minute); err != nil {
		t.Fatal(err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	resA, err := workflows.ExecuteAssignedToResult(ctx, runner, asgA.SignedAssignment, diagKey.Public().(ed25519.PublicKey),
		b.devices[devA].signing, b.repo.deploymentID, devA, "boot:matrix", "ref:matrix-a", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, resA); err != nil {
		t.Fatal(err)
	}

	retention := b.clock.Now().Add(60 * 24 * time.Hour)
	for _, req := range []contracts.AuditEvidenceStoreRequestV1{
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:matrix:a-tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: devA, Sequence: 29, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:matrix:a-pred", Kind: contracts.AuditEvidencePrediction, DeviceID: devA, PredictionID: predA.ID, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:matrix:a-diag", Kind: contracts.AuditEvidenceDiagnostic, DeviceID: devA, AssignmentID: asgA.AssignmentID, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:matrix:b-tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: devB, Sequence: 28, RetentionExpiresAt: retention},
	} {
		if _, _, err := b.repo.StoreAuditEvidence(ctx, req, actor); err != nil {
			t.Fatalf("store %s: %v", req.EvidenceID, err)
		}
	}
	manA, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{
		SchemaVersion: contracts.AuditManifestRequestV1Version,
		ManifestID:    "man:matrix:a1",
		PolicyVersion: contracts.AuditManifestPolicyV1,
		ExpiresAt:     retention.UTC().Truncate(time.Second),
		EvidenceIDs:   []string{"ev:matrix:a-tel", "ev:matrix:a-pred", "ev:matrix:a-diag"},
	}, auditKey, actor)
	if err != nil {
		t.Fatal(err)
	}

	// Stage an unapproved candidate model alongside the active promoted model.
	candidateArtifact := artifactWithVersion(t, loadBaselineModelBytes(t), "candidate.matrix.v1")
	candidateManifest := buildSignedControllerManifest(t, b.publisher, candidateArtifact, health.ControllerInferenceRuntime())
	if _, _, err := b.repo.PutModelArtifact(ctx, upload(candidateManifest, candidateArtifact), b.publisher.Public().(ed25519.PublicKey), actor); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.SetModelReference(ctx, contracts.ModelSlotCandidate, contracts.ModelReferenceRequestV1{
		SchemaVersion:  contracts.ModelReferenceRequestV1Version,
		ModelVersion:   candidateManifest.ModelVersion,
		ArtifactSHA256: candidateManifest.ArtifactSHA256,
	}, actor); err != nil {
		t.Fatal(err)
	}

	// Wire every controller service onto one API handler.
	enrollmentSvc, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	inventorySvc, err := NewInventoryService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	deviceStateSvc, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	deviceStateSvc.UseSustainabilityFactors(factors)
	revocationSvc, err := NewRevocationService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	modelSvc, err := NewModelRegistryService(b.repo, b.admin, b.publisher.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	diagSvc, err := NewDiagnosticService(b.repo, b.admin, diagKey)
	if err != nil {
		t.Fatal(err)
	}
	manifestSvc, err := NewAuditManifestService(b.repo, b.admin, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	deployment := anchorTestDeployment()
	anchorStore := audittest.NewMemoryAnchorStore()
	anchorer, err := audit.NewDurableAnchorer(deployment, anchorStore, &anchorTestChain{maxFee: 900}, &anchorTestSigner{}, audit.WithAnchorClock(b.clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	repoAnchorStore, err := NewAuditAnchorStore(b.repo, deployment.Domain)
	if err != nil {
		t.Fatal(err)
	}
	anchorSvc, err := NewAuditAnchorService(b.repo, repoAnchorStore, anchorer, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	anchorSvc.UseAuditKey(auditKey.Public().(ed25519.PublicKey))

	b.admin.UseDiagnostics(diagSvc.Console())
	b.admin.UseLifecycle(b.repo.ConsoleLifecycle(auditKey.Public().(ed25519.PublicKey), factors))

	handler := NewAPI(Config{
		MaxDevices:     10,
		Auth:           b.admin,
		Enrollment:     enrollmentSvc,
		Inventory:      inventorySvc,
		DeviceState:    deviceStateSvc,
		Revocation:     revocationSvc,
		ModelRegistry:  modelSvc,
		Diagnostics:    diagSvc,
		AuditManifests: manifestSvc,
		AuditAnchors:   anchorSvc,
	}).Handler()

	viewer, viewerCSRF := b.addSession(t, "viewer:matrix", auth.RoleViewer, 0)
	staleAdmin, staleCSRF := b.addSession(t, "admin:matrix-stale", auth.RoleAdmin, 6*time.Minute)
	freshAdmin, freshCSRF := b.addSession(t, "admin:matrix-fresh", auth.RoleAdmin, 0)

	invoke := func(method, target, cookie, csrf, origin, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	window := "from=" + url.QueryEscape(b.startDay.AddDate(0, 0, -1).Format(time.RFC3339)) + "&to=" + url.QueryEscape(b.clock.Now().Add(time.Minute).Format(time.RFC3339))
	cohortBody, _ := json.Marshal(contracts.ComponentCohortsRequestV1{
		Schema:      contracts.ComponentCohortsRequestSchemaV1,
		WindowStart: b.startDay,
		WindowEnd:   b.clock.Now(),
		GroupBy:     contracts.ComponentCohortGroupByComponent,
	})
	lcOtherEvBody, _ := json.Marshal(contracts.LifecycleRecommendationRequestV1{
		SchemaVersion:         contracts.LifecycleRecommendationRequestV1Version,
		PolicyVersion:         contracts.LifecyclePolicyV1,
		BatchID:               "batch:matrix",
		DeviceID:              devA,
		Inputs:                contracts.CostAgeInputsV2{Currency: "USD"},
		TelemetryEvidenceID:   ptr("ev:matrix:b-tel"),
		DiagnosticEvidenceIDs: []string{},
	})
	lcUnknownBody, _ := json.Marshal(contracts.LifecycleRecommendationRequestV1{
		SchemaVersion:         contracts.LifecycleRecommendationRequestV1Version,
		PolicyVersion:         contracts.LifecyclePolicyV1,
		BatchID:               "batch:missing",
		DeviceID:              "device:unknown-matrix",
		Inputs:                contracts.CostAgeInputsV2{Currency: "USD"},
		DiagnosticEvidenceIDs: []string{},
	})
	susBody, _ := json.Marshal(contracts.SustainabilityAssessmentRequestV1{
		SchemaVersion:      contracts.SustainabilityAssessmentRequestV1Version,
		MethodologyVersion: contracts.SustainabilityMethodologyV1,
		DeviceID:           devA,
		Action:             "retain",
		DeviceClass:        "laptop",
		GridRegion:         "test",
	})
	lonBody, _ := json.Marshal(contracts.LongevityEstimateRequestV1{
		SchemaVersion:      contracts.LongevityEstimateRequestV1Version,
		MethodologyVersion: contracts.LongevityMethodologyV1,
		DeviceID:           devA,
		WindowStart:        b.startDay,
		WindowEnd:          b.clock.Now(),
	})
	diagCreateBody := `{"assignment_id":"asg:new-matrix","device_id":"` + devA + `","probe_id":"storage_health.v1","arguments":{"component_id":"storage:disk-0"},"budget":{"wall_seconds":30,"max_output_bytes":4096},"expires_in_seconds":300}`
	formBody := url.Values{"_csrf": {freshCSRF}, "telemetry_evidence_id": {"ev:matrix:b-tel"}, "longevity_window_days": {"30"}}.Encode()

	dep := "deployment_id=" + url.QueryEscape(b.repo.deploymentID)
	wrongDep := "deployment_id=deployment:other"

	type matrixCase struct {
		name        string
		method      string
		target      string
		cookie      string
		csrf        string
		origin      string
		contentType string
		body        string
		want        int
		forbidLeak  []string
	}
	cases := []matrixCase{
		// History & predictions & forecast
		{name: "history anon", method: "GET", target: "/console/api/devices/" + devA + "/history?" + dep + "&" + window, want: http.StatusUnauthorized},
		{name: "history wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/history?" + wrongDep + "&" + window, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "history bad param", method: "GET", target: "/console/api/devices/" + devA + "/history?" + dep + "&" + window + "&extra=1", cookie: viewer, want: http.StatusBadRequest},
		{name: "predictions anon", method: "GET", target: "/console/api/devices/" + devA + "/predictions?" + dep + "&" + window, want: http.StatusUnauthorized},
		{name: "predictions wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/predictions?" + wrongDep + "&" + window, cookie: viewer, want: http.StatusForbidden},
		{name: "latest prediction wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/predictions/latest?" + wrongDep, cookie: viewer, want: http.StatusForbidden},
		{name: "forecast wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/forecast?" + wrongDep, cookie: viewer, want: http.StatusForbidden},

		// Device inventory & revocation
		{name: "devices wrong deployment", method: "GET", target: "/console/api/devices?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA, devB}},
		{name: "inventory wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/inventory?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{"PM9A3"}},
		{name: "inventory put viewer", method: "PUT", target: "/console/api/devices/" + devA + "/inventory", cookie: viewer, csrf: viewerCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "inventory put stale admin", method: "PUT", target: "/console/api/devices/" + devA + "/inventory", cookie: staleAdmin, csrf: staleCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "inventory put wrong deployment", method: "PUT", target: "/console/api/devices/" + devA + "/inventory?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "revocation stale admin", method: "POST", target: "/console/api/devices/" + devA + "/revocation", cookie: staleAdmin, csrf: staleCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "revocation wrong deployment", method: "POST", target: "/console/api/devices/" + devA + "/revocation?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},

		// Diagnostic jobs
		{name: "diag create viewer", method: "POST", target: "/console/api/diagnostics/assignments", cookie: viewer, csrf: viewerCSRF, origin: "https://console.example.test", contentType: "application/json", body: diagCreateBody, want: http.StatusForbidden},
		{name: "diag create stale", method: "POST", target: "/console/api/diagnostics/assignments", cookie: staleAdmin, csrf: staleCSRF, origin: "https://console.example.test", contentType: "application/json", body: diagCreateBody, want: http.StatusForbidden},
		{name: "diag create wrong deployment", method: "POST", target: "/console/api/diagnostics/assignments?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: diagCreateBody, want: http.StatusForbidden},
		{name: "diag get wrong deployment", method: "GET", target: "/console/api/diagnostics/assignments/" + asgA.AssignmentID + "?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "diag get cross device indirect ref", method: "GET", target: "/console/api/diagnostics/assignments/" + asgA.AssignmentID + "?" + dep + "&device_id=" + devB, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA, asgA.AssignmentID}},
		{name: "diag cancel cross device indirect ref", method: "POST", target: "/console/api/diagnostics/assignments/" + asgA.AssignmentID + "/cancel?device_id=" + devB, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "diag list wrong deployment", method: "GET", target: "/console/api/devices/" + devA + "/diagnostics/assignments?" + wrongDep, cookie: viewer, want: http.StatusForbidden},
		{name: "forecast diag trigger wrong deployment", method: "POST", target: "/console/api/devices/" + devA + "/forecast-diagnostics?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", body: `{}`, want: http.StatusForbidden},
		{name: "console diag cancel cross device", method: "POST", target: "/console/devices/" + devA + "/diagnostics/" + asgB.AssignmentID + "/cancel", cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/x-www-form-urlencoded", body: "_csrf=" + url.QueryEscape(freshCSRF), want: http.StatusNotFound, forbidLeak: []string{devB}},

		// Lifecycle & cohort reports
		{name: "lifecycle rec wrong deployment", method: "POST", target: "/console/api/devices/" + devA + "/lifecycle-recommendations?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(lcOtherEvBody), want: http.StatusForbidden, forbidLeak: []string{devB}},
		{name: "lifecycle rec cross device indirect ref", method: "POST", target: "/console/api/devices/" + devA + "/lifecycle-recommendations", cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(lcOtherEvBody), want: http.StatusForbidden, forbidLeak: []string{devB}},
		{name: "lifecycle rec unknown device", method: "POST", target: "/console/api/devices/device:unknown-matrix/lifecycle-recommendations", cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(lcUnknownBody), want: http.StatusNotFound},
		{name: "sustainability wrong deployment", method: "POST", target: "/console/api/devices/" + devA + "/sustainability-assessments?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(susBody), want: http.StatusForbidden},
		{name: "longevity wrong deployment", method: "POST", target: "/console/api/devices/" + devA + "/longevity-estimates?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(lonBody), want: http.StatusForbidden},
		{name: "cohorts viewer", method: "POST", target: "/console/api/fleet/component-cohorts", cookie: viewer, csrf: viewerCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(cohortBody), want: http.StatusForbidden},
		{name: "cohorts wrong deployment", method: "POST", target: "/console/api/fleet/component-cohorts?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(cohortBody), want: http.StatusForbidden},
		{name: "cohorts unknown param", method: "POST", target: "/console/api/fleet/component-cohorts?unknown=1", cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(cohortBody), want: http.StatusBadRequest},
		{name: "batch rec viewer", method: "POST", target: "/console/api/fleet/component-batch-recommendations", cookie: viewer, csrf: viewerCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(cohortBody), want: http.StatusForbidden},
		{name: "batch rec wrong deployment", method: "POST", target: "/console/api/fleet/component-batch-recommendations?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: string(cohortBody), want: http.StatusForbidden},
		{name: "console lifecycle viewer", method: "GET", target: "/console/api/views/devices/" + devA + "/lifecycle", cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{"ev:matrix:a-tel", "man:matrix:a1"}},
		{name: "console lifecycle stale admin", method: "POST", target: "/console/devices/" + devA + "/lifecycle", cookie: staleAdmin, csrf: staleCSRF, origin: "https://console.example.test", contentType: "application/x-www-form-urlencoded", body: formBody, want: http.StatusForbidden},
		{name: "console lifecycle cross device indirect ref", method: "POST", target: "/console/devices/" + devA + "/lifecycle", cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/x-www-form-urlencoded", body: formBody, want: http.StatusBadRequest, forbidLeak: []string{devB, "belongs to", "(telemetry)"}},

		// Model artifacts & references
		{name: "model upload wrong deployment", method: "POST", target: "/console/api/models?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "model meta wrong deployment", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{b.manifest.Signature}},
		{name: "model meta unknown param", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "?extra=1", cookie: viewer, want: http.StatusBadRequest},
		{name: "model bytes viewer", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "/artifact", cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{"synthetic"}},
		{name: "model bytes wrong deployment", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "/artifact?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden},
		{name: "model eval wrong deployment", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "/evaluation?" + wrongDep, cookie: viewer, want: http.StatusForbidden},
		{name: "model promotion wrong deployment", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "/promotion?" + wrongDep, cookie: viewer, want: http.StatusForbidden},
		{name: "model forecast source wrong deployment", method: "GET", target: "/console/api/models/" + b.manifest.ModelVersion + "/forecast-source?" + wrongDep, cookie: viewer, want: http.StatusForbidden},
		{name: "model refs wrong deployment", method: "GET", target: "/console/api/model-references?" + wrongDep, cookie: viewer, want: http.StatusForbidden},

		// Audit evidence, manifests & anchors
		{name: "audit evidence store wrong deployment", method: "POST", target: "/console/api/audit-evidence?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "audit evidence meta wrong deployment", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "audit evidence meta cross device indirect ref", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel?device_id=" + devB, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "audit evidence meta bad param", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel?extra=1", cookie: viewer, want: http.StatusBadRequest},
		{name: "audit evidence content viewer", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel/content", cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{devA, "telemetry"}},
		{name: "audit evidence content wrong deployment", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel/content?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "audit evidence content cross device indirect ref", method: "GET", target: "/console/api/audit-evidence/ev:matrix:a-tel/content?device_id=" + devB, cookie: freshAdmin, want: http.StatusForbidden, forbidLeak: []string{devA}},
		{name: "manifest create wrong deployment", method: "POST", target: "/console/api/audit-manifests?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", contentType: "application/json", body: `{}`, want: http.StatusForbidden},
		{name: "manifest get viewer", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{manA.Manifest.BlindingNonce, devA}},
		{name: "manifest get wrong deployment", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden, forbidLeak: []string{manA.Manifest.BlindingNonce}},
		{name: "manifest verify wrong deployment", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/verification?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden},
		{name: "manifest commitment wrong deployment", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/commitment?" + wrongDep, cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{manA.Commitment.CommitmentID}},
		{name: "manifest commitment bad param", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/commitment?extra=1", cookie: viewer, want: http.StatusBadRequest},
		{name: "anchor submit wrong deployment", method: "POST", target: "/console/api/audit-manifests/" + manA.ManifestID + "/anchor?" + wrongDep, cookie: freshAdmin, csrf: freshCSRF, origin: "https://console.example.test", want: http.StatusForbidden},
		{name: "anchor get viewer", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/anchor", cookie: viewer, want: http.StatusForbidden},
		{name: "anchor get wrong deployment", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/anchor?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden},
		{name: "anchor verify wrong deployment", method: "GET", target: "/console/api/audit-manifests/" + manA.ManifestID + "/anchor/verification?" + wrongDep, cookie: freshAdmin, want: http.StatusForbidden},
		{name: "console manifests viewer", method: "GET", target: "/console/api/views/audit-manifests", cookie: viewer, want: http.StatusForbidden, forbidLeak: []string{manA.ManifestID}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := invoke(tc.method, tc.target, tc.cookie, tc.csrf, tc.origin, tc.contentType, tc.body)
			if w.Code != tc.want {
				t.Fatalf("%s %s = %d, want %d; body=%q", tc.method, tc.target, w.Code, tc.want, w.Body.String())
			}
			if cache := w.Header().Get("Cache-Control"); cache != "no-store" {
				t.Fatalf("%s %s Cache-Control = %q, want no-store", tc.method, tc.target, cache)
			}
			for _, secret := range tc.forbidLeak {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("%s %s leaked %q in body=%q", tc.method, tc.target, secret, w.Body.String())
				}
			}
		})
	}

	// Verify mesh endpoint model download rejects unapproved candidates even by indirect SHA-256 reference.
	peerKey := hex.EncodeToString(b.devices[devA].networkPublic[:])
	meshSrv := newMeshTestServer(t, MeshConfig{
		Node:           &meshTestNode{peer: peerKey},
		Repository:     b.repo,
		ModelDownloads: b.repo,
		Now:            b.clock.Now,
	})
	meshReq := func(peer, path string, want int) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
		w := httptest.NewRecorder()
		meshSrv.Handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("mesh %s peer=%s = %d, want %d: %s", path, peer, w.Code, want, w.Body.String())
		}
	}
	meshReq("", contracts.ModelDownloadMetadataPathV1, http.StatusForbidden)
	meshReq(peerKey, contracts.ModelDownloadArtifactPrefixV1+candidateManifest.ArtifactSHA256, http.StatusNotFound)

	// Direct repository/data-loader boundary checks for indirect reference & cross-scope tampering.
	input, lookupErr, err := b.repo.auditVerifyInput(ctx, manA.ManifestID, auditKey.Public().(ed25519.PublicKey))
	if err != nil || *lookupErr != nil {
		t.Fatalf("auditVerifyInput: err=%v lookup=%v", err, *lookupErr)
	}
	input.ExpectedDeploymentID = "deployment:other"
	if _, err := audit.VerifyManifest(input); err == nil {
		t.Fatal("VerifyManifest accepted manifest from unexpected deployment")
	}
	input.ExpectedDeploymentID = b.repo.deploymentID
	wrongBinding := input.Bindings["ev:matrix:a-tel"]
	wrongBinding.DeviceID = devB
	input.Bindings["ev:matrix:a-tel"] = wrongBinding
	rep, err := audit.VerifyManifest(input)
	if err != nil || rep.EvidenceStatus != "digest_mismatch" || len(rep.References) != 3 || rep.References[2].ReferenceID != "ev:matrix:a-tel" || rep.References[2].Reason != "device_mismatch" {
		t.Fatalf("VerifyManifest cross-device reference = %+v err=%v", rep, err)
	}

	if _, err := b.repo.VerifyAuditManifest(ctx, "../"+manA.ManifestID, auditKey.Public().(ed25519.PublicKey)); !errors.Is(err, contracts.AuditManifestRejectionNotFound) {
		t.Fatalf("path traversal manifest ID got err=%v", err)
	}
	if _, err := b.repo.ConsoleDevices().DeviceState(ctx, devA); err != nil {
		t.Fatalf("console device loader devA: %v", err)
	}
	if _, err := b.repo.ConsoleLifecycle(auditKey.Public().(ed25519.PublicKey), factors).SaveDeviceLifecycleInputs(
		ctx, devA, actor, webconsole.LifecycleInputUpdate{
			TelemetryEvidenceID: ptr("ev:matrix:b-tel"),
			LongevityWindowDays: 30,
		}, b.clock.Now()); err == nil || strings.Contains(err.Error(), devB) {
		t.Fatalf("cross-device console lifecycle bind = %v (must fail safely without disclosing %s)", err, devB)
	}
}
