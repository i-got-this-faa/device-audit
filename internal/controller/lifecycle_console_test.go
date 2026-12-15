package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

func TestConsoleLifecycleAndAuditManifestsPostgresIntegration(t *testing.T) {
	b := newForecastDiagnosticBed(t, "device:life-full", "device:life-sparse")
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x62}, ed25519.SeedSize))
	auditPub := auditKey.Public().(ed25519.PublicKey)
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:lifecycle"}

	factorBytes, err := os.ReadFile("../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	factors, err := lifecycle.LoadFactorSet(factorBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Sparse device gets only 1 prediction (cannot fit >= 72h longevity trend yet).
	evalSparseAt := b.startDay.AddDate(0, 0, 27).Add(10 * time.Minute)
	if _, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, "device:life-sparse", evalSparseAt, makeSMARTMapReader(forecastDegradedSMART)); err != nil {
		t.Fatal(err)
	}

	// Copy sequence 29's valid TelemetryV2 template + extend SMART counts for sequences 30..34
	// so days 28..32 carry full feature vectors and evaluate 4 known-health predictions spanning 120h.
	var seq29Raw []byte
	if err := b.db.QueryRow(`SELECT payload_bytes FROM device_evidence WHERE deployment_id=$1 AND device_id='device:life-full' AND sequence=29`, b.repo.deploymentID).Scan(&seq29Raw); err != nil {
		t.Fatal(err)
	}
	var baseTelemetry contracts.TelemetryV2
	if err := json.Unmarshal(seq29Raw, &baseTelemetry); err != nil {
		t.Fatal(err)
	}
	extendedSMART := make(map[uint64][3]int64, len(forecastDegradedSMART)+5)
	for seq, vals := range forecastDegradedSMART {
		extendedSMART[seq] = vals
	}
	for seq := uint64(30); seq <= 34; seq++ {
		extendedSMART[seq] = forecastDegradedSMART[29]
	}

	fullKeys := b.devices["device:life-full"]
	fullKeyID, err := contracts.SigningKeyIDV1(fullKeys.signing.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	evalDays := map[int]bool{27: true, 29: true, 31: true, 32: true}
	for dayOffset := 27; dayOffset <= 32; dayOffset++ {
		if dayOffset > 27 {
			sampleAt := b.startDay.AddDate(0, 0, dayOffset)
			if d := sampleAt.Sub(b.clock.Now()); d > 0 {
				b.clock.Advance(d)
			}
			tPayload := baseTelemetry
			tPayload.CollectedAt = sampleAt.UTC()
			payloadBytes, err := json.Marshal(tPayload)
			if err != nil {
				t.Fatal(err)
			}
			issued := b.clock.Now().UTC()
			env := contracts.EvidenceEnvelopeV1{
				EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{
					SchemaVersion: contracts.EvidenceEnvelopeV1Version,
					DeploymentID:  b.repo.deploymentID,
					DeviceID:      "device:life-full",
					SigningKeyID:  fullKeyID,
					Sequence:      uint64(2 + dayOffset),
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
			env.Signature = hex.EncodeToString(ed25519.Sign(fullKeys.signing, msg))
			if _, err := b.repo.AcceptEvidence(ctx, env); err != nil {
				t.Fatalf("AcceptEvidence day %d: %v", dayOffset, err)
			}
		}
		if evalDays[dayOffset] {
			at := b.startDay.AddDate(0, 0, dayOffset).Add(15 * time.Minute)
			if d := at.Sub(b.clock.Now()); d > 0 {
				b.clock.Advance(d)
			}
			rec, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, "device:life-full", at, makeSMARTMapReader(extendedSMART))
			if err != nil {
				t.Fatalf("evaluate day %d: %v", dayOffset, err)
			}
			if rec.Health.Status != "degraded" && rec.Health.Status != "critical" {
				t.Fatalf("evaluate day %d: health=%s unknown_reason=%s rule_reason=%s model_err=%s", dayOffset, rec.Health.Status, rec.Health.UnknownReason, rec.RuleReason, rec.ModelError)
			}
		}
	}
	b.clock.Advance(5 * time.Minute)
	now := b.clock.Now()

	launched, err := b.repo.TriggerForecastDiagnostics(ctx, "device:life-full", diagKey, workflows.Actor(actor))
	if err != nil || len(launched.Decisions) != 1 {
		t.Fatalf("TriggerForecastDiagnostics: %+v err=%v", launched, err)
	}
	poll, err := b.repo.PollDiagnosticAssignments(ctx, "device:life-full", time.Minute)
	if err != nil || len(poll.Assignments) != 1 {
		t.Fatalf("PollDiagnosticAssignments: %+v err=%v", poll, err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	diagRes, err := workflows.ExecuteAssignedToResult(ctx, runner, poll.Assignments[0], diagKey.Public().(ed25519.PublicKey),
		b.devices["device:life-full"].signing, b.repo.deploymentID, "device:life-full", "boot:life", "ref:life", 35, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, diagRes); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	now = b.clock.Now()

	hist, err := b.repo.PredictionHistory(ctx, "device:life-full", now.Add(-7*24*time.Hour), now, nil, 10)
	if err != nil || len(hist.Records) == 0 {
		t.Fatalf("PredictionHistory: %+v err=%v", hist, err)
	}
	latestPredID := hist.Records[0].ID
	retention := now.Add(30 * 24 * time.Hour)
	for _, req := range []contracts.AuditEvidenceStoreRequestV1{
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:life:tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: "device:life-full", Sequence: 34, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:life:pred", Kind: contracts.AuditEvidencePrediction, DeviceID: "device:life-full", PredictionID: latestPredID, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:life:diag", Kind: contracts.AuditEvidenceDiagnostic, DeviceID: "device:life-full", AssignmentID: launched.Decisions[0].AssignmentID, RetentionExpiresAt: retention},
	} {
		if _, _, err := b.repo.StoreAuditEvidence(ctx, req, actor); err != nil {
			t.Fatalf("StoreAuditEvidence(%s): %v", req.EvidenceID, err)
		}
	}
	if _, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{
		SchemaVersion: contracts.AuditManifestRequestV1Version,
		ManifestID:    "man:life:1",
		PolicyVersion: contracts.AuditManifestPolicyV1,
		ExpiresAt:     retention,
		EvidenceIDs:   []string{"ev:life:tel", "ev:life:pred", "ev:life:diag"},
	}, auditKey, actor); err != nil {
		t.Fatal(err)
	}

	makeConsoleHandler := func(repo *PostgresRepository) http.Handler {
		svc, err := auth.NewService(auth.Config{
			Issuer:       "https://id.example.test",
			PublicOrigin: "https://console.example.test",
			Store:        b.authStore,
			Provider:     auth.NewGitHubProvider(auth.GitHubConfig{}),
			Now:          b.clock.Now,
			Logger:       slog.New(slog.NewTextHandler(b.logs, nil)),
			Devices:      repo.ConsoleDevices(),
			Lifecycle:    repo.ConsoleLifecycle(auditPub, factors),
		})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		svc.Register(mux)
		return mux
	}

	handler := makeConsoleHandler(b.repo)
	viewer, viewerCSRF := b.addSession(t, "viewer:life", auth.RoleViewer, 0)
	admin, adminCSRF := b.addSession(t, "admin:life", auth.RoleAdmin, 0)

	reqPage := func(h http.Handler, method, target string, form url.Values, cookie, csrf string) *httptest.ResponseRecorder {
		var bodyReader *strings.Reader
		if form != nil {
			bodyReader = strings.NewReader(form.Encode())
		} else {
			bodyReader = strings.NewReader("")
		}
		r := httptest.NewRequest(method, target, bodyReader)
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", "https://console.example.test")
			if csrf != "" {
				r.Header.Set("X-CSRF-Token", csrf)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. Viewer access is denied with actionable states and zero leaked manifests/controls.
	for _, target := range []string{
		"/console/api/views/devices/device:life-full/lifecycle",
		"/console/api/views/audit-manifests",
		"/console/api/views/audit-manifests/man:life:1",
	} {
		w := reqPage(handler, http.MethodGet, target, nil, viewer, "")
		if w.Code != http.StatusForbidden {
			t.Fatalf("GET %s as viewer = %d, want 403", target, w.Code)
		}
		if !strings.Contains(w.Body.String(), "access denied") {
			t.Fatalf("GET %s viewer denial missing actionable message", target)
		}
	}
	postForm := url.Values{
		"_csrf":                 {viewerCSRF},
		"currency":              {"USD"},
		"age_months":            {"24"},
		"repair_cost":           {"120"},
		"upgrade_cost":          {"160"},
		"replacement_cost":      {"900"},
		"longevity_window_days": {"30"},
	}
	if w := reqPage(handler, http.MethodPost, "/console/devices/device:life-full/lifecycle", postForm, viewer, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("POST lifecycle as viewer = %d, want 403", w.Code)
	}

	// 2. Sparse device renders explicit insufficient/Not assessed without zeroing null outputs.
	wSparse := reqPage(handler, http.MethodGet, "/console/api/views/devices/device:life-sparse/lifecycle", nil, admin, "")
	if wSparse.Code != http.StatusOK {
		t.Fatalf("GET sparse lifecycle = %d", wSparse.Code)
	}
	sparseBody := wSparse.Body.String()
	if !strings.Contains(sparseBody, "insufficient_evidence") || !strings.Contains(sparseBody, "Not assessed") || !strings.Contains(sparseBody, "Insufficient evidence") {
		t.Fatalf("sparse view missing explicit insufficient states")
	}
	for _, zeroStr := range []string{"0.0%", "0.00 kg CO2e", "0.0 months"} {
		if strings.Contains(sparseBody, zeroStr) {
			t.Fatalf("sparse view coerced null metric to %q", zeroStr)
		}
	}

	// 3. Authorized admin submits valid inputs -> 303 PRG redirect -> persisted across refresh AND controller restart.
	validForm := url.Values{
		"_csrf":                           {adminCSRF},
		"currency":                        {"usd"},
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
		"telemetry_evidence_id":           {"ev:life:tel"},
		"prediction_evidence_id":          {"ev:life:pred"},
		"diagnostic_evidence_ids":         {"ev:life:diag"},
		"longevity_window_days":           {"30"},
	}
	wPost := reqPage(handler, http.MethodPost, "/console/devices/device:life-full/lifecycle", validForm, admin, adminCSRF)
	if wPost.Code != http.StatusSeeOther || wPost.Header().Get("Location") != "/console/devices/device:life-full/lifecycle?saved=1" {
		t.Fatalf("valid POST = %d loc=%q body=%s", wPost.Code, wPost.Header().Get("Location"), wPost.Body.String())
	}

	// Refresh via a brand new PostgresRepository + auth.Service (controller restart).
	reopenedDB, err := database.Open(ctx, b.url)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedDB.Close()
	repo2, err := NewPostgresRepository(ctx, reopenedDB, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	handler2 := makeConsoleHandler(repo2)

	wGet := reqPage(handler2, http.MethodGet, "/console/api/views/devices/device:life-full/lifecycle?saved=1", nil, admin, "")
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET after save/restart = %d", wGet.Code)
	}
	fullBody := wGet.Body.String()
	for _, want := range []string{
		`"Currency":"USD"`,
		`"AgeMonths":"24"`,
		`"RepairCost":"120"`,
		`"UpgradeCost":"160"`,
		`"ReplacementCost":"900"`,
		contracts.LifecyclePolicyV1,
		contracts.SustainabilityMethodologyV1,
		contracts.LongevityMethodologyV1,
		"80% nominal coverage",
		"conservative range",
		"man:life:1",
		"verified",
		"integrity_only",
		"not_established",
		"ev:life:tel",
	} {
		if !strings.Contains(fullBody, want) {
			t.Fatalf("restarted lifecycle view missing %q\n---\n%s", want, fullBody)
		}
	}

	// 4. Stale admin session, cross-device indirect reference, and invalid submission are refused safely.
	staleAdmin, staleCSRF := b.addSession(t, "admin:life-stale", auth.RoleAdmin, 6*time.Minute)
	if wStale := reqPage(handler2, http.MethodPost, "/console/devices/device:life-full/lifecycle", validForm, staleAdmin, staleCSRF); wStale.Code != http.StatusForbidden {
		t.Fatalf("stale admin lifecycle POST = %d, want 403", wStale.Code)
	}
	foreignEvReq := contracts.AuditEvidenceStoreRequestV1{
		SchemaVersion:      contracts.AuditEvidenceStoreV1Version,
		EvidenceID:         "ev:life:sparse-tel",
		Kind:               contracts.AuditEvidenceTelemetry,
		DeviceID:           "device:life-sparse",
		Sequence:           2,
		RetentionExpiresAt: retention,
	}
	if _, _, err := b.repo.StoreAuditEvidence(ctx, foreignEvReq, actor); err != nil {
		t.Fatalf("store foreign evidence: %v", err)
	}
	crossForm := url.Values{
		"_csrf":                 {adminCSRF},
		"telemetry_evidence_id": {"ev:life:sparse-tel"},
		"longevity_window_days": {"30"},
	}
	wCross := reqPage(handler2, http.MethodPost, "/console/devices/device:life-full/lifecycle", crossForm, admin, adminCSRF)
	if wCross.Code != http.StatusBadRequest || strings.Contains(wCross.Body.String(), "device:life-sparse") {
		t.Fatalf("cross-device evidence bind = %d leaked=%v body=%s", wCross.Code, strings.Contains(wCross.Body.String(), "device:life-sparse"), wCross.Body.String())
	}

	// Invalid submission renders 400 with submitted form preserved, without mutating saved inputs.
	invalidForm := url.Values{
		"_csrf":       {adminCSRF},
		"currency":    {"BAD"},
		"age_months":  {"-12"},
		"repair_cost": {"nope"},
	}
	invalidForm.Set("currency", "12")
	wBad := reqPage(handler2, http.MethodPost, "/console/devices/device:life-full/lifecycle", invalidForm, admin, adminCSRF)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid POST = %d, want 400", wBad.Code)
	}
	if !strings.Contains(wBad.Body.String(), `"AgeMonths":"-12"`) || !strings.Contains(wBad.Body.String(), `"RepairCost":"nope"`) || !strings.Contains(wBad.Body.String(), "Submitted lifecycle inputs were rejected") {
		t.Fatalf("400 response lost preserved invalid fields or actionable banner")
	}
	// Reloading after rejected POST still shows previously saved DB values!
	wReload := reqPage(handler2, http.MethodGet, "/console/api/views/devices/device:life-full/lifecycle", nil, admin, "")
	if !strings.Contains(wReload.Body.String(), `"RepairCost":"120"`) || !strings.Contains(wReload.Body.String(), `"Currency":"USD"`) {
		t.Fatalf("rejected POST mutated previously saved DB values")
	}

	// An expired saved reference must leave one device unresolved, not
	// make the entire budget unavailable. Use a later clock on the same DB.
	expiredRepo, err := NewPostgresRepository(ctx, reopenedDB, RepositoryConfig{
		DeploymentID: b.repo.deploymentID, Now: func() time.Time { return retention.Add(time.Second) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := expiredRepo.AuditEvidenceContent(ctx, "ev:life:tel", "device:life-full"); !errors.Is(err, contracts.AuditEvidenceRejectionExpired) {
		t.Fatalf("expected expired evidence, got %v", err)
	}
	saved, action, reasons, err := (&LifecycleConsoleAdapter{repo: expiredRepo}).ReplacementBudgetDevice(ctx, "device:life-full")
	if err != nil || !saved.Saved || action != "insufficient_evidence" || len(reasons) != 1 || reasons[0] != string(contracts.AuditEvidenceRejectionExpired) {
		t.Fatalf("expired budget device: saved=%t action=%q reasons=%v err=%v", saved.Saved, action, reasons, err)
	}

	// 5. Inspect audit manifest detail page, then tamper evidence digest -> live verification surfaces digest_mismatch.
	wMan := reqPage(handler2, http.MethodGet, "/console/api/views/audit-manifests/man:life:1", nil, admin, "")
	if wMan.Code != http.StatusOK || !strings.Contains(wMan.Body.String(), "verified") || !strings.Contains(wMan.Body.String(), "ev:life:pred") {
		t.Fatalf("manifest detail = %d body=%s", wMan.Code, wMan.Body.String())
	}
	if _, err := b.db.Exec(`ALTER TABLE audit_evidence DISABLE TRIGGER audit_evidence_immutable; ALTER TABLE audit_evidence DROP CONSTRAINT audit_evidence_check; UPDATE audit_evidence SET content = '\x00' WHERE evidence_id = 'ev:life:diag'`); err != nil {
		t.Fatal(err)
	}
	wTampered := reqPage(handler2, http.MethodGet, "/console/api/views/audit-manifests/man:life:1", nil, admin, "")
	if wTampered.Code != http.StatusOK || !strings.Contains(wTampered.Body.String(), "digest_mismatch") {
		t.Fatalf("tampered manifest detail = %d, expected digest_mismatch", wTampered.Code)
	}
}

// Sanity check that DeviceLifecycle also accepts clearing saved values back to nullable insufficient state.
func TestSaveLifecycleClearInputsReturnsNullSafely(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	enrollTestDevice(t, b, "device:clear-1")
	adapter := b.repo.ConsoleLifecycle(nil, nil)
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:clear"}
	price := 450.0
	if _, err := adapter.SaveDeviceLifecycleInputs(ctx, "device:clear-1", actor, webconsole.LifecycleInputUpdate{
		Inputs:              contracts.CostAgeInputsV2{Currency: "USD", ReplacementCostMajor: &price},
		LongevityWindowDays: 30,
	}, b.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.SaveDeviceLifecycleInputs(ctx, "device:clear-1", actor, webconsole.LifecycleInputUpdate{
		LongevityWindowDays: 30,
	}, b.clock.Now()); err != nil {
		t.Fatal(err)
	}
	snap, err := adapter.DeviceLifecycle(ctx, "device:clear-1", 0, b.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Saved.Inputs.Currency != "" || snap.Saved.Inputs.ReplacementCostMajor != nil {
		t.Fatalf("cleared fields did not reset to null: %+v", snap.Saved.Inputs)
	}
	if snap.Recommendation == nil || snap.Recommendation.Recommendation.Action != "insufficient_evidence" {
		t.Fatalf("cleared inputs recommendation = %+v", snap.Recommendation)
	}
	var raw map[string]any
	encoded, _ := json.Marshal(snap.Recommendation)
	_ = json.Unmarshal(encoded, &raw)
	if !snap.Saved.Saved {
		t.Fatal("expected Saved=true after explicit save")
	}
}

func TestBudgetEvidenceRejectionsKeepCohortUsable(t *testing.T) {
	for _, err := range []error{contracts.AuditEvidenceRejectionExpired, contracts.AuditEvidenceRejectionNotFound,
		contracts.AuditEvidenceRejectionSourceNotFound, contracts.AuditEvidenceRejectionWrongScope} {
		if code, ok := unresolvedBudgetEvidence(fmt.Errorf("lifecycle: %w", err)); !ok || code != err.Error() {
			t.Errorf("%v should leave the device unresolved with its code, got %q", err, code)
		}
	}
	if _, ok := unresolvedBudgetEvidence(contracts.AuditEvidenceRejectionUnavailable); ok {
		t.Fatal("infrastructure failures must remain visible")
	}
	if code, ok := unresolvedBudgetEvidence(contracts.LifecycleRejectionEvidenceInvalid); !ok || code != "evidence_invalid" {
		t.Fatalf("lifecycle refusal code = %q", code)
	}
	if _, ok := unresolvedBudgetEvidence(fmt.Errorf("database failure")); ok {
		t.Fatal("infrastructure failures must remain visible")
	}
}
