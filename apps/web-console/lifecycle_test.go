package webconsole

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type fakeLifecycleConsole struct {
	snap       DeviceLifecycleSnapshot
	snapErr    error
	saved      SavedLifecycleInputs
	saveErr    error
	manifests  []AuditManifestSummary
	detail     AuditManifestDetail
	detailErr  error
	lastWindow int
}

func (f *fakeLifecycleConsole) DeviceLifecycle(_ context.Context, _ string, windowDays int, _ time.Time) (DeviceLifecycleSnapshot, error) {
	f.lastWindow = windowDays
	return f.snap, f.snapErr
}

func (f *fakeLifecycleConsole) SaveDeviceLifecycleInputs(_ context.Context, _ string, _ contracts.ModelActorV1, _ LifecycleInputUpdate, _ time.Time) (SavedLifecycleInputs, error) {
	return f.saved, f.saveErr
}

func (f *fakeLifecycleConsole) AuditManifests(_ context.Context, _ time.Time) ([]AuditManifestSummary, error) {
	return f.manifests, f.snapErr
}

func (f *fakeLifecycleConsole) AuditManifest(_ context.Context, _ string, _ time.Time) (AuditManifestDetail, error) {
	return f.detail, f.detailErr
}

func TestLifecycleAndAuditPathHelpers(t *testing.T) {
	valid := []string{
		"/console/devices/dev-1/lifecycle",
		"/console/devices/device:a.1/lifecycle",
		"/console/audit-manifests",
		"/console/audit-manifests/man:1",
	}
	for _, p := range valid {
		if !IsDeviceLifecyclePath(p) && !IsAuditManifestsPath(p) {
			t.Fatalf("expected valid path %q", p)
		}
	}
	invalid := []string{
		"/console/devices/dev-1/lifecycle/extra",
		"/console/devices//lifecycle",
		"/console/devices/bad id/lifecycle",
		"/console/audit-manifests/",
		"/console/audit-manifests/a/b",
		"/console/audit-manifests/bad id",
	}
	for _, p := range invalid {
		if IsDeviceLifecyclePath(p) || IsAuditManifestsPath(p) {
			t.Fatalf("expected invalid path %q", p)
		}
	}
}

func TestParseLifecycleInputFormValidationAndPreservation(t *testing.T) {
	goodForm := url.Values{
		"currency":                        {"usd"},
		"age_months":                      {"24.5"},
		"repair_cost":                     {"120"},
		"upgrade_cost":                    {"180.5"},
		"replacement_cost":                {"900"},
		"action":                          {"repair"},
		"device_class":                    {"workstation"},
		"part_category":                   {"storage"},
		"grid_region":                     {"us-average"},
		"horizon_months":                  {"24"},
		"current_energy_kwh_per_year":     {"180"},
		"replacement_energy_kwh_per_year": {"110"},
		"telemetry_evidence_id":           {"ev:tel:1"},
		"prediction_evidence_id":          {"ev:pred:1"},
		"diagnostic_evidence_ids":         {"ev:diag:1, ev:diag:2, ev:diag:1"},
		"longevity_window_days":           {"45"},
	}
	update, raw, errs := ParseLifecycleInputForm(goodForm)
	if len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %v", errs)
	}
	if update.Inputs.Currency != "USD" || *update.Inputs.AgeMonths != 24.5 || *update.Inputs.RepairCostMajor != 120 ||
		len(update.DiagnosticEvidenceIDs) != 2 || update.LongevityWindowDays != 45 || raw.Currency != "USD" {
		t.Fatalf("unexpected parsed update=%+v raw=%+v", update, raw)
	}

	// Clearing all optional inputs must yield nil values rather than zeroes.
	emptyUpdate, _, emptyErrs := ParseLifecycleInputForm(url.Values{})
	if len(emptyErrs) != 0 {
		t.Fatalf("unexpected errors for nullable empty inputs: %v", emptyErrs)
	}
	if emptyUpdate.Inputs.AgeMonths != nil || emptyUpdate.Inputs.RepairCostMajor != nil ||
		emptyUpdate.HorizonMonths != nil || emptyUpdate.LongevityWindowDays != DefaultLongevityWindowDays {
		t.Fatalf("empty form coerced nil to non-nil: %+v", emptyUpdate)
	}

	// Invalid inputs must fail loudly while preserving submitted text.
	badForm := url.Values{
		"currency":                    {"u1"},
		"age_months":                  {"-3"},
		"repair_cost":                 {"NaN"},
		"horizon_months":              {"0"},
		"current_energy_kwh_per_year": {"not-a-number"},
		"telemetry_evidence_id":       {"bad id"},
		"longevity_window_days":       {"999"},
	}
	_, badRaw, badErrs := ParseLifecycleInputForm(badForm)
	if len(badErrs) < 6 {
		t.Fatalf("expected itemized errors for invalid inputs, got %v", badErrs)
	}
	if badRaw.AgeMonths != "-3" || badRaw.RepairCost != "NaN" || badRaw.TelemetryEvidenceID != "bad id" {
		t.Fatalf("submitted raw strings not preserved: %+v", badRaw)
	}
}

func TestBuildDeviceLifecycleViewInsufficientNullSafetyHorizonAndDenied(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	fake := &fakeLifecycleConsole{
		snap: DeviceLifecycleSnapshot{
			DeviceID: "dev-1",
			Recommendation: &contracts.LifecycleRecommendationV1{
				PolicyVersion: contracts.LifecyclePolicyV1,
				Recommendation: contracts.BatchRecommendationV2{
					BatchID: "single-dev-1",
					Action:  "insufficient_evidence",
				},
				Rationale: []contracts.LifecycleRationaleV1{{Code: "missing_cost_inputs"}},
			},
			Sustainability: &contracts.SustainabilityAssessmentV1{
				MethodologyVersion: contracts.SustainabilityMethodologyV1,
				Status:             "insufficient_evidence",
				Reasons:            []string{"factor_set_unavailable"},
			},
			Longevity: &contracts.LongevityEstimateV1{
				MethodologyVersion: contracts.LongevityMethodologyV1,
				Status:             "horizon_limited",
				RemainingLifeMonths: &contracts.LongevityIntervalV1{
					Low:   12.4,
					Point: nil,
					High:  nil,
				},
				RemainingLifeHours: &contracts.LongevityIntervalV1{
					Low:   9058,
					Point: nil,
					High:  nil,
				},
				NominalCoverage: ptrFloat64(0.8),
				Reasons:         []string{"exceeds_supported_horizon"},
			},
			Manifests: []AuditManifestSummary{
				{
					ManifestID:   "man:1",
					CommitmentID: strings.Repeat("a", 64),
					Verification: contracts.AuditManifestVerificationV1{
						EvidenceStatus: "digest_mismatch",
						Scope:          "integrity_only",
						Truthfulness:   "not_established",
						AnchorState:    "unverified",
					},
				},
			},
		},
	}

	// Viewer must receive 403 denied view without invoking admin backend.
	deniedView, status, err := BuildDeviceLifecycleView(context.Background(), fake, "dev-1", url.Values{}, false, "csrf", now)
	if err != nil || status != 403 || !deniedView.AccessDenied {
		t.Fatalf("viewer denial failed: view=%+v status=%d err=%v", deniedView, status, err)
	}
	wDenied := httptest.NewRecorder()
	if err := WritePage(wDenied, status, Page{Title: "Device lifecycle", Section: "devices", Role: "viewer", Subject: "viewer:1", Lifecycle: deniedView}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wDenied.Body.String(), "Lifecycle and audit report access denied") {
		t.Fatalf("denied page missing message: %s", wDenied.Body.String())
	}

	// Admin renders nullable outputs explicitly as Not assessed / horizon_limited, NEVER zero.
	view, status, err := BuildDeviceLifecycleView(context.Background(), fake, "dev-1", url.Values{}, true, "csrf-admin", now)
	if err != nil || status != 200 {
		t.Fatalf("admin view failed: status=%d err=%v", status, err)
	}
	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Device lifecycle", Section: "devices", Role: "admin", Subject: "admin:1", Lifecycle: view}); err != nil {
		t.Fatal(err)
	}
	html := w.Body.String()
	for _, want := range []string{
		"Not assessed",
		"Not provided",
		"exceeds supported horizon",
		"80% nominal coverage",
		"digest_mismatch",
		"integrity_only",
		"not_established",
		`"LongevityHeadline":[`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("rendered lifecycle HTML missing %q:\n%s", want, html)
		}
	}
	for _, forbidden := range []string{
		"0.0%",
		"0.00 kg CO2e",
		"0.0 months",
	} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("rendered lifecycle HTML coerced null output to zero (%q)!\n%s", forbidden, html)
		}
	}

	// Viewer denied on audit manifests list and detail too.
	manView, manStatus, err := BuildAuditManifestsView(context.Background(), fake, false, now)
	if err != nil || manStatus != 403 || !manView.AccessDenied {
		t.Fatalf("manifest viewer denial failed: %+v %d %v", manView, manStatus, err)
	}
}

func ptrFloat64(v float64) *float64 { return &v }

func TestExportQueryParsing(t *testing.T) {
	if d, err := ParseDeviceExportQuery("window_days=45"); err != nil || d != 45 {
		t.Fatalf("window: %d %v", d, err)
	}
	for _, bad := range []string{"window_days=0", "window_days=181", "window_days=1&window_days=2", "x=1", "window_days="} {
		if _, err := ParseDeviceExportQuery(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	ids, limit, err := ParseFleetExportQuery("device_id=b&device_id=a&device_id=a&limit=7")
	if err != nil || limit != 7 || len(ids) != 2 || ids[0] != "a" {
		t.Fatalf("fleet: %v %d %v", ids, limit, err)
	}
	if _, _, err := ParseFleetExportQuery("limit=51"); err == nil {
		t.Fatal("limit over cap accepted")
	}
}

func TestMarshalExportRefusesOversize(t *testing.T) {
	doc := &ReportExport{Notices: []string{strings.Repeat("x", MaxExportBytes)}}
	if _, err := MarshalExport(doc); err != ErrExportTooLarge {
		t.Fatalf("err = %v", err)
	}
	if !IsExportPath("/console/exports/audit-manifests") || IsExportPath("/console/exports/devices/x/other") {
		t.Fatal("IsExportPath wrong")
	}
}
