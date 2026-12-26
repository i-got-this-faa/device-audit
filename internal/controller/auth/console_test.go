package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

func consoleViewPath(path string) string {
	return "/console/api/views" + strings.TrimPrefix(path, "/console")
}

func TestConsoleNavigationAuthorization(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:private", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:private", RoleAdmin)
	client := noRedirectClient()
	for _, path := range []string{"/console", "/console/devices", "/console/devices/fixture-laptop", "/console/workflows", "/console/access"} {
		r := request(t, client, server.URL+consoleViewPath(path), "GET", "", map[string]string{"Accept": "text/html"}, "")
		if r.StatusCode != http.StatusUnauthorized || r.Header.Get("Location") != "" {
			t.Fatalf("anonymous %s: %d", path, r.StatusCode)
		}
		if strings.Contains(readBody(r), "private") {
			t.Fatal("anonymous navigation leaked subject")
		}
		r.Body.Close()
		r = request(t, client, server.URL+consoleViewPath(path), "GET", "", map[string]string{}, viewer)
		want := 200
		if path == "/console/access" {
			want = 403
		}
		body := readBody(r)
		r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("viewer %s: %d", path, r.StatusCode)
		}
		if path == "/console/access" && strings.Contains(body, "admin:private") {
			t.Fatal("denied page leaked bindings")
		}
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("X-Content-Type-Options") != "nosniff" && want == http.StatusOK {
			t.Fatal("unprotected response policy")
		}
		r = request(t, client, server.URL+consoleViewPath(path), "GET", "", map[string]string{}, admin)
		if r.StatusCode != 200 {
			t.Fatalf("admin %s: %d", path, r.StatusCode)
		}
		r.Body.Close()
	}
	clock.Advance(15 * time.Minute)
	for _, path := range []string{"/console/devices", "/console/devices/fixture-laptop", "/console/workflows", "/console/access"} {
		r := request(t, client, server.URL+consoleViewPath(path), "GET", "", map[string]string{}, admin)
		body := readBody(r)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized || strings.Contains(body, "private") {
			t.Fatalf("expired %s: %d", path, r.StatusCode)
		}
	}
	for _, target := range []string{"//attacker.example", "/console/devices?next=https://attacker.example", "/console/devices/../access", "/console/api/devices/x/inventory", "/console/workflows/evil", "/console/devices/", "/console/devices/bad id", "/console/devices/.hidden", "/console/devices/fixture-laptop?fixture=live", "/console/devices/fixture-laptop/extra"} {
		if allowedReturnTo(target) {
			t.Fatalf("unsafe return path %q", target)
		}
	}
	for _, target := range []string{"/console/recommendations", "/console/insights", "/console/onboarding", "/console/devices/fixture-laptop"} {
		if !allowedReturnTo(target) {
			t.Fatalf("console page %q refused as a return path", target)
		}
	}
}

func TestConsoleEscapesSubjectsAndFailsClosed(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	subject := `<script>alert("subject")</script>`
	id, _ := addSession(t, store, clock, subject, RoleViewer)
	r := request(t, noRedirectClient(), server.URL+"/console/api/views", "GET", "", nil, id)
	body := readBody(r)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("console view status=%d content-type=%q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	var page webconsole.Page
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatalf("console view is not JSON: %v", err)
	}
	if page.Subject != subject {
		t.Fatalf("subject did not round-trip: %q", page.Subject)
	}
	// encoding/json escapes angle brackets, so the subject can never leave the
	// response as executable markup.
	if strings.Contains(body, "<script") {
		t.Fatal("unescaped subject")
	}
	store.setFail(true)
	r = request(t, noRedirectClient(), server.URL+"/console/api/views/devices/fixture-laptop", "GET", "", nil, id)
	body = readBody(r)
	r.Body.Close()
	if r.StatusCode != 503 || strings.Contains(body, "subject") || strings.Contains(body, `"Subject":`) {
		t.Fatal("unavailable store leaked protected shell")
	}
}

// browserDevices is a test-only enrolled inventory for the browser suite.
// Devices report at read time unless a control pins an older observation.
type browserDevices struct {
	mu                 sync.Mutex
	observed           map[string]time.Duration
	fail               bool
	denied             bool
	predictionsFail    bool
	predictionsEmpty   bool
	predictionScenario string
	precisePercentages bool
	// healthyCondition attaches a healthy storage verdict to every sample.
	healthyCondition bool
	// partial makes the roster page forever so the overview hits its page limit.
	partial bool
}

var browserDeviceIDs = []string{"endpoint:browser-a", "endpoint:browser-b", "endpoint:browser-fixture"}

func (d *browserDevices) state(id string, now time.Time) contracts.DeviceStateV1 {
	zero, latency := 0.0, 18.25
	metrics := contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &zero, Unit: "percent"},
		BatteryPercent:   &contracts.MetricV2{Unit: "percent", MissingReason: "sensor_unavailable"},
		NetworkLatencyMS: &contracts.MetricV2{Value: &latency, Unit: "milliseconds"}}
	if d.precisePercentages {
		memory, disk := 7.052148828553577, 24.694385305407653
		metrics.MemoryPercent = &contracts.MetricV2{Value: &memory, Unit: "percent"}
		metrics.DiskUsedPercent = &contracts.MetricV2{Value: &disk, Unit: "percent"}
	}
	source := "endpoint"
	if strings.HasSuffix(id, "fixture") {
		source = "fixture"
	}
	observed := now.Add(-d.observed[id]).Truncate(time.Second)
	latest := &contracts.LatestSampleV1{Sequence: 9, Source: source, CollectedAt: observed, ReceivedAt: observed,
		RequestSHA256: strings.Repeat("0f", 32), Metrics: metrics, Sensors: contracts.SensorStates(metrics)}
	if d.healthyCondition || d.predictionScenario == "baseline-wear" {
		wear := 5.0
		if d.predictionScenario == "baseline-wear" && id == "endpoint:browser-a" {
			wear = 100
		}
		latest.Condition = &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
			Storage: []contracts.StorageConditionV1{{ID: "disk-0", MediaType: "ssd", BusType: "nvme",
				PercentageUsed: &contracts.MetricV2{Value: &wear, Unit: "percent"}}}}
	}
	return contracts.DeviceStateV1{DeviceID: id, SigningKeyID: "key:" + id, EnrolledAt: observed.Add(-time.Hour), LastSequence: 9, Latest: latest}
}

func (d *browserDevices) DeviceStates(_ context.Context, after string, _ int) (contracts.DeviceStatePageV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	page := contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{}}
	if d.fail {
		return page, errors.New("synthetic inventory outage")
	}
	if d.partial && strings.HasPrefix(after, "page:") {
		next := after + "+"
		page.NextAfter = &next
		return page, nil
	}
	for _, id := range browserDeviceIDs {
		if id > after {
			page.Devices = append(page.Devices, d.state(id, time.Now()))
		}
	}
	if d.partial && after == "" {
		next := "page:1"
		page.NextAfter = &next
	}
	return page, nil
}

func (d *browserDevices) FilteredDeviceStates(_ context.Context, filter webconsole.DeviceHardwareFilter, after string, limit int) (contracts.DeviceStatePageV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	page := contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{}}
	if d.fail {
		return page, errors.New("synthetic inventory outage")
	}
	if limit <= 0 || limit > contracts.DeviceStatePageMaxV1 {
		limit = contracts.DeviceStatePageDefaultV1
	}
	now := time.Now()
	for _, id := range browserDeviceIDs {
		if id <= after {
			continue
		}
		inv, ok := browserInventories[id]
		if !ok {
			continue
		}
		if filter.Manufacturer != "" && inv.Manufacturer != filter.Manufacturer {
			continue
		}
		if filter.Model != "" && inv.Model != filter.Model {
			continue
		}
		if len(page.Devices) == limit {
			next := page.Devices[len(page.Devices)-1].DeviceID
			page.NextAfter = &next
			break
		}
		page.Devices = append(page.Devices, d.state(id, now))
	}
	return page, nil
}

func (d *browserDevices) DeviceState(_ context.Context, id string) (contracts.DeviceStateV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return contracts.DeviceStateV1{}, errors.New("synthetic inventory outage")
	}
	for _, known := range browserDeviceIDs {
		if known == id {
			return d.state(id, time.Now()), nil
		}
	}
	return contracts.DeviceStateV1{}, webconsole.ErrDeviceNotFound
}

// TelemetryHistory serves three synthetic samples ending at read time. The
// middle one carries a denied sensor and an error-evidence reference.
func (d *browserDevices) TelemetryHistory(_ context.Context, id string, from, to time.Time, after string, _ int) (contracts.TelemetryHistoryV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return contracts.TelemetryHistoryV1{}, errors.New("synthetic inventory outage")
	}
	if !slices.Contains(browserDeviceIDs, id) {
		return contracts.TelemetryHistoryV1{}, webconsole.ErrDeviceNotFound
	}
	if !from.Before(to) || to.Sub(from) > contracts.TelemetryHistoryWindowMaxV1 {
		return contracts.TelemetryHistoryV1{}, webconsole.ErrDeviceQueryInvalid
	}
	page := contracts.TelemetryHistoryV1{From: from, To: to, Samples: []contracts.HistorySampleV1{}}
	zero := 0.0
	for i := range 3 {
		collected := to.Add(-time.Duration(3-i) * time.Minute).Truncate(time.Second)
		if collected.Before(from) || (after != "" && i == 0) {
			continue
		}
		metrics := contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &zero, Unit: "percent"}}
		refs := []contracts.LogReferenceV2{}
		if i == 1 {
			metrics.TemperatureC = &contracts.MetricV2{Unit: "celsius", MissingReason: "permission_denied"}
			refs = append(refs, contracts.LogReferenceV2{ReferenceID: "log:system", SHA256: strings.Repeat("cd", 32), ByteSize: 512,
				WindowStart: collected.Add(-time.Minute), WindowEnd: collected})
		}
		page.Samples = append(page.Samples, contracts.HistorySampleV1{Sequence: uint64(i + 2), Source: "endpoint", CollectedAt: collected,
			ReceivedAt: collected, RequestSHA256: strings.Repeat("0f", 32), Metrics: metrics, LogReferences: refs})
	}
	if after == "" && len(page.Samples) > 0 {
		next := "1.2"
		page.NextAfter = &next
		page.Samples = page.Samples[:1]
	}
	return page, nil
}

// browserPrediction builds browser-a's records: an unknown, evidence-less
// assessment and a known, expiring one. Browser-b's newest record has expired.
func browserPrediction(id uint64, deviceID string, asOf time.Time, known bool) contracts.PredictionHistoryRecordV1 {
	rec := contracts.PredictionHistoryRecordV1{ID: id, AsOf: asOf, RecordedAt: asOf, RulesVersion: "rules.v1", RuleReason: "no_telemetry_evidence",
		ModelStatus: "unavailable", Features: contracts.PredictionFeatureRefV1{FeatureVersion: "ct03.v1", Status: "missing"},
		Health: contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: "insufficient_evidence"}}
	if !known {
		return rec
	}
	probability, horizon, expires := 0.125, uint32(72), asOf.Add(time.Hour)
	rec.RuleReason, rec.ModelStatus, rec.ExpiresAt = "model_ready", "ready", &expires
	rec.Health = contracts.HealthV2{Status: "degraded", Probability: &probability, ProbabilityUnit: "probability", HorizonHours: &horizon}
	rec.ModelProvenance = &contracts.PredictionModelProvenanceV1{Version: "model:browser", SHA256: strings.Repeat("aa", 32),
		PolicyVersion: "ml05.v1", PolicySHA256: strings.Repeat("bb", 32), EvaluationSHA256: strings.Repeat("cc", 32)}
	rec.Evidence = &contracts.PredictionEvidenceRefV1{Sequence: 9, CollectedAt: asOf.Add(-time.Minute), ReceivedAt: asOf.Add(-time.Minute),
		PayloadSHA256: strings.Repeat("dd", 32), RequestSHA256: strings.Repeat("0f", 32), Source: "endpoint", TelemetrySchemaVersion: contracts.TelemetryV2Version}
	rec.Features.Status, rec.Features.FeatureCount, rec.Features.SamplesRead = contracts.FeatureStatusComplete, 12, 60
	rec.Prediction = &contracts.PredictionV2{DeviceID: deviceID, GeneratedAt: asOf, ExpiresAt: expires, Health: rec.Health,
		Forecasts: []contracts.FaultForecastV2{{Category: "storage", Probability: probability, ProbabilityUnit: "probability", HorizonHours: horizon}}}
	return rec
}

// browserBaselinePrediction is a record the model scored healthy while the
// fault baseline still builds: no verdict, and nothing for the admin to do.
func browserBaselinePrediction(id uint64, deviceID string, asOf time.Time) contracts.PredictionHistoryRecordV1 {
	rec := browserPrediction(id, deviceID, asOf, true)
	rec.RuleReason, rec.Prediction = "insufficient_fault_baseline_for_healthy", nil
	rec.Health = contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: "insufficient_evidence"}
	rec.FaultBaseline.Current = contracts.PredictionFaultWindowRefV1{Days: 7, SampledDays: 7, Sufficient: true}
	rec.FaultBaseline.Baseline = contracts.PredictionFaultWindowRefV1{Days: 21, SampledDays: 5}
	return rec
}

func (d *browserDevices) predictionRecords(id string, now time.Time) []contracts.PredictionHistoryRecordV1 {
	now = now.UTC().Truncate(time.Second)
	switch id {
	case "endpoint:browser-a":
		return []contracts.PredictionHistoryRecordV1{browserPrediction(1, id, now.Add(-2*time.Hour), false),
			browserBaselinePrediction(4, id, now.Add(-time.Hour)), browserPrediction(2, id, now.Add(-10*time.Minute), true)}
	case "endpoint:browser-b":
		return []contracts.PredictionHistoryRecordV1{browserPrediction(3, id, now.Add(-3*time.Hour), true)}
	}
	return nil
}

func (d *browserDevices) PredictionHistory(_ context.Context, id string, from, to time.Time, after string, _ int) (contracts.PredictionHistoryV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.fail:
		return contracts.PredictionHistoryV1{}, errors.New("synthetic inventory outage")
	case d.denied:
		return contracts.PredictionHistoryV1{}, webconsole.ErrPredictionEvidenceDenied
	case !slices.Contains(browserDeviceIDs, id):
		return contracts.PredictionHistoryV1{}, webconsole.ErrDeviceNotFound
	case !from.Before(to) || to.Sub(from) > contracts.PredictionHistoryWindowMaxV1:
		return contracts.PredictionHistoryV1{}, webconsole.ErrDeviceQueryInvalid
	}
	page := contracts.PredictionHistoryV1{From: from, To: to, Records: []contracts.PredictionHistoryRecordV1{}}
	for _, rec := range d.predictionRecords(id, time.Now()) {
		if !rec.AsOf.Before(from) && rec.AsOf.Before(to) && after == "" {
			page.Records = append(page.Records, rec)
		}
	}
	return page, nil
}

func (d *browserDevices) LatestPrediction(_ context.Context, id string) (contracts.LatestPredictionV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail || d.predictionsFail {
		return contracts.LatestPredictionV1{}, errors.New("synthetic prediction outage")
	}
	if d.denied {
		return contracts.LatestPredictionV1{}, webconsole.ErrPredictionEvidenceDenied
	}
	if d.predictionsEmpty {
		return contracts.LatestPredictionV1{}, webconsole.ErrDeviceNotFound
	}
	now := time.Now().UTC()
	records := d.predictionRecords(id, now)
	if len(records) == 0 {
		return contracts.LatestPredictionV1{}, webconsole.ErrDeviceNotFound
	}
	rec := records[len(records)-1]
	scenario := d.predictionScenario
	if scenario == "mixed" {
		scenario = "insufficient_evidence"
		if id == "endpoint:browser-a" {
			scenario = "healthy"
		}
	}
	switch scenario {
	case "healthy":
		rec = browserPrediction(rec.ID, id, now.Add(-time.Minute), true)
		prob := 0.02
		rec.Health.Status, rec.Health.Probability = "healthy", &prob
		rec.Prediction.Health = rec.Health
	case "insufficient_evidence", "baseline-wear":
		rec = browserBaselinePrediction(rec.ID, id, now.Add(-time.Minute))
	case "model_unavailable", "other":
		if scenario == "other" {
			rec.ExpiresAt = nil
		}
		rec.ModelStatus, rec.ModelProvenance, rec.Prediction = "unavailable", nil, nil
		rec.RuleReason = scenario
		rec.Health = contracts.HealthV2{Status: "unknown", UnknownReason: scenario, ProbabilityUnit: "probability"}
	}
	latest := contracts.LatestPredictionV1{EvaluatedAt: now, Record: rec, CurrentHealth: rec.Health}
	if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
		latest.Stale = true
		latest.CurrentHealth = contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: "stale_evidence"}
	}
	return latest, nil
}

func (d *browserDevices) set(update func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	update()
}

// fixtureProvider signs in the synthetic account a browser test chose. It
// stands in for GitHub so the browser suite can also drive viewer pages, a
// role GitHub sign-in never grants.
type fixtureProvider struct {
	callback string
	mu       sync.Mutex
	subject  string
	role     Role
}

func (p *fixtureProvider) use(subject string, role Role) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.subject, p.role = subject, role
}

func (p *fixtureProvider) AuthCodeURL(_ context.Context, state, _, _ string) (string, error) {
	return p.callback + "?" + url.Values{"state": {state}, "code": {"fixture"}}.Encode(), nil
}

func (p *fixtureProvider) Exchange(_ context.Context, _, _, nonce string) (Identity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Identity{Issuer: GitHubIssuer, Subject: p.subject, Nonce: nonce, AuthenticatedAt: time.Now().UTC(),
		AMR: []string{"mfa"}, Role: p.role, GrantedBy: "fixture"}, nil
}

type browserPartPrices struct{}

func (browserPartPrices) Lookup(_ context.Context, part pricing.PublicPart, market string) (pricing.SearchResult, error) {
	if part.Manufacturer != "Dell" || part.PartNumber != "ABC-123" || market != "IN" {
		return pricing.SearchResult{}, pricing.ErrInvalidPart
	}
	leads := []pricing.Lead{{Title: "Dell ABC-123 fan", Seller: "seller.example", URL: "https://seller.example/offer",
		Currency: "INR", PriceMinor: 149950, Availability: "reported_in_stock", Match: pricing.MatchRetailerPartNumber, Condition: pricing.ConditionNew}}
	now := time.Now().UTC()
	return pricing.SearchResult{Provider: "firecrawl+ebay", Market: market, Currency: "INR", CheckedAt: now, ExpiresAt: now.Add(6 * time.Hour),
		Leads: leads, Estimate: pricing.Summarize(leads, "INR")}, nil
}

type browserBudgetLifecycle struct {
	*browserLifecycleFixture
	mu    sync.Mutex
	empty bool
	fail  bool
}

// SavedLifecycleCosts reports no saved costs; the browser check mocks a priced plan.
func (b *browserBudgetLifecycle) SavedLifecycleCosts(context.Context, []string) (map[string]contracts.CostAgeInputsV2, error) {
	return map[string]contracts.CostAgeInputsV2{}, nil
}

func (b *browserBudgetLifecycle) ReplacementBudgetDevice(ctx context.Context, id string) (webconsole.SavedLifecycleInputs, string, []string, error) {
	b.mu.Lock()
	empty, fail := b.empty, b.fail
	b.mu.Unlock()
	if fail {
		return webconsole.SavedLifecycleInputs{}, "", nil, errors.New("synthetic budget outage")
	}
	if empty {
		return webconsole.SavedLifecycleInputs{DeviceID: id}, "insufficient_evidence", []string{contracts.RationaleCostAgeMissing}, nil
	}
	return (testBudgetLifecycle{}).ReplacementBudgetDevice(ctx, id)
}

// This fixture is compiled only by go test. It provides real TLS routes with
// synthetic accounts and an in-memory auth store, never a login bypass in
// the controller binary.
func consoleBrowserFixture(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	consoleUI, err := webconsole.NewConsoleUI(os.Getenv("DEVICE_AUDIT_CONSOLE_UI_ORIGIN"))
	if err != nil {
		t.Fatal(err)
	}
	webconsole.RegisterConsoleUI(mux, consoleUI)
	app := httptest.NewTLSServer(mux)
	t.Cleanup(app.Close)
	provider := &fixtureProvider{callback: app.URL + "/auth/callback"}
	provider.use("viewer:browser", RoleViewer)
	s, err := NewService(Config{Issuer: GitHubIssuer, PublicOrigin: app.URL, Store: newMemoryStore(), Provider: provider, RequiredAMR: "mfa",
		Pricing: pricing.NewCatalogue(browserPartPrices{}, nil), FleetParts: browserFleetParts{}, Components: &manualTestStore{},
		Surveys: &assistantSurveyRepo{campaigns: []peripherals.Campaign{
			{Assignment: peripherals.Assignment{OpensAt: time.Now().AddDate(0, 0, -8), ClosesAt: time.Now().AddDate(0, 0, -1)},
				Trend: peripherals.CycleTrend{EligibleDevices: 8, RespondedDevices: 5, Monitor: peripherals.Breakdown{NotWorking: 2}}},
		}},
		Assistant: fleetAssistantFunc(func(_ context.Context, question string, snapshot assistant.FleetSummary) (assistant.Explanation, error) {
			return assistant.Explanation{Text: fmt.Sprintf("The fixture fleet has %d devices.", snapshot.Total), EvidencePath: "/console/devices", EvidenceAsOf: snapshot.EvaluatedAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Register(mux)
	store := s.store.(*memoryStore)
	devices := &browserDevices{observed: map[string]time.Duration{}, precisePercentages: true}
	s.devices = devices
	diagnostics := &browserDiagnostics{now: time.Now}
	s.UseDiagnostics(diagnostics)
	budgetLifecycle := &browserBudgetLifecycle{browserLifecycleFixture: newBrowserLifecycleFixture(t, s.now)}
	s.UseLifecycle(budgetLifecycle)
	s.federated = browserFederated{}
	registerBrowserFleetFixture(s, mux, devices)
	alertsFixture := registerBrowserAlertsFixture(s, mux)
	s.UseInsights(browserInsights{})
	mux.HandleFunc("POST /__test/{action}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("action") {
		case "expire":
			store.mu.Lock()
			for key, session := range store.sessions {
				session.IdleExpiresAt = time.Now()
				store.sessions[key] = session
			}
			store.mu.Unlock()
		case "viewer":
			provider.use("viewer:browser", RoleViewer)
		case "admin":
			provider.use("admin:browser", RoleAdmin)
		case "unknown":
			provider.use("unknown:private", "")
		case "outage":
			store.setFail(true)
		case "restore":
			store.setFail(false)
		case "stale-b":
			devices.set(func() { devices.observed["endpoint:browser-b"] = webconsole.StaleAfter + time.Minute })
		case "offline-b":
			devices.set(func() { devices.observed["endpoint:browser-b"] = webconsole.OfflineAfter + time.Minute })
		case "all-healthy":
			devices.set(func() { clear(devices.observed); devices.healthyCondition = true })
		case "unjudged":
			devices.set(func() { devices.healthyCondition = false })
		case "partial-on":
			devices.set(func() { devices.partial = true })
		case "partial-off":
			devices.set(func() { devices.partial = false })
		case "devices-outage":
			devices.set(func() { devices.fail = true })
		case "devices-restore":
			devices.set(func() { devices.fail = false })
		case "predictions-denied":
			devices.set(func() { devices.denied = true })
		case "predictions-empty":
			devices.set(func() { devices.predictionsEmpty = true; devices.predictionsFail = false; devices.denied = false })
		case "predictions-outage":
			devices.set(func() { devices.predictionsFail = true; devices.predictionsEmpty = false })
		case "model_unavailable", "insufficient_evidence", "mixed", "baseline-wear":
			devices.set(func() { devices.predictionScenario = r.PathValue("action") })
		case "predictions-healthy":
			devices.set(func() {
				devices.predictionScenario = "healthy"
				devices.predictionsEmpty = false
				devices.predictionsFail = false
				devices.denied = false
			})
		case "diagnostic-lease", "diagnostic-fail", "diagnostic-late":
			diagnostics.device(strings.TrimPrefix(r.PathValue("action"), "diagnostic-"))
		case "predictions-restore":
			devices.set(func() {
				devices.denied = false
				devices.predictionsEmpty = false
				devices.predictionsFail = false
				devices.predictionScenario = ""
			})
		case "budget-empty":
			budgetLifecycle.mu.Lock()
			budgetLifecycle.empty, budgetLifecycle.fail = true, false
			budgetLifecycle.mu.Unlock()
		case "budget-outage":
			budgetLifecycle.mu.Lock()
			budgetLifecycle.empty, budgetLifecycle.fail = false, true
			budgetLifecycle.mu.Unlock()
		case "budget-restore":
			budgetLifecycle.mu.Lock()
			budgetLifecycle.empty, budgetLifecycle.fail = false, false
			budgetLifecycle.mu.Unlock()
		case "alerts-empty":
			alertsFixture.mu.Lock()
			alertsFixture.empty, alertsFixture.fail = true, false
			alertsFixture.mu.Unlock()
		case "alerts-outage":
			alertsFixture.mu.Lock()
			alertsFixture.empty, alertsFixture.fail = false, true
			alertsFixture.mu.Unlock()
		case "alerts-restore":
			alertsFixture.reset()
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return app
}

func TestConsoleBrowser(t *testing.T) {
	if os.Getenv("CONSOLE_BROWSER_TEST") != "1" {
		t.Skip("run make browser-check with Bun and a Chromium executable")
	}
	app := consoleBrowserFixture(t)
	bun := os.Getenv("DASHBOARD_BUN")
	if bun == "" {
		bun = "bun"
	}
	// Each script gets its own deadline so a slow earlier script on a loaded
	// machine does not starve the later ones.
	for _, script := range []struct{ name, path string }{
		{"browser", "../../../apps/web-console/tests/browser.mjs"},
		{"fleet browser", "../../../apps/web-console/tests/fleet_browser.mjs"},
		{"insights browser", "../../../apps/web-console/tests/insights_browser.mjs"},
		{"components browser", "../../../apps/web-console/tests/components_browser.mjs"},
		{"feedback browser", "../../../apps/web-console/tests/feedback_browser.mjs"},
		{"agent updates browser", "../../../apps/web-console/tests/agent_updates_browser.mjs"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		output, err := exec.CommandContext(ctx, bun, script.path, app.URL).CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("%s acceptance: %v\n%s", script.name, err, output)
		}
		t.Log(string(output))
	}
}

func TestConsolePreview(t *testing.T) {
	path := os.Getenv("CONSOLE_PREVIEW_FILE")
	if path == "" {
		t.Skip("set CONSOLE_PREVIEW_FILE for a synthetic preview")
	}
	app := consolePreviewFixture(t)
	if err := os.WriteFile(path, []byte(app.URL), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Synthetic console preview: %s", app.URL)
	duration := 10 * time.Minute
	if raw := os.Getenv("CONSOLE_PREVIEW_DURATION"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("invalid CONSOLE_PREVIEW_DURATION %q: %v", raw, err)
		}
		duration = parsed
	}
	if duration <= 0 {
		<-t.Context().Done()
		return
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-t.Context().Done():
	case <-timer.C:
	}
}

type browserFleetParts struct{}

func (f browserFleetParts) PartsForDevice(ctx context.Context, market, device string) ([]pricing.FleetPart, bool, error) {
	if device == "endpoint:browser-a" {
		parts, _, _ := f.FleetParts(ctx, market)
		return parts, false, nil
	}
	if device != "" {
		return []pricing.FleetPart{}, false, nil
	}
	return f.FleetParts(ctx, market)
}

// One priced part with three new listings, and one part not priced yet that
// browserPartPrices can look up.
func (browserFleetParts) FleetParts(_ context.Context, market string) ([]pricing.FleetPart, bool, error) {
	priced := pricing.SearchResult{Provider: "ebay", Market: market, Currency: "INR", CheckedAt: time.Now().UTC().Add(-time.Minute)}
	for _, minor := range []int64{300000, 320000, 340000} {
		priced.Leads = append(priced.Leads, pricing.Lead{Title: "Kingston KVR32S22S8/16 16GB", URL: "https://seller.example/ram",
			Currency: "INR", PriceMinor: minor, Availability: "reported_in_stock", Condition: "new"})
	}
	return []pricing.FleetPart{
		{PublicPart: pricing.PublicPart{Manufacturer: "KINGSTON", PartNumber: "KVR32S22S8/16"}, Type: "memory", Devices: 14, Result: &priced},
		{PublicPart: pricing.PublicPart{Manufacturer: "Dell", PartNumber: "ABC-123"}, Type: "storage", Devices: 3},
	}, false, nil
}
