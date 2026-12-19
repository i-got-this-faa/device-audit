package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestDashboardOverviewAuthorizationAndData(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{observed: map[string]time.Duration{}})
	server := newTestServer(t, s)
	viewer, csrf := addSession(t, store, clock, "viewer:dashboard", RoleViewer)
	client := noRedirectClient()
	const path = "/console/api/dashboard/overview"
	call := func(method, path, id string, headers map[string]string, want int) string {
		t.Helper()
		r := request(t, client, server.URL+path, method, "", headers, id)
		defer r.Body.Close()
		body := readBody(r)
		if r.StatusCode != want || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: returned %d (%s), want %d with no-store", method, path, r.StatusCode, body, want)
		}
		if want != http.StatusOK && strings.Contains(body, "endpoint:browser") {
			t.Fatal("dashboard refusal exposed fleet data")
		}
		return body
	}
	jsonHeaders := map[string]string{"Accept": "application/json"}
	call("GET", path, "", jsonHeaders, http.StatusUnauthorized)
	call("GET", path+"?fixture=live", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?deployment_id=deployment:dashboard", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?signal=not_a_signal", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?subsystem=not_a_subsystem", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?freshness=not_a_freshness", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?signal=", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?search=", viewer, jsonHeaders, http.StatusBadRequest)
	call("GET", path+"?search=%0a", viewer, jsonHeaders, http.StatusBadRequest)

	filteredBody := call("GET", path+"?subsystem=cpu", viewer, jsonHeaders, http.StatusOK)
	var filtered webconsole.DashboardSnapshot
	if err := json.Unmarshal([]byte(filteredBody), &filtered); err != nil {
		t.Fatal(err)
	}
	if filtered.Filter == nil || filtered.Filter.Subsystem != "cpu" || filtered.Total != 3 || len(filtered.Rows) != 3 {
		t.Fatalf("unexpected filtered dashboard snapshot: %s", filteredBody)
	}

	signalBody := call("GET", path+"?signal=battery_health", viewer, jsonHeaders, http.StatusOK)
	var bySignal webconsole.DashboardSnapshot
	if err := json.Unmarshal([]byte(signalBody), &bySignal); err != nil {
		t.Fatal(err)
	}
	if bySignal.Filter == nil || bySignal.Filter.Signal != "battery_health" || bySignal.Total != 3 || len(bySignal.Rows) != 0 {
		t.Fatalf("unexpected signal-filtered dashboard snapshot: %s", signalBody)
	}

	searchBody := call("GET", path+"?search=browser-b", viewer, jsonHeaders, http.StatusOK)
	var bySearch webconsole.DashboardSnapshot
	if err := json.Unmarshal([]byte(searchBody), &bySearch); err != nil {
		t.Fatal(err)
	}
	if bySearch.Filter == nil || bySearch.Filter.Search != "browser-b" || bySearch.Total != 3 || len(bySearch.Rows) != 1 || bySearch.Rows[0].ID != "endpoint:browser-b" {
		t.Fatalf("unexpected search-filtered dashboard snapshot: %s", searchBody)
	}
	body := call("GET", path, viewer, jsonHeaders, http.StatusOK)
	var data webconsole.DashboardSnapshot
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		t.Fatal(err)
	}
	// All three devices are current, so the default action queue is empty.
	if data.State != "ready" || data.Total != 3 || data.FixtureCount != 1 || len(data.Rows) != 0 || data.AttentionCount != 0 || data.Condition.NotReported != 3 {
		t.Fatalf("unexpected dashboard snapshot: %s", body)
	}
	currentBody := call("GET", path+"?freshness=current", viewer, jsonHeaders, http.StatusOK)
	var current webconsole.DashboardSnapshot
	if err := json.Unmarshal([]byte(currentBody), &current); err != nil {
		t.Fatal(err)
	}
	if len(current.Rows) != 3 {
		t.Fatalf("unexpected current-view dashboard snapshot: %s", currentBody)
	}
	for _, row := range current.Rows {
		cpu, memory := row.Readings[0], row.Readings[1]
		if cpu.Value == nil || *cpu.Value != "0" || cpu.Unit != "%" || memory.Value != nil || row.Condition != "not-reported" {
			t.Fatalf("dashboard merged zero with missing data: %s", currentBody)
		}
	}
	devices := s.devices.(*browserDevices)
	devices.set(func() { devices.fail = true })
	call("GET", path, viewer, jsonHeaders, http.StatusServiceUnavailable)
	call("POST", "/auth/logout", viewer, jsonHeaders, http.StatusForbidden)
	call("POST", "/auth/logout", viewer, map[string]string{
		"Accept": "application/json", "Origin": "https://console.example.test", "X-CSRF-Token": csrf,
	}, http.StatusNoContent)
	call("GET", path, viewer, jsonHeaders, http.StatusUnauthorized)
}

func TestDashboardBrowser(t *testing.T) {
	if os.Getenv("DASHBOARD_BROWSER_TEST") != "1" {
		t.Skip("run make dashboard-browser-check with Bun and a Chromium executable")
	}
	if os.Getenv("DEVICE_AUDIT_CONSOLE_UI_ORIGIN") == "" {
		t.Fatal("start Next.js and set DEVICE_AUDIT_CONSOLE_UI_ORIGIN")
	}
	app := consoleBrowserFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bun := os.Getenv("DASHBOARD_BUN")
	if bun == "" {
		bun = "bun"
	}
	cmd := exec.CommandContext(ctx, bun, "../../../apps/web-console/tests/dashboard_browser.mjs", app.URL)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dashboard browser acceptance: %v\n%s", err, output)
	}
	t.Log(string(output))
}

type plainDeviceReader struct {
	devices []contracts.DeviceStateV1
}

func (p plainDeviceReader) DeviceStates(context.Context, string, int) (contracts.DeviceStatePageV1, error) {
	return contracts.DeviceStatePageV1{Devices: p.devices}, nil
}

func (plainDeviceReader) DeviceState(context.Context, string) (contracts.DeviceStateV1, error) {
	return contracts.DeviceStateV1{}, webconsole.ErrDeviceNotFound
}

func (plainDeviceReader) TelemetryHistory(context.Context, string, time.Time, time.Time, string, int) (contracts.TelemetryHistoryV1, error) {
	return contracts.TelemetryHistoryV1{}, nil
}

func TestDashboardOverviewSecondaryStatsAndSourceIsolation(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	devices := &browserDevices{observed: map[string]time.Duration{}, healthyCondition: true}
	budget := &browserBudgetLifecycle{}
	s.UseDevices(devices)
	s.UseLifecycle(budget)
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:stats", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:stats", RoleAdmin)
	client := noRedirectClient()

	fetch := func(sessionID string) webconsole.DashboardSnapshot {
		t.Helper()
		r := request(t, client, server.URL+"/console/api/dashboard/overview", "GET", "", map[string]string{"Accept": "application/json"}, sessionID)
		defer r.Body.Close()
		body := readBody(r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("overview status = %d, body = %s", r.StatusCode, body)
		}
		var snap webconsole.DashboardSnapshot
		if err := json.Unmarshal([]byte(body), &snap); err != nil {
			t.Fatalf("decode snapshot: %v (%s)", err, body)
		}
		return snap
	}

	// Viewer sees reporting, freshness and open predictions, never admin-only budget.
	vSnap := fetch(viewer)
	if vSnap.Reporting != 3 || vSnap.Total != 3 || vSnap.LatestSampleAgeSeconds == nil {
		t.Fatalf("viewer reporting/freshness = %+v", vSnap)
	}
	if vSnap.Predictions == nil || vSnap.Predictions.State != "ready" || vSnap.Predictions.Open != 1 || vSnap.Predictions.Degraded != 1 || vSnap.Predictions.Assessed != 1 || vSnap.Predictions.Stale != 1 {
		t.Fatalf("viewer predictions = %+v", vSnap.Predictions)
	}
	if vSnap.Predictions.Href != "/console/devices/endpoint:browser-a/predictions" {
		t.Fatalf("open prediction href = %q", vSnap.Predictions.Href)
	}
	if vSnap.Budget != nil {
		t.Fatalf("viewer must not receive admin-only budget: %+v", vSnap.Budget)
	}

	// Admin also sees replacement budget total (excluding fixture devices).
	aSnap := fetch(admin)
	if aSnap.Budget == nil || aSnap.Budget.State != "ready" || !aSnap.Budget.Complete || aSnap.Budget.Currency != "INR" ||
		aSnap.Budget.LowMinor == nil || *aSnap.Budget.LowMinor != 58000 || *aSnap.Budget.HighMinor != 58000 ||
		aSnap.Budget.Replace != 1 || aSnap.Budget.Repair != 1 || aSnap.Budget.Href != "/console/replacement-budget" {
		t.Fatalf("admin budget = %+v", aSnap.Budget)
	}

	for _, tc := range []struct {
		scenario                      string
		scored, model, history, other int
	}{
		{"model_unavailable", 0, 2, 0, 0},
		{"insufficient_evidence", 0, 0, 2, 0},
		{"mixed", 1, 0, 1, 0},
		{"other", 0, 0, 0, 2},
		{"healthy", 2, 0, 0, 0},
	} {
		devices.set(func() { devices.predictionScenario = tc.scenario })
		p := fetch(admin).Predictions
		if p == nil || p.State != "ready" || p.Open != 0 || p.Assessed != tc.scored || p.FullyScored != (tc.scored == 2) ||
			p.ModelUnavailable == nil || *p.ModelUnavailable != tc.model || p.InsufficientEvidence == nil || *p.InsufficientEvidence != tc.history ||
			p.OtherUnknown == nil || *p.OtherUnknown != tc.other || (p.FullyScored && p.Href != "/console/insights") {
			t.Errorf("scenario %q: predictions = %+v", tc.scenario, p)
		}
	}

	// Empty predictions leave reporting, freshness, and budget intact with a short fix.
	devices.set(func() { devices.predictionScenario = ""; devices.predictionsEmpty = true })
	emptyPred := fetch(admin)
	if emptyPred.Reporting != 3 || emptyPred.LatestSampleAgeSeconds == nil || emptyPred.Budget == nil || emptyPred.Budget.State != "ready" {
		t.Fatalf("empty predictions hid remaining stats: %+v", emptyPred)
	}
	if emptyPred.Predictions == nil || emptyPred.Predictions.State != "empty" || emptyPred.Predictions.Message == "" || emptyPred.Predictions.Fix == "" {
		t.Fatalf("empty predictions notice missing: %+v", emptyPred.Predictions)
	}

	// Failed / denied predictions never 503 the dashboard and keep budget visible.
	devices.set(func() { devices.predictionsEmpty = false; devices.denied = true })
	deniedPred := fetch(admin)
	if deniedPred.Reporting != 3 || deniedPred.Budget == nil || deniedPred.Budget.State != "ready" {
		t.Fatalf("denied predictions hid remaining stats: %+v", deniedPred)
	}
	if deniedPred.Predictions == nil || deniedPred.Predictions.State != "unavailable" || !strings.Contains(deniedPred.Predictions.Message, "verification") || deniedPred.Predictions.Fix == "" {
		t.Fatalf("denied predictions notice = %+v", deniedPred.Predictions)
	}

	// Empty and failed budget keep predictions, reporting and freshness intact.
	devices.set(func() { devices.denied = false })
	budget.mu.Lock()
	budget.empty = true
	budget.mu.Unlock()
	emptyBudget := fetch(admin)
	if emptyBudget.Reporting != 3 || emptyBudget.Predictions == nil || emptyBudget.Predictions.State != "ready" {
		t.Fatalf("empty budget hid remaining stats: %+v", emptyBudget)
	}
	if emptyBudget.Budget == nil || emptyBudget.Budget.State != "empty" || emptyBudget.Budget.Fix == "" || emptyBudget.Budget.Href != "/console/replacement-budget" {
		t.Fatalf("empty budget notice = %+v", emptyBudget.Budget)
	}

	budget.mu.Lock()
	budget.empty, budget.fail = false, true
	budget.mu.Unlock()
	failedBudget := fetch(admin)
	if failedBudget.Reporting != 3 || failedBudget.Predictions == nil || failedBudget.Predictions.State != "ready" {
		t.Fatalf("failed budget hid remaining stats: %+v", failedBudget)
	}
	if failedBudget.Budget == nil || failedBudget.Budget.State != "unavailable" || failedBudget.Budget.Fix == "" {
		t.Fatalf("failed budget notice = %+v", failedBudget.Budget)
	}

	// Unconfigured secondary sources degrade cleanly instead of failing.
	zero := 12.0
	s.UseDevices(plainDeviceReader{devices: []contracts.DeviceStateV1{{
		DeviceID: "endpoint:plain-a",
		Latest: &contracts.LatestSampleV1{
			Sequence: 1, Source: "endpoint", CollectedAt: clock.Now().Add(-10 * time.Second),
			Metrics: contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &zero, Unit: "percent"}},
		},
	}}})
	s.UseLifecycle(nil)
	unconf := fetch(admin)
	if unconf.Reporting != 1 || unconf.LatestSampleAgeSeconds == nil || *unconf.LatestSampleAgeSeconds != 10 {
		t.Fatalf("unconfigured secondary sources hid primary stats: %+v", unconf)
	}
	if unconf.Predictions == nil || unconf.Predictions.State != "unconfigured" || unconf.Predictions.Fix == "" {
		t.Fatalf("unconfigured predictions = %+v", unconf.Predictions)
	}
	if unconf.Budget == nil || unconf.Budget.State != "unconfigured" || unconf.Budget.Fix == "" {
		t.Fatalf("unconfigured budget = %+v", unconf.Budget)
	}
}
