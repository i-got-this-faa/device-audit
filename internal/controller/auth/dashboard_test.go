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
