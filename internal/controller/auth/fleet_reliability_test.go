package auth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type pendingInsights struct{ browserInsights }

func (pendingInsights) FleetReliability(context.Context, contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error) {
	return contracts.FleetReliabilityV1{}, webconsole.ErrInsightsPending
}

func TestFleetReliabilityConsoleAPI(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	viewer, csrf := addSession(t, store, clock, "viewer:reliability", RoleViewer)
	client := noRedirectClient()
	const origin = "https://console.example.test"
	call := func(target, session, token, contentType, body string, status int) string {
		t.Helper()
		r := request(t, client, server.URL+target, "POST", body, map[string]string{
			"Accept": "application/json", "Content-Type": contentType, "Origin": origin, "X-CSRF-Token": token,
		}, session)
		defer r.Body.Close()
		reply := readBody(r)
		if r.StatusCode != status || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d (%s), expected %d and no-store", r.StatusCode, reply, status)
		}
		return reply
	}
	const path = "/console/api/fleet/reliability"
	valid := `{"schema_version":"device-audit.fleet-reliability-request.v1","window_start":"2026-01-01T00:00:00Z",` +
		`"window_end":"2026-02-01T00:00:00Z","baseline_window":null,"group_by":"manufacturer_and_model",` +
		`"filters":{"hardware_class":"laptop"},"min_cohort_devices":2,"min_observed_device_days":30}`

	call(path, viewer, csrf, "application/json", valid, 503)
	server.Close()
	s.UseInsights(browserInsights{})
	server = newTestServer(t, s)

	call(path, "", csrf, "application/json", valid, 401)
	call(path, viewer, "", "application/json", valid, 403)
	call(path, viewer, csrf, "text/plain", valid, 400)
	call(path+"?deployment_id=other", viewer, csrf, "application/json", valid, 400)
	for name, body := range map[string]string{
		"unknown field":     strings.Replace(valid, `"group_by"`, `"deployment_id":"other","group_by"`, 1),
		"partial day":       strings.Replace(valid, "2026-02-01T00:00:00Z", "2026-02-01T12:00:00Z", 1),
		"missing gate":      strings.Replace(valid, `,"min_observed_device_days":30`, "", 1),
		"serial filter":     strings.Replace(valid, `"hardware_class":"laptop"`, `"model":"SN 5CG1234567"`, 1),
		"unknown grouping":  strings.Replace(valid, "manufacturer_and_model", "hostname", 1),
		"trailing document": valid + `{}`,
		"oversized":         strings.Replace(valid, `"filters"`, `"x":"`+strings.Repeat("a", 5000)+`","filters"`, 1),
	} {
		t.Run(name, func(t *testing.T) { call(path, viewer, csrf, "application/json", body, 400) })
	}

	body := call(path, viewer, csrf, "application/json", valid, 200)
	var report contracts.FleetReliabilityV1
	if err := json.Unmarshal([]byte(body), &report); err != nil {
		t.Fatalf("response is not a strict fleet-reliability.v1 report: %v", err)
	}
	if report.Request.Filters.HardwareClass != "laptop" || len(report.Cohorts) == 0 || report.Fleet.AnyIssue.ObservedDeviceDays == 0 {
		t.Fatalf("unexpected report scope: %+v", report.Fleet)
	}
	if strings.Contains(body, "device:fleet-") {
		t.Fatal("report exposes device identifiers")
	}

	// Drill-down narrows the same request to one cohort.
	cohort := report.Cohorts[0].Key
	drill := strings.Replace(valid, `"hardware_class":"laptop"`,
		`"hardware_class":"laptop","manufacturer":"`+cohort.Manufacturer+`","model":"`+cohort.Model+`"`, 1)
	if err := json.Unmarshal([]byte(call(path, viewer, csrf, "application/json", drill, 200)), &report); err != nil ||
		len(report.Cohorts) != 1 || report.Cohorts[0].Key != cohort || len(report.Cohorts[0].Trends) != 1 {
		t.Fatalf("drill-down did not return the one cohort with its trend: %v %+v", err, report.Cohorts)
	}

	server.Close()
	s.UseInsights(pendingInsights{})
	server = newTestServer(t, s)
	call(path, viewer, csrf, "application/json", valid, 409)
}
