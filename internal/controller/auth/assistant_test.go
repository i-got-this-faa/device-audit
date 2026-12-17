package auth

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

type fleetAssistantFunc func(context.Context, string, assistant.FleetSummary) (assistant.Explanation, error)

func (f fleetAssistantFunc) Explain(ctx context.Context, q string, s assistant.FleetSummary) (assistant.Explanation, error) {
	return f(ctx, q, s)
}

type assistantTestDevices struct{ *browserDevices }

func (d assistantTestDevices) TelemetryHistory(ctx context.Context, id string, from, to time.Time, after string, limit int) (contracts.TelemetryHistoryV1, error) {
	page, err := d.browserDevices.TelemetryHistory(ctx, id, from, to, after, limit)
	if err != nil {
		return page, err
	}
	page.DeviceID = id
	value := 99.0
	page.Samples = append(page.Samples, contracts.HistorySampleV1{
		Source: "fixture", CollectedAt: from.Add(time.Minute),
		Metrics: contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &value}},
	})
	return page, nil
}

func (d assistantTestDevices) LatestDeviceInventory(_ context.Context, id string) (contracts.InventoryRecordV1, bool, error) {
	return contracts.InventoryRecordV1{DeviceID: id, ObservedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Inventory: contracts.InventoryV2{Model: "secret-model", Components: []contracts.ComponentV2{
			{ID: "secret-component", Type: "storage"}, {ID: "secret-custom", Type: "secret-custom-label"},
		}}}, true, nil
}

func (d assistantTestDevices) LatestDeviceInventories(ctx context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	out := make(map[string]contracts.InventoryRecordV1, len(ids))
	for _, id := range ids {
		rec, ok, err := d.LatestDeviceInventory(ctx, id)
		if err != nil {
			return nil, err
		}
		if ok {
			out[id] = rec
		}
	}
	return out, nil
}

func (assistantTestDevices) DeviceFaultHistory(_ context.Context, _ string, now time.Time) (health.FaultHistory, error) {
	return health.FaultHistory{AsOf: now, Current: health.FaultWindow{Days: 7, SampledDays: 3}, Baseline: health.FaultWindow{Days: 28, SampledDays: 12},
		Faults: []health.FaultComparison{{Type: "secret-fault-label", Recurrence: health.FaultRecurrent,
			CurrentReports: 2, BaselineReports: 1, Evidence: []health.FaultReport{{EvidenceSHA256: "secret-digest"}}}}}, nil
}

func TestFleetAssistantConsoleAuthorizationAndEvidence(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(assistantTestDevices{&browserDevices{observed: map[string]time.Duration{}}})
	s.UseInsights(browserInsights{})
	s.UseDiagnostics(&browserDiagnostics{records: []workflows.AssignmentRecord{
		{DeviceID: "endpoint:browser-a", AssignmentID: "secret-diagnostic", Status: workflows.StatusSucceeded},
		{DeviceID: "endpoint:browser-b", AssignmentID: "private-other-device", Status: workflows.StatusFailed},
	}})
	server := newTestServer(t, s)
	viewer, csrf := addSession(t, store, clock, "viewer:assistant", RoleViewer)
	client := noRedirectClient()

	call := func(method, session, origin, token, body string, status int) string {
		t.Helper()
		r := request(t, client, server.URL+"/console/api/assistant", method, body, map[string]string{
			"Accept": "application/json", "Content-Type": "application/json", "Origin": origin, "X-CSRF-Token": token,
		}, session)
		defer r.Body.Close()
		reply := readBody(r)
		if r.StatusCode != status || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: got %d (%s), expected %d and no-store", method, r.StatusCode, reply, status)
		}
		return reply
	}
	const origin = "https://console.example.test"
	const question = `{"question":"What's offline?"}`
	call("GET", "", "", "", "", 401)
	if body := call("GET", viewer, "", "", "", 200); !strings.Contains(body, `"enabled":false`) {
		t.Fatal(body)
	}
	call("POST", viewer, origin, csrf, question, 503)
	server.Close()
	var calls atomic.Int32
	s.assistant = fleetAssistantFunc(func(_ context.Context, q string, snapshot assistant.FleetSummary) (assistant.Explanation, error) {
		calls.Add(1)
		if q == "Explain the selected device." {
			if snapshot.Device == nil || snapshot.Device.CPUPercent == nil || *snapshot.Device.CPUPercent != 0 || snapshot.Device.LifecycleRecommendation != "" {
				t.Errorf("incorrect viewer data: %+v", snapshot.Device)
			}
			if snapshot.PreviousQuestion != "What needs attention?" || snapshot.Device.History.EndpointSamples != 1 ||
				snapshot.Device.History.NonEndpointSamples != 1 || !snapshot.Device.History.Partial ||
				snapshot.Device.History.PeakCPUPercent == nil || *snapshot.Device.History.PeakCPUPercent != 0 ||
				snapshot.Device.Inventory.Components["storage"] != 1 || snapshot.Device.Inventory.Components["other"] != 1 ||
				snapshot.Device.Diagnostics.StatusCounts["succeeded"] != 1 || snapshot.Device.Diagnostics.StatusCounts["failed"] != 0 ||
				snapshot.Device.Faults == nil || snapshot.Device.Faults.RecurrentFaultTypes != 1 || snapshot.Device.Faults.CurrentSampledDays != 3 {
				t.Errorf("incorrect history, inventory or diagnostics: %+v", snapshot.Device)
			}
			raw, err := json.Marshal(snapshot)
			if err != nil || strings.Contains(string(raw), "secret-") || strings.Contains(string(raw), "endpoint:browser") ||
				strings.Contains(string(raw), "log:system") || strings.Contains(string(raw), "1.2") {
				t.Error("non-projected evidence in assistant payload")
			}
		} else if q == "Summarize reliability." {
			if snapshot.Device != nil || snapshot.Reliability == nil || snapshot.Reliability.Observed <= 0 || snapshot.Reliability.ObservedDeviceDays <= 0 {
				t.Errorf("missing fleet reliability observations: %+v", snapshot.Reliability)
			}
		} else if q != "What's offline?" || snapshot.Device != nil || snapshot.Total != 3 || snapshot.FixtureDevices != 1 || snapshot.Current != 3 || snapshot.ConditionUnknown != 3 {
			t.Errorf("unexpected question or fleet snapshot: %q %+v", q, snapshot)
		}
		return assistant.Explanation{Text: "There are no offline devices.", EvidencePath: "/console/devices", EvidenceAsOf: snapshot.EvaluatedAt}, nil
	})
	server = newTestServer(t, s)
	call("POST", "", origin, csrf, question, 401)
	call("POST", viewer, origin, "", question, 403)
	call("POST", viewer, "https://other.example", csrf, question, 403)
	call("POST", viewer, origin, csrf, `{"question":"What's offline?","deployment":"other"}`, 400)
	body := call("POST", viewer, origin, csrf, question, 200)
	if calls.Load() != 1 || strings.Contains(body, "endpoint:browser") ||
		!strings.Contains(body, `"evidence_path":"/console/devices"`) {
		t.Fatal("the assistant did not return the safe evidence link")
	}
	body = call("POST", viewer, origin, csrf, `{"question":"Explain the selected device.","device_id":"endpoint:browser-a","previous_question":"What needs attention?"}`, 200)
	if !strings.Contains(body, `"evidence_partial":true`) || calls.Load() != 2 || !strings.Contains(body, `"evidence_path":"/console/devices/endpoint:browser-a"`) || !strings.Contains(body, `"label":"Diagnostic status"`) || !strings.Contains(body, `"label":"Recent telemetry"`) || !strings.Contains(body, `"label":"Reported fault history"`) {
		t.Fatal("device evidence link was not set by the server")
	}
	call("POST", viewer, origin, csrf, `{"question":"Explain the selected device.","device_id":"endpoint:not-enrolled"}`, 404)
	if calls.Load() != 2 {
		t.Fatal("hidden device reached provider")
	}
	body = call("POST", viewer, origin, csrf, `{"question":"Summarize reliability.","include_reliability":true}`, 200)
	if calls.Load() != 3 || !strings.Contains(body, `"path":"/console/insights"`) {
		t.Fatal("fleet reliability source link was not included")
	}

}

type assistantSurveyRepo struct {
	SurveyAdmin
	campaigns []peripherals.Campaign
	reads     atomic.Int32
}

func (repo *assistantSurveyRepo) ListPeripheralSurveys(context.Context) ([]peripherals.Campaign, error) {
	repo.reads.Add(1)
	return repo.campaigns, nil
}

func TestFleetAssistantPeripheralSurveyOptIn(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(assistantTestDevices{&browserDevices{observed: map[string]time.Duration{}}})
	a := peripherals.Assignment{SurveyID: "private-campaign-id", OpensAt: clock.Now().AddDate(0, 0, -10), ClosesAt: clock.Now().AddDate(0, 0, -3)}
	repo := &assistantSurveyRepo{campaigns: []peripherals.Campaign{
		{Assignment: a, Trend: peripherals.CycleTrend{EligibleDevices: 9, RespondedDevices: 5, Monitor: peripherals.Breakdown{Intermittent: 1, NotWorking: 2}}},
		{Assignment: a, Trend: peripherals.CycleTrend{EligibleDevices: 9, RespondedDevices: 4, Monitor: peripherals.Breakdown{NotWorking: 4}}},
	}}
	s.surveys = repo
	var calls atomic.Int32
	s.assistant = fleetAssistantFunc(func(_ context.Context, q string, summary assistant.FleetSummary) (assistant.Explanation, error) {
		calls.Add(1)
		if q == "Do not attach reports." && summary.PeripheralSurveys != nil {
			t.Error("survey data sent without opt-in")
		}
		if q == "What are the survey trends?" {
			surveys := summary.PeripheralSurveys
			if surveys == nil || surveys.State != "ready" || len(surveys.Cycles) != 1 ||
				surveys.Cycles[0].MonitorIssues != 3 || surveys.Cycles[0].Responded != 5 {
				t.Errorf("incorrect survey projection: %+v", surveys)
			}
			raw, err := json.Marshal(summary)
			if err != nil || strings.Contains(string(raw), "private-campaign-id") {
				t.Error("private campaign metadata left the controller")
			}
		}
		return assistant.Explanation{Text: "See the peripheral survey trends.", EvidenceAsOf: summary.EvaluatedAt}, nil
	})
	testServer := newTestServer(t, s)
	admin, adminCSRF := addSession(t, store, clock, "admin:assistant-surveys", RoleAdmin)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:assistant-surveys", RoleViewer)
	client := noRedirectClient()
	call := func(sessionID, csrf, body string, want int) string {
		t.Helper()
		res := request(t, client, testServer.URL+"/console/api/assistant", "POST", body, map[string]string{
			"Origin": "https://console.example.test", "Accept": "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrf,
		}, sessionID)
		defer res.Body.Close()
		got := readBody(res)
		if res.StatusCode != want {
			t.Fatalf("got %d (%s), want %d", res.StatusCode, got, want)
		}
		return got
	}
	const surveyQuestion = `{"question":"What are the survey trends?","include_surveys":true}`
	call(viewer, viewerCSRF, surveyQuestion, 403)
	call(admin, adminCSRF, `{"question":"Do not attach reports."}`, 200)
	call(admin, adminCSRF, `{"question":"What are the survey trends?","include_surveys":true,"device_id":"endpoint:browser-a"}`, 400)
	if repo.reads.Load() != 0 || calls.Load() != 1 {
		t.Fatal("unexpected survey lookup or provider call")
	}
	reply := call(admin, adminCSRF, surveyQuestion, 200)
	if repo.reads.Load() != 1 || calls.Load() != 2 || !strings.Contains(reply, `"path":"/console/peripheral-surveys"`) {
		t.Fatal("opted-in administrator did not receive a survey evidence link")
	}
}

type assistantUnavailableListing struct{ assistantTestDevices }

func (assistantUnavailableListing) DeviceStates(context.Context, string, int) (contracts.DeviceStatePageV1, error) {
	return contracts.DeviceStatePageV1{}, errors.New("fleet listing unavailable")
}

type assistantSlowLifecycle struct{ webconsole.LifecycleConsole }

func (assistantSlowLifecycle) DeviceLifecycle(ctx context.Context, _ string, _ int, _ time.Time) (webconsole.DeviceLifecycleSnapshot, error) {
	<-ctx.Done()
	return webconsole.DeviceLifecycleSnapshot{}, ctx.Err()
}

func TestFleetAssistantSelectedDeviceSurvivesOptionalEvidenceFailure(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(assistantUnavailableListing{assistantTestDevices{&browserDevices{observed: map[string]time.Duration{}}}})
	s.UseLifecycle(assistantSlowLifecycle{})
	question := strings.Repeat("<", 2000)
	resultCalls := atomic.Int32{}
	s.assistant = fleetAssistantFunc(func(ctx context.Context, q string, summary assistant.FleetSummary) (assistant.Explanation, error) {
		resultCalls.Add(1)
		deadline, hasDeadline := ctx.Deadline()
		if !hasDeadline || time.Until(deadline) < time.Second || q != question ||
			summary.PreviousQuestion != question || !summary.FleetUnavailable ||
			summary.FleetCounts != nil || summary.Device == nil || summary.Device.LifecycleRecommendation != "" {
			t.Errorf("missing time or device evidence: %+v", summary)
		}
		payload, err := json.Marshal(summary)
		if err != nil || strings.Contains(string(payload), `"total"`) {
			t.Errorf("unavailable fleet was serialized as zero: %s (%v)", payload, err)
		}
		return assistant.Explanation{Text: "Device evidence only.", EvidenceAsOf: summary.EvaluatedAt}, nil
	})
	server := newTestServer(t, s)
	admin, csrf := addSession(t, store, clock, "admin:assistant-fallback", RoleAdmin)
	client := noRedirectClient()
	call := func(input map[string]string, want int) string {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		res := request(t, client, server.URL+"/console/api/assistant", "POST", string(raw), map[string]string{
			"Accept": "application/json", "Content-Type": "application/json", "Origin": "https://console.example.test", "X-CSRF-Token": csrf,
		}, admin)
		defer res.Body.Close()
		got := readBody(res)
		if res.StatusCode != want {
			t.Fatalf("assistant status %d, want %d: %s", res.StatusCode, want, got)
		}
		return got
	}
	call(map[string]string{"question": "What is offline?"}, 503)
	call(map[string]string{"question": question + "x", "device_id": "endpoint:browser-a"}, 400)
	call(map[string]string{"question": question, "previous_question": question + "x", "device_id": "endpoint:browser-a"}, 400)
	reply := call(map[string]string{"question": question, "previous_question": question, "device_id": "endpoint:browser-a"}, 200)
	if resultCalls.Load() != 1 || !strings.Contains(reply, `"evidence_partial":true`) || !strings.Contains(reply, "Device evidence only.") {
		t.Fatalf("fallback response: %s", reply)
	}
}
