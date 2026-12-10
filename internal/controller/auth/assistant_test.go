package auth

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/assistant"
)

type fleetAssistantFunc func(context.Context, string, assistant.FleetSummary) (assistant.Explanation, error)

func (f fleetAssistantFunc) Explain(ctx context.Context, q string, s assistant.FleetSummary) (assistant.Explanation, error) {
	return f(ctx, q, s)
}

func TestFleetAssistantConsoleAuthorizationAndEvidence(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{observed: map[string]time.Duration{}})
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
	body = call("POST", viewer, origin, csrf, `{"question":"Explain the selected device.","device_id":"endpoint:browser-a"}`, 200)
	if calls.Load() != 2 || !strings.Contains(body, `"evidence_path":"/console/devices/endpoint:browser-a"`) {
		t.Fatal("device evidence link was not set by the server")
	}
	call("POST", viewer, origin, csrf, `{"question":"Explain the selected device.","device_id":"endpoint:not-enrolled"}`, 404)
	if calls.Load() != 2 {
		t.Fatal("hidden device reached provider")
	}

}
