package auth

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestConditionPlanRoute(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	devices := &browserDevices{predictionScenario: "baseline-wear"}
	s.UseDevices(devices)
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:plan", RoleViewer)
	call := func(id, query string, want int) contracts.ConditionPlanV1 {
		t.Helper()
		r := request(t, noRedirectClient(), server.URL+"/console/api/condition-plan"+query, "GET", "", map[string]string{"Accept": "application/json"}, id)
		defer r.Body.Close()
		body := readBody(r)
		if r.StatusCode != want || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: got %d %q, want %d", query, r.StatusCode, body, want)
		}
		var plan contracts.ConditionPlanV1
		if want == 200 {
			if err := json.Unmarshal([]byte(body), &plan); err != nil {
				t.Fatal(err)
			}
			if err := plan.Validate(); err != nil {
				t.Fatal(err)
			}
		}
		return plan
	}
	call("", "", 401)
	for _, bad := range []string{"?other=1", "?group_id=", "?group_id=bad%20group", "?group_id=a&group_id=b"} {
		call(viewer, bad, 400)
	}

	plan := call(viewer, "", 200)
	var got []string
	for _, d := range plan.Devices {
		got = append(got, d.DeviceID+"="+d.Action)
	}
	want := []string{"endpoint:browser-a=upgrade", "endpoint:browser-b=retain", "endpoint:browser-fixture=insufficient_evidence"}
	if !slices.Equal(got, want) || plan.Partial {
		t.Fatalf("plan = %v partial=%v, want %v", got, plan.Partial, want)
	}
	worn := plan.Devices[0]
	if worn.Priority != contracts.ConditionPriorityUrgent || len(worn.Parts) != 1 || worn.Parts[0].ComponentID != "storage:disk-0" ||
		worn.Parts[0].Action != contracts.ConditionPartReplace || worn.GroupID != "group:west" || worn.Manufacturer != "hp" {
		t.Fatalf("worn device = %+v", worn)
	}
	if !slices.Equal(plan.Groups, []string{"group:west"}) || !slices.Equal(plan.Manufacturers, []string{"hp"}) {
		t.Fatalf("filter options = %v %v", plan.Groups, plan.Manufacturers)
	}
	if scoped := call(viewer, "?group_id=group:west&manufacturer=hp", 200); len(scoped.Devices) != 1 || scoped.GroupID != "group:west" {
		t.Fatalf("scoped plan = %+v", scoped)
	}

	devices.fail = true
	call(viewer, "", 503)
}
