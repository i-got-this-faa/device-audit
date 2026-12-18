package auth

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// wearDevices adds daily wear readings to the browser fleet.
type wearDevices struct {
	*browserDevices
	wear map[string]map[string][]lifecycle.WearPoint
	from time.Time
}

func (d *wearDevices) ConditionWear(_ context.Context, _ []string, from time.Time) (map[string]map[string][]lifecycle.WearPoint, error) {
	d.from = from
	return d.wear, nil
}

func TestConditionPlanRoute(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	devices := &browserDevices{predictionScenario: "baseline-wear"}
	// browser-b's drive uses 2 more points of rated endurance a day: from 41
	// on the last closed day it reaches 100 in under a month.
	var rising []lifecycle.WearPoint
	for i := range 20 {
		rising = append(rising, lifecycle.WearPoint{Day: time.Date(2026, 10, 1+i, 0, 0, 0, 0, time.UTC), Value: 3 + 2*float64(i)})
	}
	wear := &wearDevices{browserDevices: devices,
		wear: map[string]map[string][]lifecycle.WearPoint{"endpoint:browser-b": {contracts.ReliabilityGaugeStorageEndurance: rising}}}
	s.UseDevices(wear)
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
	for _, bad := range []string{"?other=1", "?group_id=", "?group_id=bad%20group", "?group_id=a&group_id=b",
		"?horizon=2028-02-30", "?horizon=2026-10-20", "?horizon=2031-10-22", "?horizon=2028-03-31T00:00:00Z"} {
		call(viewer, bad, 400)
	}

	plan := call(viewer, "", 200)
	var got []string
	for _, d := range plan.Devices {
		got = append(got, d.DeviceID+"="+d.Action)
	}
	want := []string{"endpoint:browser-a=upgrade", "endpoint:browser-b=upgrade", "endpoint:browser-fixture=insufficient_evidence"}
	if !slices.Equal(got, want) || plan.Partial || !plan.WearHistory || plan.Horizon != "2028-03-31" ||
		!wear.from.Equal(time.Date(2026, 4, 24, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("plan = %v partial=%v wear=%v horizon=%s from=%s, want %v", got, plan.Partial, plan.WearHistory, plan.Horizon, wear.from, want)
	}
	planned := plan.Devices[1]
	if planned.Priority != contracts.ConditionPriorityPlanned || len(planned.Projections) != 1 || planned.Projections[0].CrossesOn == nil ||
		*planned.Projections[0].CrossesOn != "2026-11-18" || len(planned.Parts) != 1 || planned.Parts[0].Status != contracts.ConditionStatusProjected {
		t.Fatalf("planned device = %+v", planned)
	}
	// A horizon before the crossing keeps the device.
	if early := call(viewer, "?horizon=2026-11-01", 200); early.Horizon != "2026-11-01" || early.Devices[1].Action != contracts.ConditionActionRetain {
		t.Fatalf("early horizon = %+v", early.Devices[1])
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
