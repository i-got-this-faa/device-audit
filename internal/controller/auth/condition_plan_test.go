package auth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

// wearDevices adds daily wear readings to the browser fleet.
type wearDevices struct {
	*browserDevices
	wear       map[string]map[string][]lifecycle.WearPoint
	from       time.Time
	unreadable string
}

// LatestDeviceInventories fails one device's stored inventory when unreadable
// names it, as a corrupt record does.
func (d *wearDevices) LatestDeviceInventories(ctx context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	out, err := d.browserDevices.LatestDeviceInventories(ctx, ids)
	if err != nil || d.unreadable == "" || !slices.Contains(ids, d.unreadable) {
		return out, err
	}
	delete(out, d.unreadable)
	return out, webconsole.InventoryLookupErrors{d.unreadable: errors.New("synthetic corrupt inventory")}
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
	if scoped := call(viewer, "?group_id=group:west&manufacturer=hp", 200); len(scoped.Devices) != 1 || scoped.GroupID != "group:west" ||
		scoped.InventoryUnreadable != 0 {
		t.Fatalf("scoped plan = %+v", scoped)
	}
	// A device whose inventory cannot be read has no known lab, so a lab's
	// plan cannot include it; the plan says how many devices that is.
	wear.unreadable = "endpoint:browser-a"
	if scoped := call(viewer, "?group_id=group:west", 200); len(scoped.Devices) != 1 || scoped.Devices[0].DeviceID != "endpoint:browser-b" || scoped.InventoryUnreadable != 1 {
		t.Fatalf("plan with an unreadable inventory = %+v", scoped)
	}
	wear.unreadable = ""

	if plan.Budget != nil || plan.Devices[0].Cost != nil {
		t.Fatalf("a plan without a currency has costs: %+v", plan.Budget)
	}
	call(viewer, "?currency=JPY", 400)
	// A priced plan shows saved lifecycle costs, so only an administrator gets one.
	call(viewer, "?currency=INR", 403)
	admin, _ := addSession(t, store, clock, "admin:plan", RoleAdmin)
	// Pricing needs the saved lifecycle costs.
	call(admin, "?currency=INR", 503)

	upgrade := 1500.0
	saved := &savedCostsLifecycle{costs: map[string]contracts.CostAgeInputsV2{
		"endpoint:browser-b": {Currency: "INR", UpgradeCostMajor: &upgrade},
	}}
	s.UseLifecycle(saved)
	s.pricing = &stubPartPricing{markets: []string{"IN", "US"}}
	checked := clock.Now().Add(-48 * time.Hour)
	s.fleetParts = &scopedFleetParts{byDevice: map[string][]pricing.FleetPart{"endpoint:browser-a": {{
		PublicPart: pricing.PublicPart{Manufacturer: "DELL", PartNumber: "ABC-123"}, Type: "storage", Devices: 1, Quantity: 1,
		Result: &pricing.SearchResult{Provider: "ebay", Market: "IN", Currency: "INR", CheckedAt: checked, Leads: []pricing.Lead{
			{Condition: "new", Title: "PM9A3 960GB", Currency: "INR", PriceMinor: 400_000},
			{Condition: "new", Title: "PM9A3 960GB NVMe", Currency: "INR", PriceMinor: 600_000},
		}},
	}}}}
	priced := call(admin, "?currency=INR", 200)
	if !slices.Equal(saved.asked, []string{"endpoint:browser-a", "endpoint:browser-b"}) {
		t.Fatalf("saved costs asked for %v", saved.asked)
	}
	lines := map[string]string{}
	for _, d := range priced.Devices {
		for _, l := range d.Cost.Lines {
			lines[d.DeviceID] += l.Kind + ":" + l.PartNumber + "=" + l.Source + l.Unpriced + " "
		}
	}
	// browser-a's drive has a stored price; browser-b's has no part number,
	// so its saved upgrade cost stands in.
	if lines["endpoint:browser-a"] != "storage:ABC-123=stored_part_price " || lines["endpoint:browser-b"] != "upgrade:=saved_upgrade_cost " ||
		lines["endpoint:browser-fixture"] != "" {
		t.Fatalf("cost lines = %q", lines)
	}
	b := priced.Budget
	if b == nil || b.Currency != "INR" || !b.PartPrices || b.Unassessed != 1 || b.OldestPriceCheck == nil || !b.OldestPriceCheck.Equal(checked) ||
		b.Total != (contracts.ConditionBudgetTotalV1{Key: "all", Devices: 2, LowMinor: 550_000, HighMinor: 750_000}) ||
		len(b.ByPriority) != 2 || len(b.ByGroup) != 1 || b.ByGroup[0].Key != "group:west" || len(b.ByKind) != 2 {
		t.Fatalf("budget = %+v", b)
	}
	// In another currency the INR price and the INR saved cost are not used.
	other := call(admin, "?currency=USD", 200)
	lines = map[string]string{}
	for _, d := range other.Devices {
		for _, l := range d.Cost.Lines {
			lines[d.DeviceID] += l.Kind + "=" + l.Source + l.Unpriced + " "
		}
	}
	if lines["endpoint:browser-a"] != "storage=no_part_price " || lines["endpoint:browser-b"] != "storage=no_part_number " ||
		other.Budget.Total.LowMinor != 0 || other.Budget.Total.UnpricedLines != 2 {
		t.Fatalf("USD cost lines = %q total %+v", lines, other.Budget.Total)
	}
	s.pricing, s.fleetParts = nil, nil
	if off := call(admin, "?currency=INR", 200); off.Budget.PartPrices || off.Devices[0].Cost.Lines[0].Unpriced != contracts.ConditionUnpricedPricesOff {
		t.Fatalf("part prices off = %+v", off.Devices[0].Cost)
	}
	saved.err = errors.New("synthetic lifecycle outage")
	call(admin, "?currency=INR", 503)

	devices.fail = true
	call(viewer, "", 503)
}

// savedCostsLifecycle serves saved lifecycle costs for the plan budget.
type savedCostsLifecycle struct {
	webconsole.LifecycleConsole
	costs map[string]contracts.CostAgeInputsV2
	asked []string
	err   error
}

func (l *savedCostsLifecycle) SavedLifecycleCosts(_ context.Context, ids []string) (map[string]contracts.CostAgeInputsV2, error) {
	l.asked = ids
	return l.costs, l.err
}

func TestModelOnlyManualConditionBudget(t *testing.T) {
	now := time.Now().UTC()
	inv := contracts.InventoryV2{Components: []contracts.ComponentV2{{ID: "storage:0", Type: "storage", Manufacturer: "hp", Model: "disk series"}}}
	stored := []pricing.FleetPart{{PublicPart: pricing.PublicPart{Manufacturer: "HP"}, Type: "storage", Model: "disk series", Manual: &pricing.ManualPrice{Market: "US", AmountMinor: 4200, SetAt: now}}}
	prices := storedPartPrices(inv, stored, "USD", now)
	plan := contracts.ConditionPlanV1{Devices: []contracts.ConditionRecommendationV1{{DeviceID: "device:a", Action: contracts.ConditionActionUpgrade, Parts: []contracts.ConditionPartActionV1{{ComponentID: "storage:0", Kind: "storage", Action: contracts.ConditionPartReplace}}}}}
	lifecycle.PriceConditionPlan(&plan, "USD", true, map[string]lifecycle.ConditionCosts{"device:a": {Parts: prices}})
	if err := plan.Devices[0].Cost.Validate(); err != nil {
		t.Fatal(err)
	}
	line := plan.Devices[0].Cost.Lines[0]
	if line.Source != "manual_part_price" || line.ManualSetAt == nil || !line.ManualSetAt.Equal(now) || plan.Budget.Total.LowMinor != 4200 {
		t.Fatal(line)
	}
}
