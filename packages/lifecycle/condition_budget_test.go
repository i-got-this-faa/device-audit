package lifecycle

import (
	"slices"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func costLines(cost *c.ConditionCostV1) []string {
	var out []string
	for _, l := range cost.Lines {
		if l.LowMinor == nil {
			out = append(out, l.Kind+":"+l.ComponentID+"="+l.Unpriced)
			continue
		}
		out = append(out, l.Kind+":"+l.ComponentID+"="+l.Source)
	}
	return out
}

func TestPriceConditionPlan(t *testing.T) {
	checked := planNow.Add(-48 * time.Hour)
	older := planNow.Add(-10 * 24 * time.Hour)
	devices := []ConditionDevice{
		{DeviceID: "aged", Inventory: planInventory("crie.lab-1", "Dell Inc.", 2020), Latest: planSample("endpoint", 55, 100, 0)},
		{DeviceID: "parts", Inventory: planInventory("crie.lab-1", "Acer", 2024), Latest: planSample("endpoint", 55, 100, 0)},
		{DeviceID: "outdated", Inventory: planInventory("crie.lab-2", "Acer", 2024), Latest: planSample("endpoint", 55, 10, 0)},
		{DeviceID: "no-number", Inventory: planInventory("crie.lab-2", "Acer", 2024), Latest: planSample("endpoint", 55, 10, 0)},
		{DeviceID: "hot", Inventory: planInventory("crie.lab-2", "Dell Inc.", 2024), Latest: planSample("endpoint", 90, 10, 30)},
		{DeviceID: "planned", Inventory: planInventory("crie.lab-1", "Acer", 2025), Latest: planSample("endpoint", 74.15, 10, 0),
			Wear: map[string][]WearPoint{c.ReliabilityGaugeBatteryHealth: dailyWear(80.05, -0.1, 60)}},
		{DeviceID: "fine", Inventory: planInventory("crie.lab-1", "Acer", 2024), Latest: planSample("endpoint", 95, 10, 0)},
		{DeviceID: "fixture", Inventory: planInventory("crie.lab-1", "Acer", 2024), Latest: planSample("fixture", 55, 10, 0)},
	}
	costs := map[string]ConditionCosts{
		"aged": {Replacement: &BudgetRange{Low: 5_000_000, High: 5_000_000}},
		"parts": {Upgrade: &BudgetRange{Low: 9, High: 9}, Parts: map[string]ConditionPartPrice{
			"battery:0":      {PartNumber: "DELL-BAT", Range: &BudgetRange{Low: 300_000, High: 400_000}, CheckedAt: checked},
			"storage:disk-0": {PartNumber: "SSD-512", Range: &BudgetRange{Low: 500_000, High: 700_000}, CheckedAt: older},
		}},
		"outdated": {Upgrade: &BudgetRange{Low: 250_000, High: 250_000}, Parts: map[string]ConditionPartPrice{
			"battery:0": {PartNumber: "ACER-BAT", Outdated: true},
		}},
		"no-number": {Parts: map[string]ConditionPartPrice{}},
		"planned": {Parts: map[string]ConditionPartPrice{
			"battery:0": {PartNumber: "ACER-BAT", Range: &BudgetRange{Low: 200_000, High: 260_000}, CheckedAt: checked},
		}},
	}
	plan := ConditionPlan(devices, planNow, planHorizon, "", "")
	PriceConditionPlan(&plan, "INR", true, costs)
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	byID := map[string]c.ConditionRecommendationV1{}
	for _, d := range plan.Devices {
		byID[d.DeviceID] = d
	}
	want := map[string]struct {
		lines     []string
		low, high int64
		complete  bool
	}{
		"aged": {[]string{"device:=" + c.ConditionCostSavedReplacement}, 5_000_000, 5_000_000, true},
		// Every part has a stored price, so the saved upgrade cost is not used.
		"parts": {[]string{"battery:battery:0=" + c.ConditionCostStoredPartPrice, "storage:storage:disk-0=" + c.ConditionCostStoredPartPrice}, 800_000, 1_100_000, true},
		// An outdated part price falls back to the saved all-in upgrade cost.
		"outdated":  {[]string{"upgrade:=" + c.ConditionCostSavedUpgrade}, 250_000, 250_000, true},
		"no-number": {[]string{"battery:battery:0=" + c.ConditionUnpricedNoPartNumber}, 0, 0, false},
		"hot":       {[]string{"cpu:cpu=" + c.ConditionUnpricedNoSavedCost}, 0, 0, false},
		"planned":   {[]string{"battery:battery:0=" + c.ConditionCostStoredPartPrice}, 200_000, 260_000, true},
		"fine":      {nil, 0, 0, true},
		"fixture":   {nil, 0, 0, true},
	}
	for id, w := range want {
		cost := byID[id].Cost
		if cost == nil || !slices.Equal(costLines(cost), w.lines) || cost.LowMinor != w.low || cost.HighMinor != w.high || cost.Complete != w.complete {
			t.Errorf("%s (%s) cost = %+v lines %v", id, byID[id].Action, cost, costLines(cost))
		}
	}

	b := plan.Budget
	if b.Currency != "INR" || !b.PartPrices || b.Unassessed != 1 || b.OldestPriceCheck == nil || !b.OldestPriceCheck.Equal(older) {
		t.Fatalf("budget = %+v", b)
	}
	total := c.ConditionBudgetTotalV1{Key: "all", Devices: 6, LowMinor: 6_250_000, HighMinor: 6_610_000, UnpricedLines: 2}
	if b.Total != total {
		t.Fatalf("total = %+v", b.Total)
	}
	for name, got := range map[string]struct{ got, want []c.ConditionBudgetTotalV1 }{
		"priority": {b.ByPriority, []c.ConditionBudgetTotalV1{
			{Key: c.ConditionPriorityUrgent, Devices: 5, LowMinor: 6_050_000, HighMinor: 6_350_000, UnpricedLines: 2},
			{Key: c.ConditionPriorityPlanned, Devices: 1, LowMinor: 200_000, HighMinor: 260_000},
		}},
		"group": {b.ByGroup, []c.ConditionBudgetTotalV1{
			{Key: "crie.lab-1", Devices: 3, LowMinor: 6_000_000, HighMinor: 6_360_000},
			{Key: "crie.lab-2", Devices: 3, LowMinor: 250_000, HighMinor: 250_000, UnpricedLines: 2},
		}},
		"manufacturer": {b.ByManufacturer, []c.ConditionBudgetTotalV1{
			{Key: "Dell Inc.", Devices: 2, LowMinor: 5_000_000, HighMinor: 5_000_000, UnpricedLines: 1},
			{Key: "Acer", Devices: 4, LowMinor: 1_250_000, HighMinor: 1_610_000, UnpricedLines: 1},
		}},
		"kind": {b.ByKind, []c.ConditionBudgetTotalV1{
			{Key: "device", Devices: 1, LowMinor: 5_000_000, HighMinor: 5_000_000},
			{Key: "storage", Devices: 1, LowMinor: 500_000, HighMinor: 700_000},
			{Key: "battery", Devices: 3, LowMinor: 500_000, HighMinor: 660_000, UnpricedLines: 1},
			{Key: "upgrade", Devices: 1, LowMinor: 250_000, HighMinor: 250_000},
			{Key: "cpu", Devices: 1, UnpricedLines: 1},
		}},
	} {
		if !slices.Equal(got.got, got.want) {
			t.Errorf("by %s = %+v", name, got.got)
		}
	}

	// With Part prices off, part lines say so and the saved upgrade cost stands in.
	plan = ConditionPlan(devices, planNow, planHorizon, "crie.lab-1", "Acer")
	PriceConditionPlan(&plan, "INR", false, costs)
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, d := range plan.Devices {
		switch d.DeviceID {
		case "parts":
			if !slices.Equal(costLines(d.Cost), []string{"upgrade:=" + c.ConditionCostSavedUpgrade}) {
				t.Errorf("parts without part prices = %v", costLines(d.Cost))
			}
		case "planned":
			if !slices.Equal(costLines(d.Cost), []string{"battery:battery:0=" + c.ConditionUnpricedPricesOff}) {
				t.Errorf("planned without part prices = %v", costLines(d.Cost))
			}
		}
	}
	if b := plan.Budget; b.PartPrices || b.OldestPriceCheck != nil || len(b.ByGroup) != 1 || b.ByGroup[0].Key != "crie.lab-1" {
		t.Fatalf("filtered budget = %+v", b)
	}
}

// Work beside the device's action is priced too: an upgrade's cooling repair
// and a repair's projected battery replacement each get a line, so neither
// drops out of a budget that would otherwise look complete.
func TestPriceConditionPlanCoversAllPlannedWork(t *testing.T) {
	checked := planNow.Add(-48 * time.Hour)
	devices := []ConditionDevice{
		{DeviceID: "upgrade-hot", Inventory: planInventory("crie.lab-1", "Dell Inc.", 2024), Latest: planSample("endpoint", 55, 10, 30)},
		{DeviceID: "repair-planned", Inventory: planInventory("crie.lab-1", "Acer", 2025), Latest: planSample("endpoint", 74.15, 10, 30),
			Wear: map[string][]WearPoint{c.ReliabilityGaugeBatteryHealth: dailyWear(80.05, -0.1, 60)}},
	}
	battery := map[string]ConditionPartPrice{"battery:0": {PartNumber: "BAT", Range: &BudgetRange{Low: 300_000, High: 400_000}, CheckedAt: checked}}
	costs := map[string]ConditionCosts{
		"upgrade-hot":    {Repair: &BudgetRange{Low: 150_000, High: 150_000}, Parts: battery},
		"repair-planned": {Parts: battery},
	}
	plan := ConditionPlan(devices, planNow, planHorizon, "", "")
	PriceConditionPlan(&plan, "INR", true, costs)
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		action    string
		lines     []string
		low, high int64
		complete  bool
	}{
		"upgrade-hot": {c.ConditionActionUpgrade, []string{"battery:battery:0=" + c.ConditionCostStoredPartPrice, "cpu:cpu=" + c.ConditionCostSavedRepair},
			450_000, 550_000, true},
		"repair-planned": {c.ConditionActionRepair, []string{"battery:battery:0=" + c.ConditionCostStoredPartPrice, "cpu:cpu=" + c.ConditionUnpricedNoSavedCost},
			300_000, 400_000, false},
	}
	for _, d := range plan.Devices {
		w := want[d.DeviceID]
		if d.Action != w.action || d.Cost == nil || !slices.Equal(costLines(d.Cost), w.lines) ||
			d.Cost.LowMinor != w.low || d.Cost.HighMinor != w.high || d.Cost.Complete != w.complete {
			t.Errorf("%s (%s) cost = %+v lines %v", d.DeviceID, d.Action, d.Cost, costLines(d.Cost))
		}
	}
	if total := plan.Budget.Total; total.Devices != 2 || total.LowMinor != 750_000 || total.HighMinor != 950_000 || total.UnpricedLines != 1 {
		t.Errorf("total = %+v", total)
	}
}
