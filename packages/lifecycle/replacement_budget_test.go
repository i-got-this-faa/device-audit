package lifecycle

import (
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

func TestReplacementBudgetComparesAtFleetDenominator(t *testing.T) {
	r := func(low, high int64) *BudgetRange { return &BudgetRange{low, high} }
	devices := []BudgetDevice{
		{DeviceID: "z", Action: "replace", Currency: "INR", ReplacementCost: r(900, 1100),
			Parts: []BudgetPart{{ComponentID: "already-included", InstalledCost: r(999, 999)}}},
		{DeviceID: "a", Action: "repair", Currency: "INR", ReplacementCost: r(900, 1100),
			Parts: []BudgetPart{{ComponentID: "mouse", InstalledCost: r(30, 50)}, {ComponentID: "display", InstalledCost: r(120, 150)}}},
		{DeviceID: "b", Action: "retain", Currency: "INR", ReplacementCost: r(1000, 1200)},
	}
	got, err := EstimateReplacementBudget("INR", devices)
	if err != nil {
		t.Fatal(err)
	}
	if got.FleetSize != 3 || got.Replace != 1 || got.Repair != 1 || got.Keep != 1 || got.Unknown != 0 || math.Abs(*got.ReplacePercent-100.0/3) > 0.000001 {
		t.Fatalf("unexpected device counts: %+v", got)
	}
	if *got.ReplaceAll.Total != (BudgetRange{2800, 3400}) || *got.EvidenceLed.Total != (BudgetRange{1050, 1300}) || *got.CostAvoided != (BudgetRange{1700, 2150}) {
		t.Fatalf("unexpected outlays: %+v", got)
	}
	if !reflect.DeepEqual(got.Devices[0].ComponentIDs, []string{"display", "mouse"}) || got.Devices[2].DeviceID != "z" || len(got.Devices[2].ComponentIDs) != 0 {
		t.Fatalf("unexpected component decisions: %+v", got.Devices)
	}
}

func TestReplacementBudgetDoesNotTurnUnknownIntoZero(t *testing.T) {
	devices := []BudgetDevice{
		{DeviceID: "missing", Currency: "INR"},
		{DeviceID: "free", Currency: "INR", Action: "upgrade", ReplacementCost: &BudgetRange{20, 20},
			Parts: []BudgetPart{{ComponentID: "covered-by-warranty", InstalledCost: &BudgetRange{}}}},
		{DeviceID: "partial", Currency: "INR", Action: "repair", ReplacementCost: &BudgetRange{100, 110},
			Parts: []BudgetPart{{ComponentID: "display"}, {ComponentID: "mouse", InstalledCost: &BudgetRange{5, 10}}}},
		{DeviceID: "replace", Currency: "INR", Action: "replace"},
	}
	got, err := EstimateReplacementBudget("INR", devices)
	if err != nil {
		t.Fatal(err)
	}
	if got.Unknown != 1 || *got.ReplacePercent != 25 || got.ReplaceAll.Total != nil || got.EvidenceLed.Total != nil || got.CostAvoided != nil {
		t.Fatalf("unknown values folded into totals: %+v", got)
	}
	if !reflect.DeepEqual(got.EvidenceLed.UnpricedDeviceIDs, []string{"missing", "partial", "replace"}) ||
		!reflect.DeepEqual(got.ReplaceAll.UnpricedDeviceIDs, []string{"missing", "replace"}) ||
		got.EvidenceLed.KnownSubtotal != (BudgetRange{5, 10}) || got.Devices[0].PlannedOutlay == nil || *got.Devices[0].PlannedOutlay != (BudgetRange{}) {
		t.Fatalf("unexpected partial pricing: %+v", got)
	}
}

func TestReplacementBudgetEmptyAndNegativeSavings(t *testing.T) {
	got, err := EstimateReplacementBudget("INR", nil)
	if err != nil || got.ReplacePercent != nil || got.FleetSize != 0 {
		t.Fatalf("empty fleet: %+v %v", got, err)
	}
	got, err = EstimateReplacementBudget("INR", []BudgetDevice{
		{DeviceID: "a", Action: "repair", Currency: "INR", ReplacementCost: &BudgetRange{50, 60},
			Parts: []BudgetPart{{ComponentID: "display", InstalledCost: &BudgetRange{90, 100}}}},
	})
	if err != nil || got.CostAvoided == nil || *got.CostAvoided != (BudgetRange{-50, -30}) {
		t.Fatalf("cost increase concealed: %+v %v", got, err)
	}
}

func TestReplacementBudgetRejectsInvalidInputs(t *testing.T) {
	cases := map[string][]BudgetDevice{
		"duplicate device": {{DeviceID: "a", Currency: "INR"}, {DeviceID: "a", Currency: "INR"}},
		"mixed currencies": {{DeviceID: "a", Currency: "USD"}},
		"invalid amount":   {{DeviceID: "a", Currency: "INR", ReplacementCost: &BudgetRange{10, 9}}},
		"duplicate part":   {{DeviceID: "a", Currency: "INR", Action: "repair", Parts: []BudgetPart{{ComponentID: "mouse"}, {ComponentID: "mouse"}}}},
		"invalid action":   {{DeviceID: "a", Currency: "INR", Action: "scrap"}},
		"overflow": {
			{DeviceID: "a", Currency: "INR", ReplacementCost: &BudgetRange{math.MaxInt64, math.MaxInt64}},
			{DeviceID: "b", Currency: "INR", ReplacementCost: &BudgetRange{1, 1}},
		},
	}
	for name, devices := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := EstimateReplacementBudget("INR", devices); err == nil {
				t.Fatal("expected invalid input to fail")
			}
		})
	}
}

// The acceptance fixture mixes whole-system replacements, part repairs and
// upgrades, missing costs and unknown recommendations. Counts must reconcile
// with the denominator, totals must be identical for any input order, and
// an unknown price must never be added as zero.
func TestReplacementBudgetFixtureFleetReconcilesDeterministically(t *testing.T) {
	r := func(low, high int64) *BudgetRange { return &BudgetRange{low, high} }
	fleet := []BudgetDevice{
		{DeviceID: "replace-priced", Action: "replace", Currency: "INR", ReplacementCost: r(50000, 60000),
			Reasons: []string{"service_age_exceeded", "repair_uneconomic", "service_age_exceeded"},
			// Part lines on a replaced system are already covered by the new system.
			Parts: []BudgetPart{{ComponentID: "storage:disk-0", InstalledCost: r(4000, 4000)}}},
		{DeviceID: "replace-unpriced", Action: "replace", Currency: "INR"},
		{DeviceID: "repair-parts", Action: "repair", Currency: "INR", ReplacementCost: r(50000, 60000), ComponentCategory: "storage",
			Parts: []BudgetPart{{ComponentID: "storage:disk-0", InstalledCost: r(4000, 4500)}, {ComponentID: "fan:cpu", InstalledCost: r(900, 900)}}},
		{DeviceID: "repair-saved", Action: "repair", Currency: "INR", ReplacementCost: r(50000, 50000), ServiceCost: r(3000, 3000)},
		{DeviceID: "upgrade-missing-part", Action: "upgrade", Currency: "INR", ReplacementCost: r(50000, 50000),
			Parts: []BudgetPart{{ComponentID: "memory:dimm-0"}}},
		{DeviceID: "keep", Action: "retain", Currency: "INR", ReplacementCost: r(50000, 50000), Reasons: []string{"low_failure_risk"}},
		{DeviceID: "unknown", Currency: "INR", ReplacementCost: r(50000, 50000), Reasons: []string{"telemetry_evidence_missing"}},
	}
	want, err := EstimateReplacementBudget("INR", fleet)
	if err != nil {
		t.Fatal(err)
	}
	if want.FleetSize != len(fleet) || len(want.Devices) != len(fleet) ||
		want.Replace+want.Repair+want.Upgrade+want.Keep+want.Unknown != want.FleetSize ||
		want.Replace != 2 || want.Repair != 2 || want.Upgrade != 1 || want.Keep != 1 || want.Unknown != 1 {
		t.Fatalf("counts do not reconcile: %+v", want)
	}
	sum := *want.ReplacePercent + *want.RepairPercent + *want.UpgradePercent + *want.KeepPercent + *want.UnknownPercent
	if math.Abs(sum-100) > 1e-9 || math.Abs(*want.RepairPercent-200.0/7) > 1e-9 {
		t.Fatalf("percentages do not use the fleet denominator: sum=%v %+v", sum, want)
	}
	// Unknown prices are reported, never treated as zero.
	if want.ReplaceAll.Total != nil || want.EvidenceLed.Total != nil || want.CostAvoided != nil ||
		!reflect.DeepEqual(want.ReplaceAll.UnpricedDeviceIDs, []string{"replace-unpriced"}) ||
		!reflect.DeepEqual(want.EvidenceLed.UnpricedDeviceIDs, []string{"replace-unpriced", "unknown", "upgrade-missing-part"}) {
		t.Fatalf("unknown prices folded into totals: %+v", want)
	}
	// The replaced system's disk line is not added to the evidence-led plan.
	if want.ReplaceAll.KnownSubtotal != (BudgetRange{300000, 320000}) || want.EvidenceLed.KnownSubtotal != (BudgetRange{57900, 68400}) {
		t.Fatalf("unexpected known subtotals: all=%+v plan=%+v", want.ReplaceAll.KnownSubtotal, want.EvidenceLed.KnownSubtotal)
	}
	byID := map[string]BudgetDeviceDecision{}
	for _, d := range want.Devices {
		byID[d.DeviceID] = d
	}
	if d := byID["replace-priced"]; len(d.ComponentIDs) != 0 || *d.PlannedOutlay != (BudgetRange{50000, 60000}) ||
		!reflect.DeepEqual(d.Reasons, []string{"repair_uneconomic", "service_age_exceeded"}) {
		t.Fatalf("replacement drill-down: %+v", d)
	}
	if d := byID["repair-parts"]; !reflect.DeepEqual(d.ComponentIDs, []string{"fan:cpu", "storage:disk-0"}) || *d.PlannedOutlay != (BudgetRange{4900, 5400}) {
		t.Fatalf("repair drill-down: %+v", d)
	}
	if d := byID["upgrade-missing-part"]; d.PlannedOutlay != nil || !reflect.DeepEqual(d.ComponentIDs, []string{"memory:dimm-0"}) {
		t.Fatalf("unpriced upgrade shown as priced: %+v", d)
	}
	if d := byID["unknown"]; d.Action != "insufficient_evidence" || d.PlannedOutlay != nil || !reflect.DeepEqual(d.Reasons, []string{"telemetry_evidence_missing"}) {
		t.Fatalf("unknown drill-down: %+v", d)
	}
	for i := range 20 {
		shuffled := slices.Clone(fleet)
		rand.New(rand.NewPCG(uint64(i), 378)).Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		got, err := EstimateReplacementBudget("INR", shuffled)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("order %d changed the estimate: %v\n%+v\n%+v", i, err, got, want)
		}
	}
}
