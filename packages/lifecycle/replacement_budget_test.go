package lifecycle

import (
	"math"
	"reflect"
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
