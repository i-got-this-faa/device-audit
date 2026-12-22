package lifecycle

import (
	"fmt"
	"testing"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestComponentLibraryAcrossMakers(t *testing.T) {
	req := syntheticReliabilityRequest()
	req.MinCohortDevices, req.MinObservedDeviceDays = 3, 30
	req.BaselineWindow = &c.ReliabilityWindowV1{Start: reliabilityTestDate(1, -2), End: req.Start}
	var inventory []LibraryInventory
	var days []ReliabilityDay
	for i := range 65 {
		id := fmt.Sprintf("device-%d", i)
		maker, partMaker := "hp", "hewlett-packard"
		if i >= 40 {
			maker, partMaker = "lenovo", "hp"
		}
		inv := syntheticInventory(maker, "series", 2023)
		inv.Components = []c.ComponentV2{{ID: "disk", Type: "storage", Manufacturer: partMaker, Model: "series", PartNumber: "SSD-42"}}
		inventory = append(inventory, LibraryInventory{ID: id, Inventory: *inv})
		for _, d := range []int{0, 1, 2} {
			day := syntheticReliabilityDay(id, 1, d, inv, ReliabilityDayEvidence{c.ReliabilityFault: {Issue: true}})
			day.ComponentEvidence = map[string]ReliabilityDayEvidence{"disk": {c.ReliabilityWear: {Issue: i == 0 || i == 40 && d > 0}}}
			days = append(days, day)
		}
	}
	entries, err := ComponentLibrary(reliabilityFixtureDeployment, req, inventory, days)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries %d: %v", len(entries), err)
	}
	e := entries[0]
	if e.Devices != 65 || len(e.Breakdown) != 2 || e.Breakdown[0].Devices != 40 || e.Breakdown[1].Devices != 25 || !e.AcrossMakers || e.Current.Affected != 2 || e.Previous.Affected != 1 || e.Current.Rate == nil || *e.Current.Rate != 2.0/65 || e.Trend == nil || *e.Trend != 1.0/65 {
		t.Fatalf("unexpected entry %+v", e)
	}
	small, err := ComponentLibrary(reliabilityFixtureDeployment, req, []LibraryInventory{inventory[0], inventory[40]}, days)
	if err != nil || len(small) != 1 || small[0].Current.Affected != 2 || small[0].Current.Rate != nil || small[0].AcrossMakers || small[0].Trend != nil {
		t.Fatalf("small sample %+v %v", small, err)
	}
}

func TestComponentLibraryKeepsFindingsAfterReplacement(t *testing.T) {
	req := syntheticReliabilityRequest()
	req.MinCohortDevices, req.MinObservedDeviceDays = 3, 30
	req.End = reliabilityTestDate(1, 11)
	old := syntheticInventory("hp", "series", 2023)
	old.Components = []c.ComponentV2{{ID: "disk", Type: "storage", Manufacturer: "acme", PartNumber: "SSD-42"}}
	replacement := *old
	replacement.Components = []c.ComponentV2{{ID: "disk", Type: "storage", Manufacturer: "acme", PartNumber: "SSD-43"}}
	var inventory []LibraryInventory
	var days []ReliabilityDay
	for i := range 3 {
		id := fmt.Sprintf("device-%d", i)
		now := *old
		if i < 2 {
			now = replacement
		}
		inventory = append(inventory, LibraryInventory{ID: id, Name: fmt.Sprintf("lab-%d", i), Inventory: now})
		for d := 1; d <= 10; d++ {
			day := syntheticReliabilityDay(id, 1, d, old, nil)
			day.ComponentEvidence = map[string]ReliabilityDayEvidence{"disk": {c.ReliabilityWear: {Issue: i < 2}}}
			days = append(days, day)
		}
	}
	entries, err := ComponentLibrary(reliabilityFixtureDeployment, req, inventory, days)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	for _, e := range entries {
		switch e.PartNumber {
		case "SSD-42":
			if e.Devices != 1 || e.Current.Affected != 2 || e.Current.Observed != 3 || e.Current.Rate == nil || *e.Current.Rate != 2.0/3 {
				t.Fatalf("old drive %+v", e)
			}
			if len(e.Members) != 3 || len(e.Breakdown) != 1 || e.Breakdown[0].Devices != 1 || e.Breakdown[0].Removed != 2 || e.Breakdown[0].Current != 2 {
				t.Fatalf("old drive breakdown %+v", e)
			}
			for _, m := range e.Members {
				if m.Installed != (m.ID == "device-2") || m.Current == m.Installed || m.Name == "" {
					t.Fatalf("member %+v", m)
				}
			}
		case "SSD-43":
			if e.Devices != 2 || e.Current.Affected != 0 || e.Current.Observed != 0 {
				t.Fatalf("findings transferred %+v", e)
			}
		default:
			t.Fatalf("unexpected part %+v", e)
		}
	}
}

func TestComponentLibraryPreviousWindowOnly(t *testing.T) {
	req := syntheticReliabilityRequest()
	req.BaselineWindow = &c.ReliabilityWindowV1{Start: reliabilityTestDate(1, -1), End: req.Start}
	empty := syntheticInventory("hp", "series", 2023)
	inventory := []LibraryInventory{{ID: "a", Inventory: *empty}, {ID: "b", Inventory: *empty}}
	old := *empty
	old.Components = []c.ComponentV2{
		{ID: "disk", Type: "storage", Manufacturer: "acme", Model: "old drive"},
		{ID: "ram", Type: "memory", Manufacturer: "acme", Model: "old memory"},
	}
	observed := syntheticReliabilityDay("a", 1, 0, &old, nil)
	observed.ComponentEvidence = map[string]ReliabilityDayEvidence{"disk": {c.ReliabilityWear: {Issue: true}}}
	unobserved := syntheticReliabilityDay("b", 1, 0, &old, nil)
	outside := syntheticReliabilityDay("b", 1, -2, &old, nil)
	outside.ComponentEvidence = map[string]ReliabilityDayEvidence{"ram": {c.ReliabilityWear: {Issue: true}}}
	entries, err := ComponentLibrary(reliabilityFixtureDeployment, req, inventory, []ReliabilityDay{observed, unobserved, outside})
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	e := entries[0]
	if e.Model != "old drive" || e.Devices != 0 || e.Previous.Affected != 1 || e.Previous.Observed != 1 || e.Current.Observed != 0 || len(e.Members) != 2 || e.Breakdown[0].Removed != 2 {
		t.Fatalf("previous window %+v", e)
	}
}
