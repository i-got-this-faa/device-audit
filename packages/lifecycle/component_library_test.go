package lifecycle

import (
	"fmt"
	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"testing"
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
