package controller

import (
	"context"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"testing"
	"time"
)

func TestComponentLibraryInventoryAndHistory(t *testing.T) {
	b := newEnrollmentTestBed(t)
	const device = "device:library"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	writeReliabilityInventory(t, b.repo, device, b.clock.Now(), 0, "hp")
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, start.Add(13*time.Hour), nil, reliabilityTestCondition(110))
	b.clock.Advance(24 * time.Hour)
	req := fleetReliabilityRequest(start, start.AddDate(0, 0, 1))
	req.GroupBy = contracts.ReliabilityByComponentMakerModel
	read := func() contracts.ComponentLibrary {
		t.Helper()
		report, err := b.repo.ComponentLibrary(context.Background(), req)
		if err != nil || len(report.Entries) != 1 {
			t.Fatalf("%+v %v", report, err)
		}
		return report
	}
	if !read().Pending {
		t.Fatal("expected pending rollups")
	}
	finishReliabilityRollups(t, b.repo)
	if e := read().Entries[0]; e.Current.Affected != 1 || e.Model != "synthetic drive" {
		t.Fatalf("%+v", e)
	}
	writeReliabilityInventory(t, b.repo, device, b.clock.Now(), 1, "lenovo")
	if e := read().Entries[0]; e.Current.Affected != 0 || e.Manufacturer != "lenovo" {
		t.Fatalf("old findings transferred %+v", e)
	}
}
