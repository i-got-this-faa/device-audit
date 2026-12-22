package controller

import (
	"context"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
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
	read := func(want int) contracts.ComponentLibrary {
		t.Helper()
		report, err := b.repo.ComponentLibrary(context.Background(), req)
		if err != nil || len(report.Entries) != want {
			t.Fatalf("%+v %v", report, err)
		}
		return report
	}
	if !read(1).Pending {
		t.Fatal("expected pending rollups")
	}
	finishReliabilityRollups(t, b.repo)
	if e := read(1).Entries[0]; e.Current.Affected != 1 || e.Model != "synthetic drive" {
		t.Fatalf("%+v", e)
	}
	writeReliabilityInventory(t, b.repo, device, b.clock.Now(), 1, "lenovo")
	entries := read(2).Entries
	byMaker := make(map[string]contracts.ComponentEntry)
	for _, e := range entries {
		byMaker[e.Manufacturer] = e
	}
	if e := byMaker["lenovo"]; e.Current.Affected != 0 || e.Devices != 1 || len(e.Members) != 1 || !e.Members[0].Installed {
		t.Fatalf("old findings transferred %+v", e)
	}
	if e := byMaker["hp"]; e.Current.Affected != 1 || e.Devices != 0 || len(e.Members) != 1 || e.Members[0].Installed || e.Members[0].Manufacturer != "hp" {
		t.Fatalf("lost history %+v", e)
	}
	if _, _, err := b.repo.RevokeDevice(t.Context(), revocationRequest(device, "reason:retired"), "https://id.example.test", "admin:library"); err != nil {
		t.Fatal(err)
	}
	finishReliabilityRollups(t, b.repo)
	if read(0).Pending {
		t.Fatal("revoked history still pending")
	}
}
