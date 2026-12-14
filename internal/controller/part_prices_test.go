package controller

import (
	"context"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

func TestFleetPartsGroupsCatalogPartNumbersAndKeepsLookups(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx := context.Background()
	update := inventoryUpdate(enrolled.DeviceID, repo.now())
	update.Inventory.Components = []contracts.ComponentV2{
		{ID: "component:ram-0", Type: "memory", Manufacturer: "kingston"},
		{ID: "component:ram-1", Type: "memory", Manufacturer: "kingston"},
		{ID: "component:disk", Type: "storage", Manufacturer: "samsung"},
		{ID: "component:battery", Type: "battery", Manufacturer: "lg"},
	}
	if _, err := repo.UpdateInventory(ctx, update, "https://id.example.test", "admin:one"); err != nil {
		t.Fatal(err)
	}
	// Part numbers come from the inventory contract once endpoints report
	// them; write them into the stored inventory directly here.
	if _, err := db.ExecContext(ctx, `UPDATE inventory_revisions SET inventory = jsonb_set(jsonb_set(jsonb_set(inventory,
		'{components,0,part_number}', '"kvr32s22s8/16"'), '{components,1,part_number}', '"KVR32S22S8/16"'),
		'{components,2,part_number}', '"MZ-V8V1T0"') WHERE device_id = $1`, enrolled.DeviceID); err != nil {
		t.Fatal(err)
	}
	// The battery's part number is too short for any provider to search.
	if _, err := db.ExecContext(ctx, `UPDATE inventory_revisions SET inventory = jsonb_set(inventory,
		'{components,3,part_number}', '"X"') WHERE device_id = $1`, enrolled.DeviceID); err != nil {
		t.Fatal(err)
	}
	parts, truncated, err := repo.FleetParts(ctx, "US")
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	// Two identical DIMMs in one machine are one device.
	if len(parts) != 2 || parts[0].PartNumber != "KVR32S22S8/16" || parts[0].Manufacturer != "KINGSTON" ||
		parts[0].Devices != 1 || parts[0].Type != "memory" || parts[0].Result != nil {
		t.Fatalf("parts: %+v", parts)
	}

	store := repo.PartPriceStore()
	checked := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	saved := pricing.SearchResult{Provider: "ebay", Market: "US", Currency: "USD", CheckedAt: checked,
		Leads: []pricing.Lead{{Title: "Kingston KVR32S22S8/16", URL: "https://www.ebay.com/itm/1", Currency: "USD", PriceMinor: 4200, Condition: "new"}}}
	if err := store.SavePartPrice(ctx, pricing.PublicPart{Manufacturer: "Kingston", PartNumber: "kvr32s22s8/16"}, "US", saved); err != nil {
		t.Fatal(err)
	}
	saved.Leads[0].PriceMinor = 4100
	if err := store.SavePartPrice(ctx, pricing.PublicPart{Manufacturer: "KINGSTON", PartNumber: "KVR32S22S8/16"}, "US", saved); err != nil {
		t.Fatal(err)
	}
	parts, _, err = repo.FleetParts(ctx, "US")
	if err != nil || parts[0].Result == nil || parts[0].Result.Leads[0].PriceMinor != 4100 || !parts[0].Result.CheckedAt.Equal(checked) {
		t.Fatalf("stored lookup not joined or not replaced: %+v %v", parts, err)
	}
	if other, _, _ := repo.FleetParts(ctx, "GB"); other[0].Result != nil {
		t.Fatal("a US lookup was shown for the GB market")
	}
	if _, found, err := store.LoadPartPrice(ctx, pricing.PublicPart{Manufacturer: "Samsung", PartNumber: "MZ-V8V1T0"}, "US"); found || err != nil {
		t.Fatalf("unpriced part loaded: %v %v", found, err)
	}
}
