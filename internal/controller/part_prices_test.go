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
		{ID: "memory:dimm-0", Type: "memory", Manufacturer: "kingston"},
		{ID: "memory:dimm-1", Type: "memory", Manufacturer: "kingston"},
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung"},
		{ID: "battery:0", Type: "battery", Manufacturer: "lg"},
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
		parts[0].Quantity != 2 || parts[0].InventoryCount != 4 || parts[0].Devices != 1 || parts[0].Type != "memory" || parts[0].Result != nil {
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

// Parts the providers cannot search must not use up the listing limit, or
// searchable parts would vanish without the console saying the list is cut.
func TestFleetPartsLimitCountsOnlySearchableParts(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx := context.Background()
	if _, err := repo.UpdateInventory(ctx, inventoryUpdate(enrolled.DeviceID, repo.now()), "https://id.example.test", "admin:one"); err != nil {
		t.Fatal(err)
	}
	// AAA sorts first; its two-character part numbers are too short to search.
	if _, err := db.ExecContext(ctx, `UPDATE inventory_revisions SET inventory = jsonb_set(inventory, '{components}',
		(SELECT jsonb_agg(jsonb_build_object('type', 'memory', 'manufacturer', m, 'part_number', p)) FROM (
			SELECT 'AAA' AS m, 'X' || i AS p FROM generate_series(0, 9) i
			UNION ALL SELECT 'BBB', 'P' || lpad(i::text, 4, '0') FROM generate_series(0, $2::int) i) c))
		WHERE device_id = $1`, enrolled.DeviceID, MaxFleetParts); err != nil {
		t.Fatal(err)
	}
	parts, truncated, err := repo.FleetParts(ctx, "US")
	if err != nil || len(parts) != MaxFleetParts || !truncated {
		t.Fatalf("parts=%d truncated=%t err=%v", len(parts), truncated, err)
	}
}

type fixturePriceProvider struct{ t *testing.T }

func (p fixturePriceProvider) Lookup(_ context.Context, part pricing.PublicPart, market string) (pricing.SearchResult, error) {
	if part.Manufacturer != "KINGSTON" || part.PartNumber != "KVR32S22S8/16" || market != "US" {
		p.t.Fatal("unexpected public query")
	}
	r := pricing.SearchResult{Provider: "fixture", Market: market, Currency: "USD"}
	for _, price := range []int64{3500, 4000, 4500} {
		r.Leads = append(r.Leads, pricing.Lead{Currency: "USD", PriceMinor: price})
	}
	return r, nil
}

func TestSignedTelemetryFleetBracket(t *testing.T) {
	b := newEnrollmentTestBed(t)
	device := "device:pricing"
	keys := enrollTestDevice(t, b, device)
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, b.clock.Now(), nil, nil, contracts.ComponentV2{ID: "memory:dimm-0", Type: "memory", Manufacturer: "kingston", PartNumber: "KVR32S22S8/16"})
	ctx := context.Background()
	// A later probe result advances last_sequence without writing evidence.
	if _, err := b.db.ExecContext(ctx, `UPDATE device_enrollments SET last_sequence = last_sequence + 1 WHERE device_id = $1`, device); err != nil {
		t.Fatal(err)
	}
	parts, _, err := b.repo.FleetParts(ctx, "US")
	if err != nil || len(parts) != 1 {
		t.Fatalf("signed component missing: %d %v", len(parts), err)
	}
	c := pricing.NewCatalogue(fixturePriceProvider{t}, b.repo.PartPriceStore())
	if n, _, err := pricing.PriceFleetParts(ctx, c, parts, "US", time.Now()); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if other, _, err := b.repo.PartsForDevice(ctx, "US", "device:other"); err != nil || len(other) != 0 {
		t.Fatal("device filter failed", err)
	}
	parts, _, err = b.repo.PartsForDevice(ctx, "US", device)
	if err != nil || len(parts) != 1 || parts[0].Result == nil {
		t.Fatal("missing stored result", err)
	}
	bracket := pricing.MakeBracket(*parts[0].Result)
	if bracket.TypicalMinor == nil || *bracket.TypicalMinor != 4000 || *bracket.LowMinor >= 4000 || *bracket.HighMinor <= 4000 {
		t.Fatal("incorrect bracket")
	}
}

func TestManualComponentPrices(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx := context.Background()
	update := inventoryUpdate(enrolled.DeviceID, repo.now())
	update.Inventory.Components = []contracts.ComponentV2{
		{ID: "storage:0", Type: "storage", Manufacturer: "hewlett-packard", PartNumber: "SSD-42"},
		{ID: "memory:0", Type: "memory", Manufacturer: "kingston", Model: "value ram"},
		{ID: "memory:1", Type: "memory", Manufacturer: "kingston", Model: "value ram"},
	}
	if err := update.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateInventory(ctx, update, "test:issuer", "admin:one"); err != nil {
		t.Fatal(err)
	}
	disk, _ := contracts.LibraryKey(update.Inventory.Components[0])
	ram, _ := contracts.LibraryKey(update.Inventory.Components[1])
	for _, key := range []contracts.ComponentKey{disk, ram} {
		if err := repo.SetManualPrice(ctx, key.ID(), "US", 1000, "supplier", "issuer", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SetManualPrice(ctx, disk.ID(), "US", 1500, "updated", "issuer", "admin:two"); err != nil {
		t.Fatal(err)
	}
	var actor string
	if err := db.QueryRowContext(ctx, `SELECT set_by_subject FROM manual_component_prices WHERE deployment_id=$1 AND component_key=$2`, repo.deploymentID, disk.ID()).Scan(&actor); err != nil || actor != "admin:two" {
		t.Fatal(actor, err)
	}
	check := func(want int64, provider string, now time.Time) {
		t.Helper()
		parts, truncated, err := repo.PartsForDevice(ctx, "US", enrolled.DeviceID)
		if err != nil || len(parts) != 2 || truncated {
			t.Fatal(parts, err)
		}
		estimate := pricing.NewPartsEstimate("US")
		estimate.AddDevice(parts, truncated, now)
		if estimate.Partial || estimate.Low == nil || *estimate.Low != want || *estimate.High != want || len(estimate.ManualDates) != 1 {
			t.Fatalf("%+v", estimate)
		}
		detail, err := repo.ComponentPrice(ctx, disk, "US")
		if err != nil || detail.Manual == nil || detail.Manual.Note != "updated" || detail.Estimate("US", now).Provider != provider {
			t.Fatalf("%+v %v", detail, err)
		}
	}
	now := repo.now()
	check(3500, "manual", now)
	if parts, _, err := repo.FleetParts(ctx, "GB"); err != nil || len(parts) != 1 || parts[0].Manual != nil {
		t.Fatalf("wrong market %+v: %v", parts, err)
	}
	auto := pricing.SearchResult{Provider: "ebay", Market: "US", Currency: "USD", CheckedAt: now, Leads: []pricing.Lead{{PriceMinor: 3000, Currency: "USD"}}}
	public := pricing.PublicPart{Manufacturer: disk.Manufacturer, PartNumber: disk.PartNumber}
	if err := repo.PartPriceStore().SavePartPrice(ctx, public, "US", auto); err != nil {
		t.Fatal(err)
	}
	check(5000, "ebay", now)
	// Cached searches predating maker normalization remain usable.
	if _, err := db.ExecContext(ctx, `UPDATE part_price_results SET manufacturer='HEWLETT-PACKARD' WHERE deployment_id=$1`, repo.deploymentID); err != nil {
		t.Fatal(err)
	}
	check(5000, "ebay", now)
	if _, err := db.ExecContext(ctx, `UPDATE part_price_results SET manufacturer='HP' WHERE deployment_id=$1`, repo.deploymentID); err != nil {
		t.Fatal(err)
	}
	check(3500, "manual", now.Add(pricing.EstimateAge))
	auto.Leads = nil
	if err := repo.PartPriceStore().SavePartPrice(ctx, public, "US", auto); err != nil {
		t.Fatal(err)
	}
	check(3500, "manual", now)
	if err := repo.RemoveManualPrice(ctx, disk.ID(), "US"); err != nil {
		t.Fatal(err)
	}
	detail, err := repo.ComponentPrice(ctx, disk, "US")
	if err != nil || detail.Manual != nil || detail.Result == nil {
		t.Fatal(detail, err)
	}
}
