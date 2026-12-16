package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestEndpointInventoryHistory(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:inventory-history"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	for i, part := range []string{"KVR32S22S8/16", "MZ-V8V1T0"} {
		acceptTelemetrySampleWithCondition(t, b, device, keys, uint64(i+2), b.clock.Now(), nil, nil, contracts.ComponentV2{ID: "component:disk", Type: "storage", Manufacturer: "kingston", PartNumber: part})
		b.clock.Advance(24 * time.Hour)
		rows, err := b.repo.loadCohortWindowDevices(ctx, start.AddDate(0, 0, i+1), nil)
		if err != nil || len(rows) != 1 || !rows[0].HasInventory || rows[0].Inventory.Components[0].PartNumber != part {
			t.Errorf("cohort day %d: %+v %v", i, rows, err)
		}
	}
	finishReliabilityRollups(t, b.repo)
	days, err := b.repo.readFleetReliabilityDays(ctx, fleetReliabilityRequest(start, start.AddDate(0, 0, 2)))
	if err != nil || len(days) != 2 {
		t.Fatal(days, err)
	}
	for _, day := range days {
		want := "KVR32S22S8/16"
		if day.Day.After(start) {
			want = "MZ-V8V1T0"
		}
		if day.Inventory == nil || day.Inventory.Components[0].PartNumber != want {
			t.Errorf("reliability %v: %+v", day.Day, day.Inventory)
		}
	}
}

func TestEndpointInventoryChanges(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:changes"
	keys := enrollTestDevice(t, b, device)
	a := contracts.ComponentV2{ID: "component:a", Type: "storage", Manufacturer: "kingston", PartNumber: "KVR32S22S8/16"}
	z := contracts.ComponentV2{ID: "component:z", Type: "memory"}
	send := func(seq uint64, components ...contracts.ComponentV2) {
		b.clock.Advance(time.Minute)
		acceptTelemetrySampleWithCondition(t, b, device, keys, seq, b.clock.Now(), nil, nil, components...)
	}
	check := func(label string, n uint64) contracts.InventoryRecordV1 {
		t.Helper()
		r, err := b.repo.Inventory(ctx, device, 0)
		if err != nil || r.Revision != n {
			t.Errorf("%s: revision %d want %d: %v", label, r.Revision, n, err)
		}
		return r
	}
	send(2, z, a)
	first := check("initial", 1)
	ev, err := b.repo.Evidence(ctx, device, 2)
	if err != nil {
		t.Fatal(err)
	}
	if first.ActorIssuer != contracts.EndpointInventoryActorIssuer || first.ActorSubject != device || first.SourceReference != "evidence:"+ev.RequestSHA256 || first.Inventory.Components[0] != a {
		t.Error("wrong endpoint provenance or order")
	}
	send(3, z, a)
	check("unchanged", 1)
	send(4, a, z)
	check("reordered", 1)
	send(5)
	check("empty", 1)
	acceptInventoryFixture(t, b, keys, ev, 6)
	check("fixture", 1)
	u := inventoryUpdate(device, b.clock.Now())
	u.ExpectedRevision = first.Revision
	u.Inventory.Manufacturer = "chassis"
	u.Inventory.Components[0].Manufacturer = "kingston"
	u.Inventory.Components[0].PartNumber = "KVR32S22S8/32"
	if _, err := b.repo.UpdateInventory(ctx, u, "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	send(7, a, z)
	if check("correction", 2).ActorSubject != "admin" {
		t.Error("lost admin correction")
	}
	parts, _, err := b.repo.PartsForDevice(ctx, "US", device)
	if err != nil || len(parts) != 1 || parts[0].PartNumber != "KVR32S22S8/32" {
		t.Errorf("pricing: %+v %v", parts, err)
	}
	a.PartNumber = "MZ-V8V1T0"
	send(8, a, z)
	r := check("replacement", 3)
	if r.Inventory.Manufacturer != "chassis" || r.Inventory.GroupID != u.Inventory.GroupID || r.Inventory.NetworkSegmentID != u.Inventory.NetworkSegmentID || r.Inventory.Components[0] != a {
		t.Error("wrong merged inventory")
	}
	if _, err := b.repo.AcceptEvidence(ctx, ev.Envelope); err != nil {
		t.Fatal(err)
	}
	check("retry", 3)
}

func TestEndpointInventoryBackfill(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:backfill"
	keys := enrollTestDevice(t, b, device)
	for i, part := range []string{"KVR32S22S8/16", "MZ-V8V1T0"} {
		acceptTelemetrySampleWithCondition(t, b, device, keys, uint64(i+2), b.clock.Now(), nil, nil, contracts.ComponentV2{ID: "component:disk", Type: "storage", Manufacturer: "kingston", PartNumber: part})
	}
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions WHERE revision=2"); err != nil {
		t.Fatal(err)
	}
	ev, err := b.repo.Evidence(ctx, device, 3)
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(4); seq <= 20; seq++ {
		acceptInventoryFixture(t, b, keys, ev, seq)
	}
	for range 2 {
		if _, err := b.repo.db.Exec("UPDATE device_enrollments SET inventory_backfill_through=last_sequence"); err != nil {
			t.Fatal(err)
		}
		if more, err := b.repo.backfillInventoryDevice(ctx); err != nil || !more {
			t.Fatal(more, err)
		}
		var through int64
		if err := b.repo.db.QueryRow("SELECT inventory_backfill_through FROM device_enrollments").Scan(&through); err != nil || through != 4 {
			t.Fatal(through, err)
		}
		if err := b.repo.BackfillEndpointInventory(ctx); err != nil {
			t.Fatal(err)
		}
		r, err := b.repo.Inventory(ctx, device, 0)
		if err != nil || r.Revision != 2 || r.Inventory.Components[0].PartNumber != "MZ-V8V1T0" {
			t.Fatal(r, err)
		}
	}
}

func TestEndpointInventoryBackfillPreservesLaterCorrection(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:legacy-correction"
	keys := enrollTestDevice(t, b, device)
	part := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "old"}
	send := func(seq uint64) {
		acceptTelemetrySampleWithCondition(t, b, device, keys, seq, b.clock.Now(), nil, nil, part)
	}
	send(2)
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := b.repo.UpdateInventory(ctx, inventoryUpdate(device, b.clock.Now()), "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec("UPDATE device_enrollments SET inventory_backfill_through=last_sequence"); err != nil {
		t.Fatal(err)
	}
	if err := b.repo.BackfillEndpointInventory(ctx); err != nil {
		t.Fatal(err)
	}
	send(3)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Revision != 1 || r.ActorSubject != "admin" {
		t.Fatal(r, err)
	}
	part.Model = "new"
	send(4)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Revision != 2 || r.Inventory.Components[0] != part {
		t.Fatal(r, err)
	}
}

func acceptInventoryFixture(t *testing.T, b *enrollmentTestBed, keys enrollmentKeys, ev StoredEvidence, sequence uint64) {
	t.Helper()
	fixture := ev.Envelope
	fixture.Sequence = sequence
	var sample contracts.TelemetryV2
	if err := json.Unmarshal(ev.PayloadBytes, &sample); err != nil {
		t.Fatal(err)
	}
	sample.Source = "fixture"
	sample.Inventory.Components = []contracts.ComponentV2{{ID: "component:fixture", Type: "memory"}}
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	fixture.PayloadBase64 = base64.StdEncoding.EncodeToString(raw)
	fixture.PayloadSHA256 = sha256DigestHex(raw)
	msg, err := fixture.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	fixture.Signature = hex.EncodeToString(ed25519.Sign(keys.signing, msg))
	if _, err := b.repo.AcceptEvidence(context.Background(), fixture); err != nil {
		t.Fatal(err)
	}
}

// A report collected just before the current revision (a lagging device clock
// or a buffered sample) must still be what history readers see afterwards.
func TestEndpointInventoryLaggingClockStaysVisible(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:lagging-clock"
	keys := enrollTestDevice(t, b, device)
	if _, err := b.repo.UpdateInventory(ctx, inventoryUpdate(device, b.clock.Now()), "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(2 * time.Second)
	reported := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "reported"}
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, b.clock.Now().Add(-5*time.Second), nil, nil, reported)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Revision != 2 {
		t.Fatal(r, err)
	}
	rows, err := b.repo.loadCohortWindowDevices(ctx, b.clock.Now().Add(time.Hour), nil)
	if err != nil || len(rows) != 1 || !rows[0].HasInventory || rows[0].Inventory.Components[0] != reported {
		t.Fatalf("history reader hid the newer report: %+v %v", rows, err)
	}
}

// Repeated component IDs are ambiguous: the sample is accepted, inventory is not.
func TestEndpointInventoryIgnoresDuplicateIDs(t *testing.T) {
	b := newEnrollmentTestBed(t)
	const device = "device:duplicate-ids"
	keys := enrollTestDevice(t, b, device)
	part := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "one"}
	other := part
	other.Model = "two"
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, b.clock.Now(), nil, nil, part, other)
	if r, err := b.repo.Inventory(context.Background(), device, 0); err == nil {
		t.Fatalf("ambiguous report became inventory: %+v", r)
	}
}

// The backfill decides on the newest report that names components; a later
// empty endpoint collection must not end the search.
func TestEndpointInventoryBackfillSkipsEmptyReports(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:backfill-empty"
	keys := enrollTestDevice(t, b, device)
	part := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "reported"}
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, b.clock.Now(), nil, nil, part)
	b.clock.Advance(time.Minute)
	acceptTelemetrySampleWithCondition(t, b, device, keys, 3, b.clock.Now(), nil, nil)
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec("UPDATE device_enrollments SET inventory_backfill_through=last_sequence"); err != nil {
		t.Fatal(err)
	}
	if err := b.repo.BackfillEndpointInventory(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Inventory.Components[0] != part {
		t.Fatalf("backfill stopped at an empty report: %+v %v", r, err)
	}
}

// Unchanged telemetry that arrived after a pre-upgrade correction must not
// undo it during the backfill.
func TestEndpointInventoryBackfillKeepsCorrectionBeforeUnchangedReport(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:legacy-unchanged"
	keys := enrollTestDevice(t, b, device)
	part := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "old"}
	send := func(seq uint64) {
		b.clock.Advance(time.Minute)
		acceptTelemetrySampleWithCondition(t, b, device, keys, seq, b.clock.Now(), nil, nil, part)
	}
	send(2)
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := b.repo.UpdateInventory(ctx, inventoryUpdate(device, b.clock.Now()), "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	// Pre-upgrade, the unchanged report wrote no inventory.
	send(3)
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions WHERE actor_issuer=$1", contracts.EndpointInventoryActorIssuer); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec("UPDATE device_enrollments SET inventory_backfill_through=last_sequence, corrected_endpoint_components=NULL"); err != nil {
		t.Fatal(err)
	}
	if err := b.repo.BackfillEndpointInventory(ctx); err != nil {
		t.Fatal(err)
	}
	send(4)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Revision != 1 || r.ActorSubject != "admin" {
		t.Fatalf("pre-upgrade correction lost: %+v %v", r, err)
	}
	part.Model = "new"
	send(5)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Inventory.Components[0] != part {
		t.Fatalf("real hardware change not recorded: %+v %v", r, err)
	}
}

// A disk replaced after a pre-upgrade correction is a real hardware change:
// the backfill records it instead of keeping the correction forever.
func TestEndpointInventoryBackfillRecordsChangeAfterCorrection(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:legacy-replaced"
	keys := enrollTestDevice(t, b, device)
	part := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "disk-a"}
	send := func(seq uint64) {
		b.clock.Advance(time.Minute)
		acceptTelemetrySampleWithCondition(t, b, device, keys, seq, b.clock.Now(), nil, nil, part)
	}
	send(2)
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := b.repo.UpdateInventory(ctx, inventoryUpdate(device, b.clock.Now()), "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	part.Model = "disk-b"
	send(3)
	// Pre-upgrade, the replacement report wrote no inventory.
	if _, err := b.repo.db.Exec("DELETE FROM inventory_revisions WHERE actor_issuer=$1", contracts.EndpointInventoryActorIssuer); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec("UPDATE device_enrollments SET inventory_backfill_through=last_sequence, corrected_endpoint_components=NULL"); err != nil {
		t.Fatal(err)
	}
	if err := b.repo.BackfillEndpointInventory(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Inventory.Components[0] != part || r.Inventory.GroupID != "group:it" {
		t.Fatalf("replacement after the correction was hidden: %+v %v", r, err)
	}
}

// A backdated administrator observation must not let an older endpoint
// revision win in history readers.
func TestEndpointInventoryBackdatedCorrectionKeepsHistoryCurrent(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:backdated"
	keys := enrollTestDevice(t, b, device)
	disk := contracts.ComponentV2{ID: "component:disk", Type: "storage", Model: "disk-a"}
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, b.clock.Now(), nil, nil, disk)
	first := b.clock.Now()
	b.clock.Advance(10 * time.Minute)
	u := inventoryUpdate(device, first.Add(-2*time.Hour))
	u.ExpectedRevision = 1
	if _, err := b.repo.UpdateInventory(ctx, u, "issuer", "admin"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(5 * time.Minute)
	disk.Model = "disk-b"
	acceptTelemetrySampleWithCondition(t, b, device, keys, 3, first.Add(-time.Hour), nil, nil, disk)
	if r, err := b.repo.Inventory(ctx, device, 0); err != nil || r.Revision != 3 {
		t.Fatal(r, err)
	}
	rows, err := b.repo.loadCohortWindowDevices(ctx, b.clock.Now().Add(time.Hour), nil)
	if err != nil || len(rows) != 1 || !rows[0].HasInventory || rows[0].Inventory.Components[0] != disk {
		t.Fatalf("history reader chose an older revision: %+v %v", rows, err)
	}
}
