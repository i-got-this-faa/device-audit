package controller

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"reflect"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var (
	endpointTestObserved = time.Date(2026, 10, 15, 11, 0, 0, 0, time.UTC)
	endpointTestDigest   = bytes.Repeat([]byte{0xab}, 32)
	endpointTestCPU      = contracts.ComponentV2{ID: "cpu-0", Type: "cpu", Model: "Intel Core i7-14650HX"}
	endpointTestDisk     = contracts.ComponentV2{ID: "disk-0", Type: "disk", Model: "NVMe 1 TB"}
	endpointTestBattery  = contracts.ComponentV2{ID: "battery-0", Type: "battery", Model: "Li-ion 4 cell"}
)

func endpointTestReport(components ...contracts.ComponentV2) contracts.InventoryV2 {
	return contracts.InventoryV2{Manufacturer: "contoso", Model: "book 14", ManufactureYear: 2024, HardwareClass: "laptop",
		Components: append([]contracts.ComponentV2{}, components...)}
}

func endpointTestRecord(revision uint64, issuer string, observed time.Time, inventory contracts.InventoryV2) *contracts.InventoryRecordV1 {
	return &contracts.InventoryRecordV1{SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: "deployment:a",
		DeviceID: "asset:a", Revision: revision, ObservedAt: observed, RecordedAt: observed, SourceReference: "observation:test",
		EnrollmentSHA256: hex.EncodeToString(endpointTestDigest), ActorIssuer: issuer, ActorSubject: "subject:a", Inventory: inventory}
}

func TestEndpointInventoryReported(t *testing.T) {
	none := []contracts.ComponentV2{}
	for _, test := range []struct {
		name      string
		source    string
		inventory contracts.InventoryV2
		want      bool
	}{
		{"empty between reads", "endpoint", contracts.InventoryV2{Components: none}, false},
		{"membership only", "endpoint", contracts.InventoryV2{GroupID: "group:a", NetworkSegmentID: "segment:a", AcquisitionYear: 2024, Components: none}, false},
		{"components", "endpoint", contracts.InventoryV2{Components: []contracts.ComponentV2{endpointTestCPU}}, true},
		{"maker", "endpoint", contracts.InventoryV2{Manufacturer: "contoso", Components: none}, true},
		{"model", "endpoint", contracts.InventoryV2{Model: "book 14", Components: none}, true},
		{"manufacture year", "endpoint", contracts.InventoryV2{ManufactureYear: 2024, Components: none}, true},
		{"hardware class", "endpoint", contracts.InventoryV2{HardwareClass: "laptop", Components: none}, true},
		{"fixture telemetry", "fixture", endpointTestReport(endpointTestCPU), false},
	} {
		if got := endpointInventoryReported(contracts.TelemetryV2{Source: test.source, Inventory: test.inventory}); got != test.want {
			t.Errorf("%s: reported=%v want %v", test.name, got, test.want)
		}
	}
}

func TestEndpointInventoryReportProvenance(t *testing.T) {
	received := time.Date(2026, 10, 15, 12, 0, 0, 123456789, time.UTC)
	collected := time.Date(2026, 10, 15, 13, 0, 0, 987654321, time.FixedZone("ahead", 2*3600))
	telemetry := contracts.TelemetryV2{DeviceID: "asset:a", CollectedAt: collected, Source: "endpoint", Inventory: endpointTestReport(endpointTestCPU)}
	got := endpointInventoryReport("deployment:a", 42, endpointTestDigest, telemetry, received)
	want := contracts.InventoryRecordV1{SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: "deployment:a", DeviceID: "asset:a",
		ObservedAt: time.Date(2026, 10, 15, 11, 0, 0, 987654000, time.UTC), RecordedAt: time.Date(2026, 10, 15, 12, 0, 0, 123456000, time.UTC),
		SourceReference: "evidence:42", EnrollmentSHA256: hex.EncodeToString(endpointTestDigest),
		ActorIssuer: contracts.EndpointInventoryActorIssuer, ActorSubject: "asset:a", Inventory: telemetry.Inventory}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("report:\n got %+v\nwant %+v", got, want)
	}
	// An endpoint clock ahead of the receiver never observes after receipt.
	telemetry.CollectedAt = received.Add(time.Hour)
	if got := endpointInventoryReport("deployment:a", 42, endpointTestDigest, telemetry, received); !got.ObservedAt.Equal(want.RecordedAt) {
		t.Fatalf("future collection observed at %s, want receipt %s", got.ObservedAt, want.RecordedAt)
	}
	// The largest sequence still forms a valid source reference.
	last := endpointInventoryReport("deployment:a", contracts.MaxEnvelopeSequence, endpointTestDigest, telemetry, received)
	if record, ok := endpointInventoryRevision(nil, nil, last); !ok || record.SourceReference != "evidence:9007199254740991" {
		t.Fatalf("maximum sequence report: %+v %v", record, ok)
	}
}

func TestEndpointInventoryMerge(t *testing.T) {
	endpoint, admin := contracts.EndpointInventoryActorIssuer, "https://id.example.test"
	membership := func(inventory contracts.InventoryV2) contracts.InventoryV2 {
		inventory.GroupID, inventory.NetworkSegmentID, inventory.AcquisitionYear = "group:it", "segment:office", 2025
		return inventory
	}
	adminAsserted := contracts.InventoryV2{GroupID: "group:it", NetworkSegmentID: "segment:office", AcquisitionYear: 2025,
		Manufacturer: "admin maker", Components: []contracts.ComponentV2{}}
	adminRevision := endpointTestRecord(1, admin, endpointTestObserved.Add(-time.Hour), adminAsserted)
	adminFilled := membership(endpointTestReport(endpointTestCPU, endpointTestDisk))
	adminFilled.Manufacturer = "admin maker"
	adminFilledRevision := endpointTestRecord(2, endpoint, endpointTestObserved.Add(-time.Minute), adminFilled)
	adminFilledLater := membership(endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery))
	adminFilledLater.Manufacturer = "admin maker"
	otherMaker := endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery)
	otherMaker.Manufacturer = "other maker"
	selfAssigned := membership(endpointTestReport(endpointTestCPU))
	selfAssigned.GroupID = "group:self"
	adminComplete := membership(endpointTestReport(endpointTestDisk))
	adminComplete.Manufacturer, adminComplete.Model = "admin maker", "admin model"
	earlyAcquisition := contracts.InventoryV2{AcquisitionYear: 2020, Components: []contracts.ComponentV2{}}
	endpointLatest := endpointTestRecord(2, endpoint, endpointTestObserved.Add(-time.Hour), membership(endpointTestReport(endpointTestCPU, endpointTestDisk)))
	enrollment := endpointTestRecord(1, endpoint, endpointTestObserved.Add(-time.Hour), endpointTestReport())
	// A group move on a device with no hardware yet, observed after the report
	// was collected (a lagging endpoint clock), and one that copied hardware.
	groupOnly := endpointTestRecord(1, admin, endpointTestObserved.Add(time.Minute),
		contracts.InventoryV2{GroupID: "crie.lab-1", Components: []contracts.ComponentV2{}})
	groupOnly.SourceReference = contracts.GroupAssignmentConsoleSource
	movedHardware := endpointTestRecord(2, admin, endpointTestObserved.Add(time.Minute), membership(endpointTestReport(endpointTestDisk)))
	movedHardware.SourceReference = contracts.GroupAssignmentConsoleSource
	inLab := endpointTestReport(endpointTestCPU)
	inLab.GroupID = "crie.lab-1"

	for _, test := range []struct {
		name                  string
		latest, administrator *contracts.InventoryRecordV1
		report                contracts.InventoryV2
		observed              time.Time
		wantRevision          uint64 // zero means nothing is written
		want                  contracts.InventoryV2
	}{
		{name: "first report takes only hardware from the endpoint", report: selfAssigned,
			wantRevision: 1, want: endpointTestReport(endpointTestCPU)},
		{name: "identical report in another order writes nothing", latest: endpointLatest,
			report: endpointTestReport(endpointTestDisk, endpointTestCPU)},
		{name: "changed components replace an endpoint revision", latest: endpointLatest,
			report:       endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery),
			wantRevision: 3, want: membership(endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery))},
		{name: "report replaces enrollment hardware, including fields it no longer reports", latest: enrollment,
			report:       contracts.InventoryV2{Model: "book 15", Components: []contracts.ComponentV2{endpointTestCPU}},
			wantRevision: 2, want: contracts.InventoryV2{Model: "book 15", Components: []contracts.ComponentV2{endpointTestCPU}}},
		{name: "administrator values stay and empty fields fill", latest: adminRevision, administrator: adminRevision,
			report: endpointTestReport(endpointTestCPU, endpointTestDisk), wantRevision: 2, want: adminFilled},
		{name: "administrator value carried by an endpoint revision stays", latest: adminFilledRevision, administrator: adminRevision,
			report: endpointTestReport(endpointTestCPU, endpointTestDisk)},
		{name: "filled components still follow the endpoint", latest: adminFilledRevision, administrator: adminRevision,
			report: otherMaker, wantRevision: 3, want: adminFilledLater},
		{name: "administrator components stay", latest: endpointTestRecord(4, admin, endpointTestObserved.Add(-time.Hour), adminComplete),
			administrator: endpointTestRecord(4, admin, endpointTestObserved.Add(-time.Hour), adminComplete),
			report:        endpointTestReport(endpointTestCPU, endpointTestBattery)},
		{name: "report collected before the latest observation is stale",
			latest: endpointTestRecord(2, endpoint, endpointTestObserved.Add(time.Microsecond), endpointTestReport()),
			report: endpointTestReport(endpointTestCPU)},
		{name: "report collected before a group-only revision fills inventory at its time", latest: groupOnly,
			report: endpointTestReport(endpointTestCPU), wantRevision: 2, want: inLab, observed: endpointTestObserved.Add(time.Minute)},
		{name: "report collected before a group move that holds hardware is stale", latest: movedHardware,
			report: endpointTestReport(endpointTestCPU)},
		{name: "report collected at the latest observation is current",
			latest: endpointTestRecord(2, endpoint, endpointTestObserved, endpointTestReport()),
			report: endpointTestReport(endpointTestCPU), wantRevision: 3, want: endpointTestReport(endpointTestCPU)},
		{name: "duplicate component IDs write nothing", report: endpointTestReport(endpointTestCPU, endpointTestCPU)},
		{name: "merge that breaks the year order writes nothing",
			latest:        endpointTestRecord(1, admin, endpointTestObserved.Add(-time.Hour), earlyAcquisition),
			administrator: endpointTestRecord(1, admin, endpointTestObserved.Add(-time.Hour), earlyAcquisition),
			report:        endpointTestReport(endpointTestCPU)},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := endpointInventoryReport("deployment:a", 9, endpointTestDigest,
				contracts.TelemetryV2{DeviceID: "asset:a", CollectedAt: endpointTestObserved, Source: "endpoint", Inventory: test.report},
				endpointTestObserved.Add(time.Hour))
			got, ok := endpointInventoryRevision(test.latest, test.administrator, report)
			if test.wantRevision == 0 {
				if ok {
					t.Fatalf("wrote revision %d: %+v", got.Revision, got.Inventory)
				}
				return
			}
			if !ok {
				t.Fatal("wrote nothing")
			}
			if got.Revision != test.wantRevision || !reflect.DeepEqual(got.Inventory, test.want) {
				t.Fatalf("revision %d inventory %+v, want revision %d inventory %+v", got.Revision, got.Inventory, test.wantRevision, test.want)
			}
			if got.ActorIssuer != endpoint || got.ActorSubject != "asset:a" || got.SourceReference != "evidence:9" ||
				!got.ObservedAt.Equal(cmp.Or(test.observed, endpointTestObserved)) || got.Validate() != nil {
				t.Fatalf("provenance: %+v", got)
			}
		})
	}
}

func TestSameInventoryNormalizesComponents(t *testing.T) {
	if !sameInventory(contracts.InventoryV2{}, contracts.InventoryV2{Components: []contracts.ComponentV2{}}) {
		t.Fatal("nil and empty components differ")
	}
	a, b := endpointTestReport(endpointTestCPU, endpointTestDisk), endpointTestReport(endpointTestDisk, endpointTestCPU)
	if !sameInventory(a, b) || a.Components[0] != endpointTestCPU {
		t.Fatal("order changed equality or the compared inventory")
	}
	b.Components[0].Model = "NVMe 2 TB"
	if sameInventory(a, b) {
		t.Fatal("changed component model compared equal")
	}
}
