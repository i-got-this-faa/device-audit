package controller

import (
	"cmp"
	"encoding/hex"
	"slices"
	"strconv"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// endpointInventoryReported reports whether a sample carries the endpoint's
// own hardware report. Samples between inventory reads carry no components
// and no hardware fields. Fixture telemetry never becomes trusted inventory.
func endpointInventoryReported(telemetry contracts.TelemetryV2) bool {
	i := telemetry.Inventory
	return telemetry.Source == "endpoint" && (len(i.Components) > 0 || i.Manufacturer != "" || i.Model != "" ||
		i.ManufactureYear != 0 || i.HardwareClass != "")
}

// endpointInventoryReport is the endpoint-authored record that a newly
// accepted sample proposes, before it is merged with the latest revision.
// The observation time is the sample's collection time, never after receipt.
func endpointInventoryReport(deploymentID string, sequence uint64, enrollmentDigest []byte, telemetry contracts.TelemetryV2, receivedAt time.Time) contracts.InventoryRecordV1 {
	recorded := receivedAt.UTC().Truncate(time.Microsecond)
	observed := telemetry.CollectedAt.UTC().Truncate(time.Microsecond)
	if observed.After(recorded) {
		observed = recorded
	}
	return contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: deploymentID, DeviceID: telemetry.DeviceID,
		ObservedAt: observed, RecordedAt: recorded, SourceReference: "evidence:" + strconv.FormatUint(sequence, 10),
		EnrollmentSHA256: hex.EncodeToString(enrollmentDigest), ActorIssuer: contracts.EndpointInventoryActorIssuer,
		ActorSubject: telemetry.DeviceID, Inventory: telemetry.Inventory,
	}
}

// endpointInventoryRevision decides whether report, from
// endpointInventoryReport, appends a revision after latest. latest is the
// device's highest revision and administrator its highest revision not
// authored by the endpoint; either is nil when there is none. It returns
// false when the report was collected before latest was observed, when the
// merge changes nothing, or when the merged record is invalid. A stale report
// would sort behind latest in the point-in-time joins while superseding it by
// revision number.
func endpointInventoryRevision(latest, administrator *contracts.InventoryRecordV1, report contracts.InventoryRecordV1) (contracts.InventoryRecordV1, bool) {
	report.Revision = 1
	if latest != nil {
		if report.ObservedAt.Before(latest.ObservedAt) {
			return contracts.InventoryRecordV1{}, false
		}
		report.Revision = latest.Revision + 1
	}
	report.Inventory = mergeEndpointInventory(latest, administrator, report.Inventory)
	if latest != nil && sameInventory(report.Inventory, latest.Inventory) {
		return contracts.InventoryRecordV1{}, false
	}
	if report.Validate() != nil {
		return contracts.InventoryRecordV1{}, false
	}
	return report, true
}

// mergeEndpointInventory applies an endpoint hardware report. The report
// supplies maker, model, manufacture year, hardware class and components.
// Group, network segment and acquisition year always come from latest.
// Without an administrator revision the report replaces the hardware fields
// and components. Otherwise every value the administrator set stays: the
// report only fills hardware fields that are empty there, and the components
// only when that list is empty. Looking past the latest revision keeps an
// administrator assertion that an endpoint revision carried forward.
func mergeEndpointInventory(latest, administrator *contracts.InventoryRecordV1, report contracts.InventoryV2) contracts.InventoryV2 {
	merged := contracts.InventoryV2{Components: report.Components, Manufacturer: report.Manufacturer, Model: report.Model,
		ManufactureYear: report.ManufactureYear, HardwareClass: report.HardwareClass}
	if administrator != nil {
		asserted := administrator.Inventory
		merged.Manufacturer = cmp.Or(asserted.Manufacturer, report.Manufacturer)
		merged.Model = cmp.Or(asserted.Model, report.Model)
		merged.ManufactureYear = cmp.Or(asserted.ManufactureYear, report.ManufactureYear)
		merged.HardwareClass = cmp.Or(asserted.HardwareClass, report.HardwareClass)
		if len(asserted.Components) > 0 {
			merged.Components = asserted.Components
		}
	}
	if latest != nil {
		current := latest.Inventory
		merged.GroupID, merged.NetworkSegmentID, merged.AcquisitionYear = current.GroupID, current.NetworkSegmentID, current.AcquisitionYear
	}
	return merged
}

// sameInventory compares inventories with components in ID order, so a report
// that only enumerates the same components in another order changes nothing.
func sameInventory(a, b contracts.InventoryV2) bool {
	return a.GroupID == b.GroupID && a.NetworkSegmentID == b.NetworkSegmentID && a.Manufacturer == b.Manufacturer &&
		a.Model == b.Model && a.ManufactureYear == b.ManufactureYear && a.HardwareClass == b.HardwareClass &&
		a.AcquisitionYear == b.AcquisitionYear && slices.Equal(sortedComponents(a.Components), sortedComponents(b.Components))
}

func sortedComponents(components []contracts.ComponentV2) []contracts.ComponentV2 {
	return slices.SortedStableFunc(slices.Values(components), func(x, y contracts.ComponentV2) int {
		return cmp.Or(cmp.Compare(x.ID, y.ID), cmp.Compare(x.Type, y.Type), cmp.Compare(x.Model, y.Model),
			cmp.Compare(x.Manufacturer, y.Manufacturer), cmp.Compare(x.ManufactureYear, y.ManufactureYear))
	})
}
