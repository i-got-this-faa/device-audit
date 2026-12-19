package lifecycle

import (
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestAggregateComponentCohortsDistinguishesSharedIsolatedDuplicatesAndMissingMetadata(t *testing.T) {
	baseStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	baseEnd := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)
	winStart := baseEnd
	winEnd := time.Date(2026, 4, 22, 0, 0, 0, 0, time.UTC)
	genAt := winEnd.Add(5 * time.Minute)

	minDevices := 2
	req := contracts.ComponentCohortsRequestV1{
		Schema:              contracts.ComponentCohortsRequestSchemaV1,
		BaselineWindowStart: &baseStart,
		BaselineWindowEnd:   &baseEnd,
		WindowStart:         winStart,
		WindowEnd:           winEnd,
		GroupBy:             contracts.ComponentCohortGroupByGroupAndComponent,
		MinCohortDevices:    &minDevices,
	}

	invPM9A3LabEast := func(diskID string) contracts.InventoryV2 {
		return contracts.InventoryV2{
			GroupID:          "lab-east",
			NetworkSegmentID: "vlan-10",
			Components: []contracts.ComponentV2{
				{ID: diskID, Type: "storage", Model: "Samsung PM9A3"},
				{ID: "battery:0", Type: "battery", Model: "Dell-97Wh"},
			},
		}
	}

	devices := []ComponentCohortDeviceInput{
		{DeviceID: "dev-1", HasInventory: true, InventoryRevision: 2, ObservedAt: winStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		{DeviceID: "dev-2", HasInventory: true, InventoryRevision: 1, ObservedAt: winStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		{DeviceID: "dev-3", HasInventory: true, InventoryRevision: 1, ObservedAt: winStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		{
			DeviceID:          "dev-4",
			HasInventory:      true,
			InventoryRevision: 1,
			ObservedAt:        winStart,
			Inventory: contracts.InventoryV2{
				GroupID: "lab-east",
				Components: []contracts.ComponentV2{
					{ID: "storage:disk-0", Type: "storage", Model: "WD SN840"},
					{ID: "storage:disk-1", Type: "storage", Model: "WD SN840"},
					{ID: "fan-0", Type: "fan", Model: ""}, // missing model
				},
			},
		},
		{
			DeviceID:          "dev-5",
			HasInventory:      true,
			InventoryRevision: 1,
			ObservedAt:        winStart,
			Inventory: contracts.InventoryV2{
				GroupID: "lab-east",
				Components: []contracts.ComponentV2{
					{ID: "storage:disk-0", Type: "storage", Model: "WD SN840"},
				},
			},
		},
		{
			DeviceID:     "dev-missing-inv",
			HasInventory: false,
		},
		{
			DeviceID:          "dev-missing-group",
			HasInventory:      true,
			InventoryRevision: 1,
			ObservedAt:        winStart,
			Inventory: contracts.InventoryV2{
				Components: []contracts.ComponentV2{
					{ID: "storage:disk-0", Type: "storage", Model: "Samsung PM9A3"},
				},
			},
		},
	}

	baselineDevices := []ComponentCohortDeviceInput{
		{DeviceID: "dev-1", HasInventory: true, InventoryRevision: 1, ObservedAt: baseStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		{DeviceID: "dev-2", HasInventory: true, InventoryRevision: 1, ObservedAt: baseStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		{DeviceID: "dev-3", HasInventory: true, InventoryRevision: 1, ObservedAt: baseStart, Inventory: invPM9A3LabEast("storage:disk-0")},
		devices[3],
		devices[4],
	}

	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	shaC := strings.Repeat("c", 64)
	shaD := strings.Repeat("d", 64)
	shaE := strings.Repeat("e", 64)
	shaF := strings.Repeat("f", 64)
	sha1 := strings.Repeat("1", 64)

	observations := []ComponentFailureObservation{
		// Duplicate reports of same (dev-1, storage:disk-0, shaA) should deduplicate to 1 failure, 2 duplicates removed.
		{DeviceID: "dev-1", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-1", EvidenceSHA256: shaA, ComponentID: "storage:disk-0", AssignmentID: "asg-1"},
		{DeviceID: "dev-1", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(2 * time.Hour), SourceKind: contracts.ComponentFailureSourceAuditEvidence, SourceReference: "audit_evidence/ev-1", EvidenceSHA256: shaA, ComponentID: "storage:disk-0"},
		{DeviceID: "dev-1", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(3 * time.Hour), SourceKind: contracts.ComponentFailureSourcePrediction, SourceReference: "prediction/pred-1", EvidenceSHA256: shaA, ComponentType: "storage", PredictionID: "pred-1"},
		// Second distinct device failing PM9A3 -> shared_failure across 2 of 3 devices (66.67%).
		{DeviceID: "dev-2", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(4 * time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-2", EvidenceSHA256: shaB, ComponentID: "storage:disk-0", AssignmentID: "asg-2"},
		// Single device failing Dell-97Wh twice with DIFFERENT digests -> isolated_incident (1 affected device, 2 failures).
		{DeviceID: "dev-3", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(5 * time.Hour), SourceKind: contracts.ComponentFailureSourcePrediction, SourceReference: "prediction/pred-3a", EvidenceSHA256: shaC, ComponentType: "battery", PredictionID: "pred-3a"},
		{DeviceID: "dev-3", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(6 * time.Hour), SourceKind: contracts.ComponentFailureSourcePrediction, SourceReference: "prediction/pred-3b", EvidenceSHA256: shaD, ComponentType: "battery", PredictionID: "pred-3b"},
		// Baseline failure for PM9A3 on dev-3 (1 of 3 = 33.33%).
		{DeviceID: "dev-3", Window: contracts.ComponentCohortWindowBaseline, ObservedAt: baseStart.Add(time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-base", EvidenceSHA256: sha1, ComponentID: "storage:disk-0", AssignmentID: "asg-base"},
		// Ambiguous prediction on dev-4 (has 2 storage components without component_id) -> excluded, not guessed!
		{DeviceID: "dev-4", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(7 * time.Hour), SourceKind: contracts.ComponentFailureSourcePrediction, SourceReference: "prediction/pred-ambig", EvidenceSHA256: shaE, ComponentType: "storage", PredictionID: "pred-ambig"},
		// Missing model on fan-0 -> excluded from cohorts, counted in MissingModelReports.
		{DeviceID: "dev-4", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(8 * time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "system_errors.v1/asg-fan", EvidenceSHA256: shaF, ComponentID: "fan-0", AssignmentID: "asg-fan"},
		// Failed probe must NOT count as a component failure.
		{DeviceID: "dev-5", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(9 * time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-probe-fail", EvidenceSHA256: strings.Repeat("9", 64), ComponentID: "storage:disk-0", AssignmentID: "asg-probe-fail", IsFailedProbe: true},
		// Unmatched component ID.
		{DeviceID: "dev-5", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(10 * time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-missing-comp", EvidenceSHA256: strings.Repeat("8", 64), ComponentID: "storage:disk-9", AssignmentID: "asg-missing-comp"},
		// Report from device lacking inventory.
		{DeviceID: "dev-missing-inv", Window: contracts.ComponentCohortWindowCurrent, ObservedAt: winStart.Add(11 * time.Hour), SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "storage_health.v1/asg-noinv", EvidenceSHA256: strings.Repeat("7", 64), ComponentID: "storage:disk-0", AssignmentID: "asg-noinv"},
	}

	report, err := AggregateComponentCohorts(ComponentCohortInput{
		Request:         req,
		GeneratedAt:     genAt,
		Devices:         devices,
		BaselineDevices: baselineDevices,
		Observations:    observations,
	})
	if err != nil {
		t.Fatalf("AggregateComponentCohorts error: %v", err)
	}

	d := report.Denominators
	if d.EnrolledDevicesInScope != 7 || d.InventoriedDevicesInScope != 6 || d.EligibleDevicesInScope != 5 {
		t.Fatalf("unexpected device denominators: %+v", d)
	}
	if d.MissingInventoryDevices != 1 || d.MissingGroupDevices != 1 || d.ComponentsWithoutModelCount != 1 {
		t.Fatalf("unexpected missing metadata denominators: %+v", d)
	}
	if d.CurrentFailureReportsRaw != 10 || d.CurrentFailureReportsDeduplicated != 4 || d.CurrentDuplicateReportsRemoved != 2 {
		t.Fatalf("unexpected current report counts: %+v", d)
	}
	if d.AmbiguousComponentReports != 1 || d.MissingModelReports != 1 || d.UnmatchedComponentReports != 1 || d.MissingComponentMetadataReports != 1 || d.FailedDiagnosticProbesExcluded != 1 {
		t.Fatalf("unexpected unattributed counts: %+v", d)
	}

	byID := make(map[string]contracts.ComponentCohortV1, len(report.Cohorts))
	for _, c := range report.Cohorts {
		byID[c.CohortID] = c
	}

	pm9 := byID["lab-east|storage|Samsung PM9A3"]
	if pm9.Classification != contracts.ComponentCohortClassSharedFailure || pm9.InventoriedDevices != 3 || pm9.CurrentAffectedDevices != 2 || pm9.CurrentDuplicateReportsRemoved != 2 {
		t.Fatalf("unexpected PM9A3 shared cohort: %+v", pm9)
	}
	if *pm9.CurrentFailureRatePercent < 66.6 || *pm9.BaselineFailureRatePercent < 33.3 {
		t.Fatalf("unexpected PM9A3 rates: cur=%v base=%v", *pm9.CurrentFailureRatePercent, *pm9.BaselineFailureRatePercent)
	}

	bat := byID["lab-east|battery|Dell-97Wh"]
	if bat.Classification != contracts.ComponentCohortClassIsolatedIncident || bat.CurrentAffectedDevices != 1 || bat.CurrentDeduplicatedFailures != 2 {
		t.Fatalf("unexpected Dell-97Wh isolated cohort: %+v", bat)
	}

	wd := byID["lab-east|storage|WD SN840"]
	if wd.Classification != contracts.ComponentCohortClassNoFailures || wd.InventoriedDevices != 2 || wd.ComponentInstances != 3 {
		t.Fatalf("unexpected WD SN840 cohort: %+v", wd)
	}

	if _, ok := byID["lab-east|fan|"]; ok {
		t.Fatal("missing-model fan must not create an unattributed cohort")
	}
}

func TestAggregateComponentCohortsSingleDeviceDoesNotInventFleetTrend(t *testing.T) {
	winStart := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)
	winEnd := winStart.Add(7 * 24 * time.Hour)

	req := contracts.ComponentCohortsRequestV1{
		Schema:      contracts.ComponentCohortsRequestSchemaV1,
		WindowStart: winStart,
		WindowEnd:   winEnd,
	}

	report, err := AggregateComponentCohorts(ComponentCohortInput{
		Request:     req,
		GeneratedAt: winEnd,
		Devices: []ComponentCohortDeviceInput{
			{
				DeviceID:          "solo-dev",
				HasInventory:      true,
				InventoryRevision: 1,
				ObservedAt:        winStart,
				Inventory: contracts.InventoryV2{
					Components: []contracts.ComponentV2{
						{ID: "storage:disk-0", Type: "storage", Model: "Kioxia CD6"},
					},
				},
			},
		},
		Observations: []ComponentFailureObservation{
			{
				DeviceID:        "solo-dev",
				Window:          contracts.ComponentCohortWindowCurrent,
				ObservedAt:      winStart.Add(time.Hour),
				SourceKind:      contracts.ComponentFailureSourceDiagnostic,
				SourceReference: "storage_health.v1/asg-solo",
				EvidenceSHA256:  strings.Repeat("a", 64),
				ComponentID:     "storage:disk-0",
				AssignmentID:    "asg-solo",
			},
		},
	})
	if err != nil {
		t.Fatalf("AggregateComponentCohorts error: %v", err)
	}
	if report.Status != contracts.ComponentCohortStatusInsufficientEvidence {
		t.Fatalf("report.Status = %q, want insufficient_evidence", report.Status)
	}
	if len(report.Cohorts) != 1 {
		t.Fatalf("len(Cohorts) = %d, want 1", len(report.Cohorts))
	}
	c := report.Cohorts[0]
	if c.Status != contracts.ComponentCohortStatusInsufficientEvidence || c.Classification != contracts.ComponentCohortClassInsufficientEvidence {
		t.Fatalf("unexpected solo cohort status/class: %+v", c)
	}
	if c.CurrentFailureRatePercent != nil || c.BaselineFailureRatePercent != nil || c.ChangePercentagePoints != nil {
		t.Fatalf("rates must stay null when denominator is below min_cohort_devices: %+v", c)
	}
	trends, err := report.LifecycleV2ComponentTrends()
	if err != nil {
		t.Fatalf("LifecycleV2ComponentTrends error: %v", err)
	}
	if len(trends) != 1 || trends[0].Status != "insufficient_evidence" || trends[0].FailureRatePercent != nil {
		t.Fatalf("projected solo trend must remain insufficient_evidence with nil rate: %+v", trends)
	}
}
