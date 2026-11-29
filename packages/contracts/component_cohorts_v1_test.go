package contracts

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestComponentCohortsRequestValidation(t *testing.T) {
	baseStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	baseEnd := baseStart.Add(14 * 24 * time.Hour)
	winStart := baseEnd
	winEnd := winStart.Add(7 * 24 * time.Hour)

	validJSON := []byte(`{
		"schema":"device-audit.component-cohorts-request.v1",
		"baseline_window_start":"2026-04-01T00:00:00Z",
		"baseline_window_end":"2026-04-15T00:00:00Z",
		"window_start":"2026-04-15T00:00:00Z",
		"window_end":"2026-04-22T00:00:00Z",
		"group_by":"group_and_component",
		"group_id":"lab-east",
		"min_cohort_devices":2
	}`)
	var req ComponentCohortsRequestV1
	if err := json.Unmarshal(validJSON, &req); err != nil {
		t.Fatalf("unexpected unmarshal error: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}
	if req.EffectiveGroupBy() != ComponentCohortGroupByGroupAndComponent {
		t.Fatalf("EffectiveGroupBy = %q, want %q", req.EffectiveGroupBy(), ComponentCohortGroupByGroupAndComponent)
	}
	if req.EffectiveMinCohortDevices() != 2 {
		t.Fatalf("EffectiveMinCohortDevices = %d, want 2", req.EffectiveMinCohortDevices())
	}

	unknownJSON := []byte(`{"schema":"device-audit.component-cohorts-request.v1","window_start":"2026-04-15T00:00:00Z","window_end":"2026-04-22T00:00:00Z","extra":true}`)
	if err := json.Unmarshal(unknownJSON, &req); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}

	invalidCases := []struct {
		name string
		req  ComponentCohortsRequestV1
	}{
		{
			name: "wrong schema",
			req: ComponentCohortsRequestV1{
				Schema:      "wrong",
				WindowStart: winStart,
				WindowEnd:   winEnd,
			},
		},
		{
			name: "overlapping baseline",
			req: ComponentCohortsRequestV1{
				Schema:              ComponentCohortsRequestSchemaV1,
				BaselineWindowStart: &baseStart,
				BaselineWindowEnd:   &winEnd,
				WindowStart:         winStart,
				WindowEnd:           winEnd,
			},
		},
		{
			name: "half baseline",
			req: ComponentCohortsRequestV1{
				Schema:              ComponentCohortsRequestSchemaV1,
				BaselineWindowStart: &baseStart,
				WindowStart:         winStart,
				WindowEnd:           winEnd,
			},
		},
		{
			name: "excessive window",
			req: ComponentCohortsRequestV1{
				Schema:      ComponentCohortsRequestSchemaV1,
				WindowStart: winStart,
				WindowEnd:   winStart.Add(181 * 24 * time.Hour),
			},
		},
		{
			name: "duplicate device id",
			req: ComponentCohortsRequestV1{
				Schema:      ComponentCohortsRequestSchemaV1,
				WindowStart: winStart,
				WindowEnd:   winEnd,
				DeviceIDs:   []string{"dev-1", "dev-1"},
			},
		},
		{
			name: "bad group_by",
			req: ComponentCohortsRequestV1{
				Schema:      ComponentCohortsRequestSchemaV1,
				WindowStart: winStart,
				WindowEnd:   winEnd,
				GroupBy:     "device",
			},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.req.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestComponentCohortsV1ValidationAndProjection(t *testing.T) {
	baseStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	baseEnd := baseStart.Add(14 * 24 * time.Hour)
	winStart := baseEnd
	winEnd := winStart.Add(7 * 24 * time.Hour)
	genAt := winEnd.Add(time.Minute)

	baseInv := 4
	baseAff := 1
	baseDedup := 1
	baseDup := 0
	baseRate := 25.0
	curRate := 50.0
	delta := 25.0

	report := ComponentCohortsV1{
		Schema:                   ComponentCohortsSchemaV1,
		GeneratedAt:              genAt,
		PolicyVersion:            ComponentCohortsPolicyV1,
		Status:                   ComponentCohortStatusComplete,
		BaselineWindowStart:      &baseStart,
		BaselineWindowEnd:        &baseEnd,
		WindowStart:              winStart,
		WindowEnd:                winEnd,
		GroupBy:                  ComponentCohortGroupByComponent,
		MinCohortDevices:         2,
		MinSharedAffectedDevices: 2,
		Denominators: ComponentCohortDenominatorsV1{
			EnrolledDevicesInScope:             5,
			InventoriedDevicesInScope:          4,
			EligibleDevicesInScope:             4,
			MissingInventoryDevices:            1,
			BaselineFailureReportsRaw:          1,
			BaselineFailureReportsDeduplicated: 1,
			CurrentFailureReportsRaw:           3,
			CurrentFailureReportsDeduplicated:  2,
			CurrentDuplicateReportsRemoved:     1,
		},
		Cohorts: []ComponentCohortV1{
			{
				CohortID:                        "storage:PM9A3",
				GroupBy:                         ComponentCohortGroupByComponent,
				ComponentType:                   "storage",
				ComponentModel:                  "Samsung PM9A3",
				Status:                          ComponentCohortStatusComplete,
				Classification:                  ComponentCohortClassSharedFailure,
				InventoriedDevices:              4,
				ComponentInstances:              4,
				CurrentAffectedDevices:          2,
				CurrentDeduplicatedFailures:     2,
				CurrentDuplicateReportsRemoved:  1,
				CurrentFailureRatePercent:       &curRate,
				BaselineInventoriedDevices:      &baseInv,
				BaselineAffectedDevices:         &baseAff,
				BaselineDeduplicatedFailures:    &baseDedup,
				BaselineDuplicateReportsRemoved: &baseDup,
				BaselineFailureRatePercent:      &baseRate,
				ChangePercentagePoints:          &delta,
				Evidence: []ComponentCohortFailureEvidenceV1{
					{
						EvidenceID:           "diag:asg-1",
						DeviceID:             "dev-1",
						ComponentID:          "disk-0",
						InventoryRevision:    2,
						Window:               ComponentCohortWindowCurrent,
						ObservedAt:           winStart.Add(time.Hour),
						SourceKind:           ComponentFailureSourceDiagnostic,
						SourceReference:      "storage_health.v1/asg-1",
						EvidenceSHA256:       strings.Repeat("a", 64),
						AssignmentID:         "asg-1",
						DuplicateReportCount: 1,
					},
					{
						EvidenceID:        "diag:asg-2",
						DeviceID:          "dev-2",
						ComponentID:       "disk-0",
						InventoryRevision: 1,
						Window:            ComponentCohortWindowCurrent,
						ObservedAt:        winStart.Add(2 * time.Hour),
						SourceKind:        ComponentFailureSourceDiagnostic,
						SourceReference:   "storage_health.v1/asg-2",
						EvidenceSHA256:    strings.Repeat("b", 64),
						AssignmentID:      "asg-2",
					},
					{
						EvidenceID:        "pred:p-0",
						DeviceID:          "dev-3",
						ComponentID:       "disk-0",
						InventoryRevision: 1,
						Window:            ComponentCohortWindowBaseline,
						ObservedAt:        baseStart.Add(3 * time.Hour),
						SourceKind:        ComponentFailureSourcePrediction,
						SourceReference:   "prediction/p-0",
						EvidenceSHA256:    strings.Repeat("c", 64),
						PredictionID:      "p-0",
					},
				},
			},
		},
	}

	if err := report.Validate(); err != nil {
		t.Fatalf("unexpected report validation error: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var roundTrip ComponentCohortsV1
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("round-trip unmarshal failed: %v", err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("round-trip validate failed: %v", err)
	}

	trends, err := roundTrip.LifecycleV2ComponentTrends()
	if err != nil {
		t.Fatalf("LifecycleV2ComponentTrends error: %v", err)
	}
	if len(trends) != 1 || trends[0].Status != "complete" || trends[0].SampleCount != 4 || trends[0].BaselineSampleCount != 4 {
		t.Fatalf("unexpected projected trends: %+v", trends)
	}
	if *trends[0].ChangePercentagePoints != 25.0 {
		t.Fatalf("ChangePercentagePoints = %v, want 25.0", *trends[0].ChangePercentagePoints)
	}

	// Verify shared_failure cannot be claimed from a single affected device.
	bad := report
	bad.Cohorts = append([]ComponentCohortV1(nil), report.Cohorts...)
	bad.Cohorts[0].CurrentAffectedDevices = 1
	singleRate := 25.0
	zeroDelta := 0.0
	bad.Cohorts[0].CurrentFailureRatePercent = &singleRate
	bad.Cohorts[0].ChangePercentagePoints = &zeroDelta
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error when shared_failure has fewer than 2 affected devices")
	}

	// Verify insufficient_evidence rejects non-null rate.
	badRate := report
	badRate.Cohorts = append([]ComponentCohortV1(nil), report.Cohorts...)
	badRate.Cohorts[0].Status = ComponentCohortStatusInsufficientEvidence
	badRate.Cohorts[0].Classification = ComponentCohortClassInsufficientEvidence
	badRate.Cohorts[0].Reasons = []string{"below minimum denominator"}
	if err := badRate.Validate(); err == nil {
		t.Fatal("expected error when insufficient_evidence sets non-null rate")
	}

	// Verify NaN rejected.
	nanRate := math.NaN()
	badNaN := report
	badNaN.Cohorts = append([]ComponentCohortV1(nil), report.Cohorts...)
	badNaN.Cohorts[0].CurrentFailureRatePercent = &nanRate
	if err := badNaN.Validate(); err == nil {
		t.Fatal("expected error for NaN failure rate")
	}
}
