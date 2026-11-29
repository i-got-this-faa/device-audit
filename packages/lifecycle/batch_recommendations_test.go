package lifecycle

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestRecommendComponentBatchesUsesCohortAndRecurrenceThresholds(t *testing.T) {
	report := batchCohortReport(t, batchReportOptions{currentDevices: 2, baselineDevices: 2, daysPerWindow: 2})
	got, err := RecommendComponentBatches(report, completeBatchCoverage(report))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != contracts.ComponentBatchRecommendationStatusComplete || len(got.Recommendations) != 1 {
		t.Fatalf("unexpected report status or recommendation count: %+v", got)
	}
	recommendation := got.Recommendations[0]
	if recommendation.Action != contracts.ComponentBatchRecommendationActionReplacement ||
		recommendation.AffectedDeviceCount != 2 || recommendation.CurrentFailureDays != 2 || recommendation.BaselineFailureDays != 2 {
		t.Fatalf("did not apply the replacement recurrence threshold: %+v", recommendation)
	}
	for _, evidence := range recommendation.Evidence {
		if evidence.EvidenceID == "" || evidence.EvidenceSHA256 == "" || (evidence.ManifestID == "" && evidence.AssignmentID == "" && evidence.PredictionID == "") {
			t.Fatalf("recommendation evidence lost its provenance: %+v", evidence)
		}
	}
	first, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RecommendComponentBatches(report, completeBatchCoverage(report))
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(again)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("same cohort report produced different recommendations: %v", err)
	}
	if strings.Contains(string(first), "device_id") || strings.Contains(string(first), "device:1") {
		t.Fatalf("recommendation exposed endpoint identity: %s", first)
	}
}

func TestRecommendComponentBatchesFallsBackToMaintenanceWithoutRecurrence(t *testing.T) {
	report := batchCohortReport(t, batchReportOptions{currentDevices: 2, baselineDevices: 2, daysPerWindow: 1})
	got, err := RecommendComponentBatches(report, completeBatchCoverage(report))
	if err != nil {
		t.Fatal(err)
	}
	if action := got.Recommendations[0].Action; action != contracts.ComponentBatchRecommendationActionMaintenance {
		t.Fatalf("action = %q, want maintenance when recurrence is not established", action)
	}
	if len(got.Recommendations[0].Uncertainty) < 3 {
		t.Fatalf("missing recurrence uncertainty: %+v", got.Recommendations[0].Uncertainty)
	}
}

func TestRecommendComponentBatchesSeparatesIsolatedInsufficientAndNoFailure(t *testing.T) {
	tests := []struct {
		name    string
		options batchReportOptions
		action  string
		status  string
	}{
		{name: "isolated", options: batchReportOptions{currentDevices: 1, baselineDevices: 0}, action: contracts.ComponentBatchRecommendationActionInsufficientEvidence, status: contracts.ComponentBatchRecommendationStatusInsufficientEvidence},
		{name: "insufficient denominator", options: batchReportOptions{currentDevices: 1, baselineDevices: 0, minCohortDevices: 4}, action: contracts.ComponentBatchRecommendationActionInsufficientEvidence, status: contracts.ComponentBatchRecommendationStatusInsufficientEvidence},
		{name: "no failures", options: batchReportOptions{currentDevices: 0, baselineDevices: 0}, action: contracts.ComponentBatchRecommendationActionNoAction, status: contracts.ComponentBatchRecommendationStatusComplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report := batchCohortReport(t, tc.options)
			got, err := RecommendComponentBatches(report, completeBatchCoverage(report))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Recommendations) != 1 || got.Recommendations[0].Action != tc.action || got.Recommendations[0].Status != tc.status {
				t.Fatalf("unexpected outcome: %+v", got)
			}
		})
	}
}

func TestRecommendComponentBatchesRequiresAdequateWindowCoverage(t *testing.T) {
	report := batchCohortReport(t, batchReportOptions{currentDevices: 2, baselineDevices: 2, daysPerWindow: 2})
	coverage := completeBatchCoverage(report)
	item := coverage[report.Cohorts[0].CohortID]
	item.Current.MinimumSampledDaysPerDevice = 3
	item.Current.InsufficientlySampledDevices = 1
	coverage[report.Cohorts[0].CohortID] = item
	got, err := RecommendComponentBatches(report, coverage)
	if err != nil {
		t.Fatal(err)
	}
	recommendation := got.Recommendations[0]
	if recommendation.Status != contracts.ComponentBatchRecommendationStatusInsufficientEvidence || recommendation.Action != contracts.ComponentBatchRecommendationActionInsufficientEvidence {
		t.Fatalf("under-sampled cohort produced a recommendation: %+v", recommendation)
	}

	noFailures := batchCohortReport(t, batchReportOptions{currentDevices: 0, baselineDevices: 0})
	coverage = completeBatchCoverage(noFailures)
	item = coverage[noFailures.Cohorts[0].CohortID]
	item.Current.MinimumSampledDaysPerDevice = 0
	item.Current.InsufficientlySampledDevices = item.Current.Devices
	coverage[noFailures.Cohorts[0].CohortID] = item
	got, err = RecommendComponentBatches(noFailures, coverage)
	if err != nil {
		t.Fatal(err)
	}
	if recommendation := got.Recommendations[0]; recommendation.Action != contracts.ComponentBatchRecommendationActionInsufficientEvidence {
		t.Fatalf("under-sampled quiet cohort produced %q", recommendation.Action)
	}
}

func TestBuildComponentBatchSamplingCoverageUsesUTCWindowDaysAndCohortInventory(t *testing.T) {
	report := batchCohortReport(t, batchReportOptions{currentDevices: 2, baselineDevices: 2})
	cohort := report.Cohorts[0]
	request := contracts.ComponentCohortsRequestV1{
		Schema:              contracts.ComponentCohortsRequestSchemaV1,
		BaselineWindowStart: report.BaselineWindowStart,
		BaselineWindowEnd:   report.BaselineWindowEnd,
		WindowStart:         report.WindowStart,
		WindowEnd:           report.WindowEnd,
		GroupBy:             report.GroupBy,
	}
	current := samplingDevices(cohort, cohort.InventoriedDevices, report.WindowStart, 4)
	baseline := samplingDevices(cohort, *cohort.BaselineInventoriedDevices, *report.BaselineWindowStart, 4)
	got, err := BuildComponentBatchSamplingCoverage(report, request, current, baseline)
	if err != nil {
		t.Fatal(err)
	}
	coverage := got[cohort.CohortID]
	if coverage.Current.WindowDays != 5 || coverage.Current.MinimumSampledDaysPerDevice != 4 || coverage.Current.InsufficientlySampledDevices != 0 {
		t.Fatalf("incorrect current coverage: %+v", coverage.Current)
	}
	if coverage.Baseline == nil || coverage.Baseline.WindowDays != 5 || coverage.Baseline.InsufficientlySampledDevices != 0 {
		t.Fatalf("incorrect baseline coverage: %+v", coverage.Baseline)
	}

	current[0].SampleDays = current[0].SampleDays[:3]
	got, err = BuildComponentBatchSamplingCoverage(report, request, current, baseline)
	if err != nil {
		t.Fatal(err)
	}
	if got[cohort.CohortID].Current.InsufficientlySampledDevices != 1 {
		t.Fatalf("under-sampled device was not counted: %+v", got[cohort.CohortID].Current)
	}
	if _, err := BuildComponentBatchSamplingCoverage(report, request, current[:len(current)-1], baseline); err == nil {
		t.Fatal("accepted sampling denominator that differs from cohort inventory")
	}
}

func TestRecommendComponentBatchesRequiresEvidenceForReportedCounts(t *testing.T) {
	report := batchCohortReport(t, batchReportOptions{currentDevices: 2})
	report.Cohorts[0].Evidence = nil
	if _, err := RecommendComponentBatches(report, completeBatchCoverage(report)); err == nil {
		t.Fatal("accepted shared failure counts without evidence references")
	}
}

type batchReportOptions struct {
	currentDevices   int
	baselineDevices  int
	daysPerWindow    int
	minCohortDevices int
}

func batchCohortReport(t *testing.T, options batchReportOptions) contracts.ComponentCohortsV1 {
	t.Helper()
	if options.daysPerWindow == 0 {
		options.daysPerWindow = 2
	}
	if options.minCohortDevices == 0 {
		options.minCohortDevices = contracts.DefaultMinCohortDevices
	}
	baselineStart := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	baselineEnd := baselineStart.AddDate(0, 0, 5)
	windowStart := baselineEnd
	windowEnd := windowStart.AddDate(0, 0, 5)
	request := contracts.ComponentCohortsRequestV1{
		Schema:      contracts.ComponentCohortsRequestSchemaV1,
		WindowStart: windowStart, WindowEnd: windowEnd,
		GroupBy: contracts.ComponentCohortGroupByComponent,
	}
	if options.baselineDevices > 0 || options.baselineDevices == 0 && options.currentDevices > 0 {
		request.BaselineWindowStart = &baselineStart
		request.BaselineWindowEnd = &baselineEnd
	}
	if options.minCohortDevices != contracts.DefaultMinCohortDevices {
		min := options.minCohortDevices
		request.MinCohortDevices = &min
	}
	devices := make([]ComponentCohortDeviceInput, 0, 3)
	for i := 1; i <= 3; i++ {
		devices = append(devices, ComponentCohortDeviceInput{
			DeviceID: "device:" + string(rune('0'+i)), HasInventory: true,
			ObservedAt:        baselineStart,
			Inventory:         contracts.InventoryV2{Components: []contracts.ComponentV2{{ID: "component:disk", Type: "storage", Model: "PM9A3"}}},
			InventoryRevision: 1,
		})
	}
	observations := make([]ComponentFailureObservation, 0, (options.currentDevices+options.baselineDevices)*options.daysPerWindow)
	appendFailures := func(count int, window string, start time.Time) {
		for device := 1; device <= count; device++ {
			for day := 0; day < options.daysPerWindow; day++ {
				observations = append(observations, ComponentFailureObservation{
					DeviceID: "device:" + string(rune('0'+device)), Window: window, ObservedAt: start.AddDate(0, 0, day+1),
					SourceKind: contracts.ComponentFailureSourceDiagnostic, SourceReference: "assignment:fixture",
					EvidenceSHA256: strings.Repeat(string(rune('a'+device+day)), 64), ComponentID: "component:disk",
					ComponentType: "storage", AssignmentID: "assignment:fixture",
				})
			}
		}
	}
	appendFailures(options.baselineDevices, contracts.ComponentCohortWindowBaseline, baselineStart)
	appendFailures(options.currentDevices, contracts.ComponentCohortWindowCurrent, windowStart)
	generatedAt := windowEnd.Add(time.Hour)
	if request.BaselineWindowStart == nil {
		observations = observations[len(observations)-options.currentDevices*options.daysPerWindow:]
	}
	report, err := AggregateComponentCohorts(ComponentCohortInput{
		Request: request, GeneratedAt: generatedAt, Devices: devices, BaselineDevices: devices, Observations: observations,
	})
	if err != nil {
		t.Fatalf("AggregateComponentCohorts: %v", err)
	}
	return report
}

func completeBatchCoverage(report contracts.ComponentCohortsV1) map[string]ComponentBatchSamplingCoverage {
	coverage := make(map[string]ComponentBatchSamplingCoverage, len(report.Cohorts))
	for _, cohort := range report.Cohorts {
		currentDays := utcCalendarDays(report.WindowStart, report.WindowEnd)
		item := ComponentBatchSamplingCoverage{Current: contracts.ComponentBatchWindowSamplingCoverageV1{
			WindowDays: currentDays, Devices: cohort.InventoriedDevices,
			MinimumSampledDaysPerDevice: currentDays, MaximumSampledDaysPerDevice: currentDays,
		}}
		if report.BaselineWindowStart != nil {
			baselineDays := utcCalendarDays(*report.BaselineWindowStart, *report.BaselineWindowEnd)
			item.Baseline = &contracts.ComponentBatchWindowSamplingCoverageV1{
				WindowDays: baselineDays, Devices: *cohort.BaselineInventoriedDevices,
				MinimumSampledDaysPerDevice: baselineDays, MaximumSampledDaysPerDevice: baselineDays,
			}
		}
		coverage[cohort.CohortID] = item
	}
	return coverage
}

func samplingDevices(cohort contracts.ComponentCohortV1, count int, windowStart time.Time, sampleCount int) []ComponentCohortDeviceInput {
	devices := make([]ComponentCohortDeviceInput, count)
	for i := range devices {
		sampleDays := make([]time.Time, sampleCount)
		for day := range sampleDays {
			sampleDays[day] = windowStart.UTC().AddDate(0, 0, day)
		}
		devices[i] = ComponentCohortDeviceInput{
			DeviceID:     "coverage-device-" + strconv.Itoa(i),
			HasInventory: true,
			Inventory: contracts.InventoryV2{GroupID: cohort.GroupID, NetworkSegmentID: cohort.NetworkSegmentID,
				Components: []contracts.ComponentV2{{ID: "component:fixture", Type: cohort.ComponentType, Model: cohort.ComponentModel}}},
			SampleDays: sampleDays,
		}
	}
	return devices
}
