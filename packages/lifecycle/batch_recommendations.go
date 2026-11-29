package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	batchUncertaintyProvisionalPolicy = "policy thresholds are provisional and not calibrated to a fleet"
	batchUncertaintyDescriptiveRates  = "failure rates are descriptive; confidence intervals are not available"
	batchUncertaintyNoBaseline        = "no baseline window was supplied; replacement recurrence was not assessed"
	batchUncertaintyBaselineRate      = "baseline denominator is insufficient for a rate comparison"
	batchUncertaintyRecurrence        = "shared failures did not meet the recurrence threshold in both windows"
	batchUncertaintyRateDeclined      = "current failure rate is below baseline; replacement was not recommended"
	batchUncertaintySampling          = "per-device sample coverage is below two thirds of UTC days in the window"
	batchUncertaintyBaselineSampling  = "baseline per-device sample coverage is below two thirds of UTC days in the window"
)

// ComponentBatchSamplingCoverage contains the per-device UTC sample-day
// coverage summaries needed to distinguish quiet devices from unobserved ones.
type ComponentBatchSamplingCoverage struct {
	Current  contracts.ComponentBatchWindowSamplingCoverageV1
	Baseline *contracts.ComponentBatchWindowSamplingCoverageV1
}

// BuildComponentBatchSamplingCoverage maps durable inventory and sample-day
// inputs to the exact cohorts in a validated report. Device identifiers stay
// internal and are not copied into the output contract.
func BuildComponentBatchSamplingCoverage(report contracts.ComponentCohortsV1, request contracts.ComponentCohortsRequestV1, currentDevices, baselineDevices []ComponentCohortDeviceInput) (map[string]ComponentBatchSamplingCoverage, error) {
	if err := report.Validate(); err != nil {
		return nil, fmt.Errorf("invalid component cohort report: %w", err)
	}
	if err := request.Validate(); err != nil {
		return nil, fmt.Errorf("invalid component cohort request: %w", err)
	}
	if !request.WindowStart.Equal(report.WindowStart) || !request.WindowEnd.Equal(report.WindowEnd) || request.EffectiveGroupBy() != report.GroupBy {
		return nil, errors.New("sampling request windows or grouping do not match the cohort report")
	}
	if (request.BaselineWindowStart == nil) != (report.BaselineWindowStart == nil) ||
		request.BaselineWindowStart != nil && (!request.BaselineWindowStart.Equal(*report.BaselineWindowStart) || !request.BaselineWindowEnd.Equal(*report.BaselineWindowEnd)) {
		return nil, errors.New("sampling baseline does not match the cohort report")
	}
	for _, cohort := range report.Cohorts {
		if request.ComponentType != "" && cohort.ComponentType != request.ComponentType ||
			cohort.GroupBy == contracts.ComponentCohortGroupByGroupAndComponent && request.GroupID != "" && cohort.GroupID != request.GroupID ||
			cohort.GroupBy == contracts.ComponentCohortGroupBySegmentAndComponent && request.NetworkSegmentID != "" && cohort.NetworkSegmentID != request.NetworkSegmentID {
			return nil, fmt.Errorf("cohort %q does not match the request filters", cohort.CohortID)
		}
	}
	if err := validateSamplingDevices(currentDevices); err != nil {
		return nil, fmt.Errorf("current sampling devices: %w", err)
	}
	if err := validateSamplingDevices(baselineDevices); err != nil {
		return nil, fmt.Errorf("baseline sampling devices: %w", err)
	}

	coverage := make(map[string]ComponentBatchSamplingCoverage, len(report.Cohorts))
	for _, cohort := range report.Cohorts {
		current := sampleCoverageForCohort(currentDevices, request, cohort, request.WindowStart, request.WindowEnd)
		if current.Devices != cohort.InventoriedDevices {
			return nil, fmt.Errorf("cohort %q sampling denominator %d does not match inventoried denominator %d", cohort.CohortID, current.Devices, cohort.InventoriedDevices)
		}
		item := ComponentBatchSamplingCoverage{Current: current}
		if request.BaselineWindowStart != nil {
			baseline := sampleCoverageForCohort(baselineDevices, request, cohort, *request.BaselineWindowStart, *request.BaselineWindowEnd)
			if cohort.BaselineInventoriedDevices == nil || baseline.Devices != *cohort.BaselineInventoriedDevices {
				return nil, fmt.Errorf("cohort %q baseline sampling denominator does not match inventoried denominator", cohort.CohortID)
			}
			item.Baseline = &baseline
		}
		coverage[cohort.CohortID] = item
	}
	return coverage, nil
}

func sampleCoverageForCohort(devices []ComponentCohortDeviceInput, request contracts.ComponentCohortsRequestV1, cohort contracts.ComponentCohortV1, start, end time.Time) contracts.ComponentBatchWindowSamplingCoverageV1 {
	windowDays := utcCalendarDays(start, end)
	minimum := (windowDays*contracts.ComponentBatchRecommendationMinSampledDaysNumerator + contracts.ComponentBatchRecommendationMinSampledDaysDenominator - 1) / contracts.ComponentBatchRecommendationMinSampledDaysDenominator
	coverage := contracts.ComponentBatchWindowSamplingCoverageV1{WindowDays: windowDays}
	firstDay := start.UTC().Format("2006-01-02")
	lastDay := end.UTC().Add(-time.Nanosecond).Format("2006-01-02")
	requested := make(map[string]struct{}, len(request.DeviceIDs))
	for _, deviceID := range request.DeviceIDs {
		requested[deviceID] = struct{}{}
	}
	minSampled, maxSampled := windowDays, 0
	for _, device := range devices {
		if len(requested) > 0 {
			if _, ok := requested[device.DeviceID]; !ok {
				continue
			}
		}
		resolved := resolveDeviceInventory(device, request, request.EffectiveGroupBy())
		if !resolved.eligible || !deviceHasCohortComponent(resolved, cohort) {
			continue
		}
		sampledDays := make(map[string]struct{}, len(device.SampleDays))
		for _, day := range device.SampleDays {
			if day.IsZero() {
				continue
			}
			dayKey := day.UTC().Format("2006-01-02")
			if dayKey >= firstDay && dayKey <= lastDay {
				sampledDays[dayKey] = struct{}{}
			}
		}
		count := len(sampledDays)
		coverage.Devices++
		if count < minSampled {
			minSampled = count
		}
		if count > maxSampled {
			maxSampled = count
		}
		if count < minimum {
			coverage.InsufficientlySampledDevices++
		}
	}
	if coverage.Devices > 0 {
		coverage.MinimumSampledDaysPerDevice = minSampled
		coverage.MaximumSampledDaysPerDevice = maxSampled
	}
	return coverage
}

func deviceHasCohortComponent(device *resolvedWindowDevice, cohort contracts.ComponentCohortV1) bool {
	if cohort.GroupBy == contracts.ComponentCohortGroupByGroupAndComponent && device.groupID != cohort.GroupID {
		return false
	}
	if cohort.GroupBy == contracts.ComponentCohortGroupBySegmentAndComponent && device.segmentID != cohort.NetworkSegmentID {
		return false
	}
	for _, component := range device.input.Inventory.Components {
		if component.Type == cohort.ComponentType && component.Model == cohort.ComponentModel {
			return true
		}
	}
	return false
}

func utcCalendarDays(start, end time.Time) int {
	first := start.UTC().Truncate(24 * time.Hour)
	last := end.UTC().Add(-time.Nanosecond).Truncate(24 * time.Hour)
	return int(last.Sub(first)/(24*time.Hour)) + 1
}

func validateSamplingDevices(devices []ComponentCohortDeviceInput) error {
	seen := make(map[string]struct{}, len(devices))
	for _, device := range devices {
		if device.DeviceID == "" {
			return errors.New("device input missing device_id")
		}
		if _, duplicate := seen[device.DeviceID]; duplicate {
			return fmt.Errorf("duplicate device input %q", device.DeviceID)
		}
		seen[device.DeviceID] = struct{}{}
	}
	return nil
}

// RecommendComponentBatches applies the documented component and recurrence
// thresholds to an already validated, server-derived cohort report. It performs
// no writes and cannot start diagnostics, remediation, or package deployment.
func RecommendComponentBatches(report contracts.ComponentCohortsV1, coverage map[string]ComponentBatchSamplingCoverage) (contracts.ComponentBatchRecommendationsV1, error) {
	if err := report.Validate(); err != nil {
		return contracts.ComponentBatchRecommendationsV1{}, fmt.Errorf("invalid component cohort report: %w", err)
	}
	if err := validateCohortEvidence(report); err != nil {
		return contracts.ComponentBatchRecommendationsV1{}, err
	}

	out := contracts.ComponentBatchRecommendationsV1{
		SchemaVersion:                contracts.ComponentBatchRecommendationsSchemaV1,
		GeneratedAt:                  report.GeneratedAt,
		PolicyVersion:                contracts.ComponentBatchRecommendationsPolicyV1,
		Status:                       contracts.ComponentBatchRecommendationStatusInsufficientEvidence,
		BaselineWindowStart:          report.BaselineWindowStart,
		BaselineWindowEnd:            report.BaselineWindowEnd,
		WindowStart:                  report.WindowStart,
		WindowEnd:                    report.WindowEnd,
		MinCohortDevices:             report.MinCohortDevices,
		MinSharedAffectedDevices:     report.MinSharedAffectedDevices,
		MinFailureDaysForReplacement: contracts.ComponentBatchRecommendationMinReplacementFailureDays,
		MinSampledDaysNumerator:      contracts.ComponentBatchRecommendationMinSampledDaysNumerator,
		MinSampledDaysDenominator:    contracts.ComponentBatchRecommendationMinSampledDaysDenominator,
		Recommendations:              make([]contracts.ComponentBatchRecommendationV1, 0, len(report.Cohorts)),
		Reasons:                      append([]string(nil), report.Reasons...),
	}
	if len(report.Cohorts) == 0 && len(out.Reasons) == 0 {
		out.Reasons = []string{"no component cohorts were eligible for a batch assessment"}
	}

	for _, cohort := range report.Cohorts {
		cohortCoverage, ok := coverage[cohort.CohortID]
		if !ok {
			return contracts.ComponentBatchRecommendationsV1{}, fmt.Errorf("component cohort %q is missing sampling coverage", cohort.CohortID)
		}
		recommendation := recommendComponentBatch(report, cohort, cohortCoverage)
		out.Recommendations = append(out.Recommendations, recommendation)
		if recommendation.Status == contracts.ComponentBatchRecommendationStatusComplete {
			out.Status = contracts.ComponentBatchRecommendationStatusComplete
		}
	}
	if err := out.Validate(); err != nil {
		return contracts.ComponentBatchRecommendationsV1{}, fmt.Errorf("component batch recommendation failed validation: %w", err)
	}
	return out, nil
}

func recommendComponentBatch(report contracts.ComponentCohortsV1, cohort contracts.ComponentCohortV1, coverage ComponentBatchSamplingCoverage) contracts.ComponentBatchRecommendationV1 {
	recommendation := contracts.ComponentBatchRecommendationV1{
		BatchID:                    componentBatchID(cohort.CohortID, report),
		CohortID:                   componentRecommendationCohortID(cohort.CohortID),
		ComponentType:              cohort.ComponentType,
		ComponentModel:             cohort.ComponentModel,
		GroupID:                    cohort.GroupID,
		NetworkSegmentID:           cohort.NetworkSegmentID,
		Status:                     contracts.ComponentBatchRecommendationStatusComplete,
		Action:                     contracts.ComponentBatchRecommendationActionNoAction,
		AffectedDeviceCount:        cohort.CurrentAffectedDevices,
		CurrentFailureRatePercent:  cohort.CurrentFailureRatePercent,
		BaselineFailureRatePercent: cohort.BaselineFailureRatePercent,
		ChangePercentagePoints:     cohort.ChangePercentagePoints,
		CurrentSamplingCoverage:    coverage.Current,
		Evidence:                   make([]contracts.ComponentBatchEvidenceReferenceV1, 0, len(cohort.Evidence)),
		Rationale:                  make([]string, 0, 2),
		Uncertainty:                []string{batchUncertaintyProvisionalPolicy, batchUncertaintyDescriptiveRates},
	}
	if coverage.Baseline != nil {
		recommendation.BaselineSamplingCoverage = coverage.Baseline
	}
	if report.BaselineWindowStart == nil {
		recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintyNoBaseline)
	} else if cohort.BaselineFailureRatePercent == nil {
		recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintyBaselineRate)
	}

	currentDays, baselineDays := make(map[string]struct{}), make(map[string]struct{})
	for _, evidence := range cohort.Evidence {
		ref := contracts.ComponentBatchEvidenceReferenceV1{
			EvidenceID: evidence.EvidenceID, Window: evidence.Window, ObservedAt: evidence.ObservedAt,
			EvidenceSHA256: evidence.EvidenceSHA256, ManifestID: evidence.ManifestID,
			AssignmentID: evidence.AssignmentID, PredictionID: evidence.PredictionID,
		}
		recommendation.Evidence = append(recommendation.Evidence, ref)
		day := evidence.ObservedAt.UTC().Format("2006-01-02")
		if evidence.Window == contracts.ComponentCohortWindowCurrent {
			currentDays[day] = struct{}{}
		} else {
			baselineDays[day] = struct{}{}
		}
	}
	recommendation.CurrentFailureDays = len(currentDays)
	recommendation.BaselineFailureDays = len(baselineDays)
	sort.Slice(recommendation.Evidence, func(i, j int) bool {
		a, b := recommendation.Evidence[i], recommendation.Evidence[j]
		if a.Window != b.Window {
			return a.Window < b.Window
		}
		if !a.ObservedAt.Equal(b.ObservedAt) {
			return a.ObservedAt.Before(b.ObservedAt)
		}
		return a.EvidenceID < b.EvidenceID
	})

	switch {
	case cohort.Status == contracts.ComponentCohortStatusInsufficientEvidence || cohort.Classification == contracts.ComponentCohortClassIsolatedIncident || cohort.Classification == contracts.ComponentCohortClassInsufficientEvidence:
		recommendation.Status = contracts.ComponentBatchRecommendationStatusInsufficientEvidence
		recommendation.Action = contracts.ComponentBatchRecommendationActionInsufficientEvidence
		recommendation.Rationale = append(recommendation.Rationale, "cohort does not meet the minimum evidence threshold for a fleet recommendation")
	case cohort.Classification == contracts.ComponentCohortClassNoFailures || cohort.Classification == contracts.ComponentCohortClassBaselineOnly:
		if !samplingSufficient(coverage.Current, report.MinCohortDevices) {
			recommendation.Status = contracts.ComponentBatchRecommendationStatusInsufficientEvidence
			recommendation.Action = contracts.ComponentBatchRecommendationActionInsufficientEvidence
			recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintySampling)
			recommendation.Rationale = append(recommendation.Rationale, "current sample coverage is insufficient to interpret the absence of failures")
		} else {
			recommendation.AffectedDeviceCount = 0
			recommendation.Rationale = append(recommendation.Rationale, "no current shared component failure supports batch work")
		}
	case cohort.Classification == contracts.ComponentCohortClassSharedFailure:
		if !samplingSufficient(coverage.Current, report.MinCohortDevices) {
			recommendation.Status = contracts.ComponentBatchRecommendationStatusInsufficientEvidence
			recommendation.Action = contracts.ComponentBatchRecommendationActionInsufficientEvidence
			recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintySampling)
			recommendation.Rationale = append(recommendation.Rationale, "current sample coverage is insufficient for a batch maintenance decision")
			break
		}
		recommendation.Action = contracts.ComponentBatchRecommendationActionMaintenance
		recommendation.Rationale = append(recommendation.Rationale, "current failures meet the shared-component threshold; recommend operator-reviewed maintenance")
		if replacementSupported(report, cohort, len(currentDays), len(baselineDays), coverage) {
			recommendation.Action = contracts.ComponentBatchRecommendationActionReplacement
			recommendation.Rationale = append(recommendation.Rationale, "shared failures recur in both windows and the current failure rate has not decreased; recommend operator-reviewed replacement")
		} else if report.BaselineWindowStart != nil {
			if cohort.BaselineAffectedDevices == nil || *cohort.BaselineAffectedDevices < report.MinSharedAffectedDevices ||
				len(currentDays) < contracts.ComponentBatchRecommendationMinReplacementFailureDays || len(baselineDays) < contracts.ComponentBatchRecommendationMinReplacementFailureDays {
				recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintyRecurrence)
			}
			if cohort.CurrentFailureRatePercent != nil && cohort.BaselineFailureRatePercent != nil &&
				*cohort.CurrentFailureRatePercent < *cohort.BaselineFailureRatePercent {
				recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintyRateDeclined)
			}
			if coverage.Baseline == nil || !samplingSufficient(*coverage.Baseline, report.MinCohortDevices) {
				recommendation.Uncertainty = append(recommendation.Uncertainty, batchUncertaintyBaselineSampling)
			}
		}
	default:
		recommendation.Status = contracts.ComponentBatchRecommendationStatusInsufficientEvidence
		recommendation.Action = contracts.ComponentBatchRecommendationActionInsufficientEvidence
		recommendation.Rationale = append(recommendation.Rationale, "cohort classification does not support a batch action")
	}
	return recommendation
}

func samplingSufficient(coverage contracts.ComponentBatchWindowSamplingCoverageV1, minDevices int) bool {
	return coverage.Devices >= minDevices && coverage.InsufficientlySampledDevices == 0
}

func replacementSupported(report contracts.ComponentCohortsV1, cohort contracts.ComponentCohortV1, currentDays, baselineDays int, coverage ComponentBatchSamplingCoverage) bool {
	return report.BaselineWindowStart != nil && cohort.BaselineAffectedDevices != nil &&
		*cohort.BaselineAffectedDevices >= report.MinSharedAffectedDevices &&
		cohort.BaselineFailureRatePercent != nil && cohort.CurrentFailureRatePercent != nil &&
		*cohort.CurrentFailureRatePercent >= *cohort.BaselineFailureRatePercent &&
		currentDays >= contracts.ComponentBatchRecommendationMinReplacementFailureDays &&
		baselineDays >= contracts.ComponentBatchRecommendationMinReplacementFailureDays &&
		samplingSufficient(coverage.Current, report.MinCohortDevices) && coverage.Baseline != nil && samplingSufficient(*coverage.Baseline, report.MinCohortDevices)
}

func componentBatchID(cohortID string, report contracts.ComponentCohortsV1) string {
	baselineStart, baselineEnd := "", ""
	if report.BaselineWindowStart != nil {
		baselineStart = report.BaselineWindowStart.UTC().Format(time.RFC3339Nano)
		baselineEnd = report.BaselineWindowEnd.UTC().Format(time.RFC3339Nano)
	}
	canonical := strings.Join([]string{
		cohortID,
		baselineStart,
		baselineEnd,
		report.WindowStart.UTC().Format(time.RFC3339Nano),
		report.WindowEnd.UTC().Format(time.RFC3339Nano),
	}, "\n")
	digest := sha256.Sum256([]byte(canonical))
	return "batch:" + hex.EncodeToString(digest[:16])
}

func componentRecommendationCohortID(cohortID string) string {
	digest := sha256.Sum256([]byte(cohortID))
	return "cohort:" + hex.EncodeToString(digest[:16])
}

func validateCohortEvidence(report contracts.ComponentCohortsV1) error {
	hasBaseline := report.BaselineWindowStart != nil
	for _, cohort := range report.Cohorts {
		currentDevices := make(map[string]struct{})
		baselineDevices := make(map[string]struct{})
		for _, item := range cohort.Evidence {
			if item.Window == contracts.ComponentCohortWindowCurrent {
				currentDevices[item.DeviceID] = struct{}{}
			} else {
				baselineDevices[item.DeviceID] = struct{}{}
			}
		}
		if len(cohort.Evidence) == 0 && (cohort.CurrentAffectedDevices > 0 || hasBaseline && cohort.BaselineAffectedDevices != nil && *cohort.BaselineAffectedDevices > 0) {
			return errors.New("component cohort counts lack evidence references")
		}
		if len(currentDevices) != cohort.CurrentAffectedDevices {
			return fmt.Errorf("component cohort %q current evidence devices do not match affected device count", cohort.CohortID)
		}
		if hasBaseline && cohort.BaselineAffectedDevices != nil && len(baselineDevices) != *cohort.BaselineAffectedDevices {
			return fmt.Errorf("component cohort %q baseline evidence devices do not match affected device count", cohort.CohortID)
		}
	}
	return nil
}
