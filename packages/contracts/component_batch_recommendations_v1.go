package contracts

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ComponentBatchRecommendationsSchemaV1 = "device-audit.component-batch-recommendations.v1"
	ComponentBatchRecommendationsPolicyV1 = "component-batch-recommendations.v1"

	ComponentBatchRecommendationStatusComplete             = "complete"
	ComponentBatchRecommendationStatusInsufficientEvidence = "insufficient_evidence"

	ComponentBatchRecommendationActionMaintenance          = "maintenance"
	ComponentBatchRecommendationActionReplacement          = "replacement"
	ComponentBatchRecommendationActionNoAction             = "no_action"
	ComponentBatchRecommendationActionInsufficientEvidence = "insufficient_evidence"

	ComponentBatchRecommendationMinReplacementFailureDays = 2
	ComponentBatchRecommendationMinSampledDaysNumerator   = 2
	ComponentBatchRecommendationMinSampledDaysDenominator = 3
)

// ComponentBatchRecommendationsV1 reports read-only, evidence-linked batch
// maintenance recommendations derived from a validated component-cohort report.
type ComponentBatchRecommendationsV1 struct {
	SchemaVersion                string                           `json:"schema_version"`
	GeneratedAt                  time.Time                        `json:"generated_at"`
	PolicyVersion                string                           `json:"policy_version"`
	Status                       string                           `json:"status"`
	BaselineWindowStart          *time.Time                       `json:"baseline_window_start"`
	BaselineWindowEnd            *time.Time                       `json:"baseline_window_end"`
	WindowStart                  time.Time                        `json:"window_start"`
	WindowEnd                    time.Time                        `json:"window_end"`
	MinCohortDevices             int                              `json:"min_cohort_devices"`
	MinSharedAffectedDevices     int                              `json:"min_shared_affected_devices"`
	MinFailureDaysForReplacement int                              `json:"min_failure_days_for_replacement"`
	MinSampledDaysNumerator      int                              `json:"min_sampled_days_numerator"`
	MinSampledDaysDenominator    int                              `json:"min_sampled_days_denominator"`
	Recommendations              []ComponentBatchRecommendationV1 `json:"recommendations"`
	Reasons                      []string                         `json:"reasons,omitempty"`
}

// ComponentBatchRecommendationV1 describes one component cohort decision.
// It contains opaque evidence references, never endpoint identifiers.
type ComponentBatchRecommendationV1 struct {
	BatchID                    string                                  `json:"batch_id"`
	CohortID                   string                                  `json:"cohort_id"`
	ComponentType              string                                  `json:"component_type"`
	ComponentModel             string                                  `json:"component_model"`
	GroupID                    string                                  `json:"group_id,omitempty"`
	NetworkSegmentID           string                                  `json:"network_segment_id,omitempty"`
	Status                     string                                  `json:"status"`
	Action                     string                                  `json:"action"`
	AffectedDeviceCount        int                                     `json:"affected_device_count"`
	CurrentFailureRatePercent  *float64                                `json:"current_failure_rate_percent"`
	BaselineFailureRatePercent *float64                                `json:"baseline_failure_rate_percent"`
	ChangePercentagePoints     *float64                                `json:"change_percentage_points"`
	CurrentFailureDays         int                                     `json:"current_failure_days"`
	BaselineFailureDays        int                                     `json:"baseline_failure_days"`
	CurrentSamplingCoverage    ComponentBatchWindowSamplingCoverageV1  `json:"current_sampling_coverage"`
	BaselineSamplingCoverage   *ComponentBatchWindowSamplingCoverageV1 `json:"baseline_sampling_coverage"`
	Evidence                   []ComponentBatchEvidenceReferenceV1     `json:"evidence"`
	Rationale                  []string                                `json:"rationale"`
	Uncertainty                []string                                `json:"uncertainty"`
}

// ComponentBatchWindowSamplingCoverageV1 summarizes per-device sample-day
// coverage for one explicit cohort window.
type ComponentBatchWindowSamplingCoverageV1 struct {
	WindowDays                   int `json:"window_days"`
	Devices                      int `json:"devices"`
	MinimumSampledDaysPerDevice  int `json:"minimum_sampled_days_per_device"`
	MaximumSampledDaysPerDevice  int `json:"maximum_sampled_days_per_device"`
	InsufficientlySampledDevices int `json:"insufficiently_sampled_devices"`
}

// ComponentBatchEvidenceReferenceV1 cites a deduplicated source without
// copying device IDs or raw evidence content into the recommendation.
type ComponentBatchEvidenceReferenceV1 struct {
	EvidenceID     string    `json:"evidence_id"`
	Window         string    `json:"window"`
	ObservedAt     time.Time `json:"observed_at"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
	ManifestID     string    `json:"manifest_id,omitempty"`
	AssignmentID   string    `json:"assignment_id,omitempty"`
	PredictionID   string    `json:"prediction_id,omitempty"`
}

func (r *ComponentBatchRecommendationsV1) UnmarshalJSON(data []byte) error {
	type raw ComponentBatchRecommendationsV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded,
		"schema_version", "generated_at", "policy_version", "status",
		"baseline_window_start", "baseline_window_end", "window_start", "window_end",
		"min_cohort_devices", "min_shared_affected_devices", "min_failure_days_for_replacement",
		"min_sampled_days_numerator", "min_sampled_days_denominator", "recommendations",
	); err != nil {
		return err
	}
	*r = ComponentBatchRecommendationsV1(decoded)
	return nil
}

func (r *ComponentBatchRecommendationV1) UnmarshalJSON(data []byte) error {
	type raw ComponentBatchRecommendationV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded,
		"batch_id", "cohort_id", "component_type", "component_model", "status", "action",
		"affected_device_count", "current_failure_rate_percent", "baseline_failure_rate_percent",
		"change_percentage_points", "current_failure_days", "baseline_failure_days", "current_sampling_coverage",
		"baseline_sampling_coverage", "evidence", "rationale", "uncertainty",
	); err != nil {
		return err
	}
	*r = ComponentBatchRecommendationV1(decoded)
	return nil
}

func (c *ComponentBatchWindowSamplingCoverageV1) UnmarshalJSON(data []byte) error {
	type raw ComponentBatchWindowSamplingCoverageV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded,
		"window_days", "devices", "minimum_sampled_days_per_device",
		"maximum_sampled_days_per_device", "insufficiently_sampled_devices",
	); err != nil {
		return err
	}
	*c = ComponentBatchWindowSamplingCoverageV1(decoded)
	return nil
}

func (e *ComponentBatchEvidenceReferenceV1) UnmarshalJSON(data []byte) error {
	type raw ComponentBatchEvidenceReferenceV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded, "evidence_id", "window", "observed_at", "evidence_sha256"); err != nil {
		return err
	}
	*e = ComponentBatchEvidenceReferenceV1(decoded)
	return nil
}

func (r ComponentBatchRecommendationsV1) Validate() error {
	if r.SchemaVersion != ComponentBatchRecommendationsSchemaV1 || r.PolicyVersion != ComponentBatchRecommendationsPolicyV1 {
		return errors.New("unsupported component batch recommendations schema or policy")
	}
	if r.GeneratedAt.IsZero() || r.WindowStart.IsZero() || !r.WindowStart.Before(r.WindowEnd) || r.GeneratedAt.Before(r.WindowEnd) {
		return errors.New("invalid generated_at or current window")
	}
	hasBaseline := r.BaselineWindowStart != nil || r.BaselineWindowEnd != nil
	if hasBaseline {
		if r.BaselineWindowStart == nil || r.BaselineWindowEnd == nil ||
			!r.BaselineWindowStart.Before(*r.BaselineWindowEnd) || r.BaselineWindowEnd.After(r.WindowStart) {
			return errors.New("baseline window must be complete and end no later than the current window")
		}
	}
	if r.MinCohortDevices < 1 || r.MinSharedAffectedDevices < 2 ||
		r.MinFailureDaysForReplacement != ComponentBatchRecommendationMinReplacementFailureDays ||
		r.MinSampledDaysNumerator != ComponentBatchRecommendationMinSampledDaysNumerator ||
		r.MinSampledDaysDenominator != ComponentBatchRecommendationMinSampledDaysDenominator {
		return errors.New("invalid component batch recommendation thresholds")
	}
	if r.Status != ComponentBatchRecommendationStatusComplete && r.Status != ComponentBatchRecommendationStatusInsufficientEvidence {
		return fmt.Errorf("invalid status %q", r.Status)
	}
	if r.Recommendations == nil {
		return errors.New("recommendations must be an explicit array")
	}
	if len(r.Recommendations) == 0 && (r.Status != ComponentBatchRecommendationStatusInsufficientEvidence || len(r.Reasons) == 0) {
		return errors.New("empty recommendations must explain insufficient evidence")
	}
	seen := make(map[string]struct{}, len(r.Recommendations))
	complete := false
	for i, item := range r.Recommendations {
		if err := item.Validate(r); err != nil {
			return fmt.Errorf("recommendations[%d]: %w", i, err)
		}
		if _, exists := seen[item.BatchID]; exists {
			return fmt.Errorf("recommendations[%d]: duplicate batch_id", i)
		}
		seen[item.BatchID] = struct{}{}
		if item.Status == ComponentBatchRecommendationStatusComplete {
			complete = true
		}
	}
	if complete != (r.Status == ComponentBatchRecommendationStatusComplete) {
		return errors.New("report status must reflect whether any cohort was evaluated completely")
	}
	return nil
}

func (r ComponentBatchRecommendationV1) Validate(report ComponentBatchRecommendationsV1) error {
	if !opaqueIDPattern.MatchString(r.BatchID) || !opaqueIDPattern.MatchString(r.CohortID) {
		return errors.New("batch_id and cohort_id must be valid opaque IDs")
	}
	if !opaqueIDPattern.MatchString(r.ComponentType) || strings.TrimSpace(r.ComponentModel) == "" || len(r.ComponentModel) > 256 || !utf8.ValidString(r.ComponentModel) {
		return errors.New("invalid component type or model")
	}
	if r.GroupID != "" && !opaqueIDPattern.MatchString(r.GroupID) {
		return errors.New("invalid group_id")
	}
	if r.NetworkSegmentID != "" && !opaqueIDPattern.MatchString(r.NetworkSegmentID) {
		return errors.New("invalid network_segment_id")
	}
	if r.Status != ComponentBatchRecommendationStatusComplete && r.Status != ComponentBatchRecommendationStatusInsufficientEvidence {
		return fmt.Errorf("invalid recommendation status %q", r.Status)
	}
	switch r.Action {
	case ComponentBatchRecommendationActionMaintenance,
		ComponentBatchRecommendationActionReplacement,
		ComponentBatchRecommendationActionNoAction,
		ComponentBatchRecommendationActionInsufficientEvidence:
	default:
		return fmt.Errorf("invalid recommendation action %q", r.Action)
	}
	if r.AffectedDeviceCount < 0 || r.CurrentFailureDays < 0 || r.BaselineFailureDays < 0 {
		return errors.New("recommendation counts must be non-negative")
	}
	if err := r.CurrentSamplingCoverage.Validate(); err != nil {
		return fmt.Errorf("current_sampling_coverage: %w", err)
	}
	for name, value := range map[string]*float64{
		"current_failure_rate_percent":  r.CurrentFailureRatePercent,
		"baseline_failure_rate_percent": r.BaselineFailureRatePercent,
	} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 || *value > 100) {
			return fmt.Errorf("%s must be null or between 0 and 100", name)
		}
	}
	if value := r.ChangePercentagePoints; value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < -100 || *value > 100) {
		return errors.New("change_percentage_points must be null or between -100 and 100")
	}
	if !hasBaseline(report) {
		if r.BaselineFailureRatePercent != nil || r.ChangePercentagePoints != nil || r.BaselineFailureDays != 0 || r.BaselineSamplingCoverage != nil {
			return errors.New("baseline metrics must be null or zero when no baseline window was requested")
		}
	} else {
		if r.BaselineSamplingCoverage == nil {
			return errors.New("baseline sampling coverage is required when a baseline window was requested")
		}
		if err := r.BaselineSamplingCoverage.Validate(); err != nil {
			return fmt.Errorf("baseline_sampling_coverage: %w", err)
		}
	}
	if r.Status == ComponentBatchRecommendationStatusInsufficientEvidence {
		if r.Action != ComponentBatchRecommendationActionInsufficientEvidence || len(r.Rationale) == 0 {
			return errors.New("insufficient recommendation must explain its action")
		}
	} else {
		if r.Action == ComponentBatchRecommendationActionInsufficientEvidence || len(r.Rationale) == 0 {
			return errors.New("complete recommendation must have a supported action and rationale")
		}
	}
	if r.Action == ComponentBatchRecommendationActionMaintenance &&
		(r.AffectedDeviceCount < report.MinSharedAffectedDevices || r.CurrentSamplingCoverage.Devices < report.MinCohortDevices || r.CurrentSamplingCoverage.InsufficientlySampledDevices > 0) {
		return errors.New("maintenance requires a sufficiently sampled shared current failure")
	}
	if r.Action == ComponentBatchRecommendationActionReplacement {
		if !hasBaseline(report) || r.AffectedDeviceCount < report.MinSharedAffectedDevices ||
			r.BaselineFailureRatePercent == nil || r.CurrentFailureRatePercent == nil ||
			*r.CurrentFailureRatePercent < *r.BaselineFailureRatePercent ||
			r.CurrentFailureDays < report.MinFailureDaysForReplacement || r.BaselineFailureDays < report.MinFailureDaysForReplacement ||
			r.CurrentSamplingCoverage.Devices < report.MinCohortDevices || r.CurrentSamplingCoverage.InsufficientlySampledDevices > 0 ||
			r.BaselineSamplingCoverage == nil || r.BaselineSamplingCoverage.Devices < report.MinCohortDevices || r.BaselineSamplingCoverage.InsufficientlySampledDevices > 0 {
			return errors.New("replacement requires a non-decreasing shared failure across recurrent baseline and current windows")
		}
	}
	if r.Action == ComponentBatchRecommendationActionNoAction && (r.AffectedDeviceCount != 0 || r.CurrentSamplingCoverage.Devices < report.MinCohortDevices || r.CurrentSamplingCoverage.InsufficientlySampledDevices > 0) {
		return errors.New("no_action requires zero current failures and sufficient sample coverage")
	}
	if len(r.Uncertainty) == 0 {
		return errors.New("uncertainty references are required")
	}
	if r.Evidence == nil {
		return errors.New("evidence must be an explicit array")
	}
	seenEvidence := make(map[string]struct{}, len(r.Evidence))
	for i, item := range r.Evidence {
		if !opaqueIDPattern.MatchString(item.EvidenceID) || !sha256Pattern.MatchString(item.EvidenceSHA256) || item.ObservedAt.IsZero() {
			return fmt.Errorf("evidence[%d]: invalid evidence reference", i)
		}
		if _, exists := seenEvidence[item.EvidenceID]; exists {
			return fmt.Errorf("evidence[%d]: duplicate evidence_id", i)
		}
		seenEvidence[item.EvidenceID] = struct{}{}
		if item.ManifestID != "" && !opaqueIDPattern.MatchString(item.ManifestID) ||
			item.AssignmentID != "" && !opaqueIDPattern.MatchString(item.AssignmentID) ||
			item.PredictionID != "" && !opaqueIDPattern.MatchString(item.PredictionID) {
			return fmt.Errorf("evidence[%d]: invalid provenance ID", i)
		}
		if item.Window == ComponentCohortWindowCurrent {
			if item.ObservedAt.Before(report.WindowStart) || !item.ObservedAt.Before(report.WindowEnd) {
				return fmt.Errorf("evidence[%d]: current evidence is outside the report window", i)
			}
		} else if item.Window == ComponentCohortWindowBaseline && hasBaseline(report) {
			if item.ObservedAt.Before(*report.BaselineWindowStart) || !item.ObservedAt.Before(*report.BaselineWindowEnd) {
				return fmt.Errorf("evidence[%d]: baseline evidence is outside the report window", i)
			}
		} else {
			return fmt.Errorf("evidence[%d]: invalid evidence window", i)
		}
	}
	if got := distinctEvidenceDays(r.Evidence, ComponentCohortWindowCurrent); got != r.CurrentFailureDays {
		return fmt.Errorf("current_failure_days = %d, evidence has %d distinct days", r.CurrentFailureDays, got)
	}
	if hasBaseline(report) {
		if got := distinctEvidenceDays(r.Evidence, ComponentCohortWindowBaseline); got != r.BaselineFailureDays {
			return fmt.Errorf("baseline_failure_days = %d, evidence has %d distinct days", r.BaselineFailureDays, got)
		}
	}
	return nil
}

func (c ComponentBatchWindowSamplingCoverageV1) Validate() error {
	if c.WindowDays < 1 || c.Devices < 0 || c.MinimumSampledDaysPerDevice < 0 ||
		c.MaximumSampledDaysPerDevice < c.MinimumSampledDaysPerDevice || c.MaximumSampledDaysPerDevice > c.WindowDays ||
		c.InsufficientlySampledDevices < 0 || c.InsufficientlySampledDevices > c.Devices {
		return errors.New("invalid per-device sample coverage counts")
	}
	if c.Devices == 0 && (c.MinimumSampledDaysPerDevice != 0 || c.MaximumSampledDaysPerDevice != 0 || c.InsufficientlySampledDevices != 0) {
		return errors.New("empty cohort must have zero sample coverage counts")
	}
	minimumRequired := (c.WindowDays*ComponentBatchRecommendationMinSampledDaysNumerator + ComponentBatchRecommendationMinSampledDaysDenominator - 1) / ComponentBatchRecommendationMinSampledDaysDenominator
	if c.Devices > 0 && (c.MinimumSampledDaysPerDevice < minimumRequired) != (c.InsufficientlySampledDevices > 0) {
		return errors.New("sample coverage summary does not match the two-thirds threshold")
	}
	return nil
}

func hasBaseline(r ComponentBatchRecommendationsV1) bool {
	return r.BaselineWindowStart != nil && r.BaselineWindowEnd != nil
}

func distinctEvidenceDays(evidence []ComponentBatchEvidenceReferenceV1, window string) int {
	days := make(map[string]struct{})
	for _, item := range evidence {
		if item.Window == window {
			days[item.ObservedAt.UTC().Format("2006-01-02")] = struct{}{}
		}
	}
	return len(days)
}
