package contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ComponentCohortsRequestSchemaV1 = "device-audit.component-cohorts-request.v1"
	ComponentCohortsSchemaV1        = "device-audit.component-cohorts.v1"
	ComponentCohortsPolicyV1        = "component-cohorts.v1"

	ComponentCohortGroupByComponent           = "component"
	ComponentCohortGroupByGroupAndComponent   = "group_and_component"
	ComponentCohortGroupBySegmentAndComponent = "segment_and_component"

	ComponentCohortStatusComplete             = "complete"
	ComponentCohortStatusInsufficientEvidence = "insufficient_evidence"

	ComponentCohortClassSharedFailure        = "shared_failure"
	ComponentCohortClassIsolatedIncident     = "isolated_incident"
	ComponentCohortClassBaselineOnly         = "baseline_only"
	ComponentCohortClassNoFailures           = "no_failures"
	ComponentCohortClassInsufficientEvidence = "insufficient_evidence"

	ComponentCohortWindowBaseline = "baseline"
	ComponentCohortWindowCurrent  = "current"

	ComponentFailureSourceDiagnostic    = "diagnostic"
	ComponentFailureSourcePrediction    = "prediction"
	ComponentFailureSourceAuditEvidence = "audit_evidence"

	MissingMetadataReasonNoInventory        = "missing_inventory"
	MissingMetadataReasonMissingComponentID = "missing_component_id"
	MissingMetadataReasonUnmatchedComponent = "unmatched_component"
	MissingMetadataReasonAmbiguousComponent = "ambiguous_component"
	MissingMetadataReasonMissingModel       = "missing_model"
	MissingMetadataReasonMissingGroup       = "missing_group"
	MissingMetadataReasonMissingSegment     = "missing_network_segment"
	MissingMetadataReasonFailedProbe        = "failed_diagnostic_probe"

	MaxComponentCohortWindow  = 180 * 24 * time.Hour
	MaxCohortRequestDeviceIDs = 1000
	DefaultMinCohortDevices   = 2
	MinSharedFailureDevices   = 2
)

// ComponentCohortsRequestV1 specifies explicit time windows, grouping
// dimensions, and filters for cross-device component failure cohort analysis.
type ComponentCohortsRequestV1 struct {
	Schema              string     `json:"schema"`
	BaselineWindowStart *time.Time `json:"baseline_window_start,omitempty"`
	BaselineWindowEnd   *time.Time `json:"baseline_window_end,omitempty"`
	WindowStart         time.Time  `json:"window_start"`
	WindowEnd           time.Time  `json:"window_end"`
	GroupBy             string     `json:"group_by,omitempty"`
	GroupID             string     `json:"group_id,omitempty"`
	NetworkSegmentID    string     `json:"network_segment_id,omitempty"`
	ComponentType       string     `json:"component_type,omitempty"`
	DeviceIDs           []string   `json:"device_ids,omitempty"`
	MinCohortDevices    *int       `json:"min_cohort_devices,omitempty"`
}

func decodeStrictCohortObject(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func decodeCohortObjectWithRequiredKeys(data []byte, target any, required ...string) error {
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawFields); err != nil {
		return err
	}
	for _, key := range required {
		if _, ok := rawFields[key]; !ok {
			return fmt.Errorf("missing required JSON field %q", key)
		}
	}
	return decodeStrictCohortObject(data, target)
}

// UnmarshalJSON enforces strict field matching for cohort requests.
func (r *ComponentCohortsRequestV1) UnmarshalJSON(data []byte) error {
	type raw ComponentCohortsRequestV1
	var decoded raw
	if err := decodeStrictCohortObject(data, &decoded); err != nil {
		return err
	}
	*r = ComponentCohortsRequestV1(decoded)
	return nil
}

// EffectiveGroupBy returns the explicit grouping dimension or the default.
func (r ComponentCohortsRequestV1) EffectiveGroupBy() string {
	if r.GroupBy == "" {
		return ComponentCohortGroupByComponent
	}
	return r.GroupBy
}

// EffectiveMinCohortDevices returns the minimum cohort denominator or default.
func (r ComponentCohortsRequestV1) EffectiveMinCohortDevices() int {
	if r.MinCohortDevices == nil {
		return DefaultMinCohortDevices
	}
	return *r.MinCohortDevices
}

// Validate checks explicit windows, filter identifiers, and grouping bounds.
func (r ComponentCohortsRequestV1) Validate() error {
	if r.Schema != ComponentCohortsRequestSchemaV1 {
		return fmt.Errorf("schema must be %q", ComponentCohortsRequestSchemaV1)
	}
	if r.WindowStart.IsZero() || r.WindowEnd.IsZero() {
		return errors.New("window_start and window_end are required")
	}
	if !r.WindowEnd.After(r.WindowStart) {
		return errors.New("window_end must be after window_start")
	}
	if r.WindowEnd.Sub(r.WindowStart) > MaxComponentCohortWindow {
		return fmt.Errorf("window exceeds max %d days", int(MaxComponentCohortWindow/(24*time.Hour)))
	}
	if (r.BaselineWindowStart == nil) != (r.BaselineWindowEnd == nil) {
		return errors.New("baseline_window_start and baseline_window_end must both be set or both omitted")
	}
	if r.BaselineWindowStart != nil {
		if r.BaselineWindowStart.IsZero() || r.BaselineWindowEnd.IsZero() {
			return errors.New("baseline_window_start and baseline_window_end must be non-zero")
		}
		if !r.BaselineWindowEnd.After(*r.BaselineWindowStart) {
			return errors.New("baseline_window_end must be after baseline_window_start")
		}
		if r.BaselineWindowEnd.After(r.WindowStart) {
			return errors.New("baseline window must end at or before window_start")
		}
		if r.BaselineWindowEnd.Sub(*r.BaselineWindowStart) > MaxComponentCohortWindow {
			return fmt.Errorf("baseline window exceeds max %d days", int(MaxComponentCohortWindow/(24*time.Hour)))
		}
	}
	switch r.EffectiveGroupBy() {
	case ComponentCohortGroupByComponent,
		ComponentCohortGroupByGroupAndComponent,
		ComponentCohortGroupBySegmentAndComponent:
	default:
		return fmt.Errorf("unsupported group_by %q", r.GroupBy)
	}
	if r.GroupID != "" && !opaqueIDPattern.MatchString(r.GroupID) {
		return fmt.Errorf("invalid group_id %q", r.GroupID)
	}
	if r.NetworkSegmentID != "" && !opaqueIDPattern.MatchString(r.NetworkSegmentID) {
		return fmt.Errorf("invalid network_segment_id %q", r.NetworkSegmentID)
	}
	if r.ComponentType != "" && !opaqueIDPattern.MatchString(r.ComponentType) {
		return fmt.Errorf("invalid component_type %q", r.ComponentType)
	}
	if len(r.DeviceIDs) > MaxCohortRequestDeviceIDs {
		return fmt.Errorf("device_ids exceeds max %d entries", MaxCohortRequestDeviceIDs)
	}
	seenDevices := make(map[string]struct{}, len(r.DeviceIDs))
	for _, id := range r.DeviceIDs {
		if !opaqueIDPattern.MatchString(id) {
			return fmt.Errorf("invalid device_id %q", id)
		}
		if _, dup := seenDevices[id]; dup {
			return fmt.Errorf("duplicate device_id %q", id)
		}
		seenDevices[id] = struct{}{}
	}
	if r.MinCohortDevices != nil {
		if *r.MinCohortDevices < 1 || *r.MinCohortDevices > 10000 {
			return errors.New("min_cohort_devices must be between 1 and 10000")
		}
	}
	return nil
}

// ComponentCohortDenominatorsV1 records fleet-level device and report
// accounting so excluded, duplicate, and unattributed data stay inspectable.
type ComponentCohortDenominatorsV1 struct {
	EnrolledDevicesInScope             int      `json:"enrolled_devices_in_scope"`
	InventoriedDevicesInScope          int      `json:"inventoried_devices_in_scope"`
	EligibleDevicesInScope             int      `json:"eligible_devices_in_scope"`
	MissingInventoryDevices            int      `json:"missing_inventory_devices"`
	MissingGroupDevices                int      `json:"missing_group_devices"`
	MissingNetworkSegmentDevices       int      `json:"missing_network_segment_devices"`
	ComponentsWithoutModelCount        int      `json:"components_without_model_count"`
	BaselineFailureReportsRaw          int      `json:"baseline_failure_reports_raw"`
	BaselineFailureReportsDeduplicated int      `json:"baseline_failure_reports_deduplicated"`
	BaselineDuplicateReportsRemoved    int      `json:"baseline_duplicate_reports_removed"`
	CurrentFailureReportsRaw           int      `json:"current_failure_reports_raw"`
	CurrentFailureReportsDeduplicated  int      `json:"current_failure_reports_deduplicated"`
	CurrentDuplicateReportsRemoved     int      `json:"current_duplicate_reports_removed"`
	MissingComponentMetadataReports    int      `json:"missing_component_metadata_reports"`
	UnmatchedComponentReports          int      `json:"unmatched_component_reports"`
	AmbiguousComponentReports          int      `json:"ambiguous_component_reports"`
	MissingModelReports                int      `json:"missing_model_reports"`
	FailedDiagnosticProbesExcluded     int      `json:"failed_diagnostic_probes_excluded"`
	UnattributedReasons                []string `json:"unattributed_reasons,omitempty"`
}

// UnmarshalJSON rejects unknown fields on denominator summaries.
func (d *ComponentCohortDenominatorsV1) UnmarshalJSON(data []byte) error {
	type raw ComponentCohortDenominatorsV1
	var decoded raw
	if err := decodeStrictCohortObject(data, &decoded); err != nil {
		return err
	}
	*d = ComponentCohortDenominatorsV1(decoded)
	return nil
}

// Validate checks internal arithmetic invariants on denominator counts.
func (d ComponentCohortDenominatorsV1) Validate() error {
	counts := []int{
		d.EnrolledDevicesInScope,
		d.InventoriedDevicesInScope,
		d.EligibleDevicesInScope,
		d.MissingInventoryDevices,
		d.MissingGroupDevices,
		d.MissingNetworkSegmentDevices,
		d.ComponentsWithoutModelCount,
		d.BaselineFailureReportsRaw,
		d.BaselineFailureReportsDeduplicated,
		d.BaselineDuplicateReportsRemoved,
		d.CurrentFailureReportsRaw,
		d.CurrentFailureReportsDeduplicated,
		d.CurrentDuplicateReportsRemoved,
		d.MissingComponentMetadataReports,
		d.UnmatchedComponentReports,
		d.AmbiguousComponentReports,
		d.MissingModelReports,
		d.FailedDiagnosticProbesExcluded,
	}
	for _, c := range counts {
		if c < 0 {
			return errors.New("denominator counts must be non-negative")
		}
	}
	if d.InventoriedDevicesInScope+d.MissingInventoryDevices != d.EnrolledDevicesInScope {
		return errors.New("inventoried_devices_in_scope + missing_inventory_devices must equal enrolled_devices_in_scope")
	}
	if d.EligibleDevicesInScope > d.InventoriedDevicesInScope {
		return errors.New("eligible_devices_in_scope cannot exceed inventoried_devices_in_scope")
	}
	if d.BaselineFailureReportsDeduplicated+d.BaselineDuplicateReportsRemoved > d.BaselineFailureReportsRaw {
		return errors.New("baseline deduplicated + duplicate counts cannot exceed raw reports")
	}
	if d.CurrentFailureReportsDeduplicated+d.CurrentDuplicateReportsRemoved > d.CurrentFailureReportsRaw {
		return errors.New("current deduplicated + duplicate counts cannot exceed raw reports")
	}
	return nil
}

// ComponentCohortFailureEvidenceV1 cites one deduplicated component failure
// tied to durable device inventory and artifact digests.
type ComponentCohortFailureEvidenceV1 struct {
	EvidenceID           string    `json:"evidence_id"`
	DeviceID             string    `json:"device_id"`
	ComponentID          string    `json:"component_id"`
	InventoryRevision    uint64    `json:"inventory_revision"`
	GroupID              string    `json:"group_id,omitempty"`
	NetworkSegmentID     string    `json:"network_segment_id,omitempty"`
	Window               string    `json:"window"`
	ObservedAt           time.Time `json:"observed_at"`
	SourceKind           string    `json:"source_kind"`
	SourceReference      string    `json:"source_reference"`
	EvidenceSHA256       string    `json:"evidence_sha256"`
	ManifestID           string    `json:"manifest_id,omitempty"`
	AssignmentID         string    `json:"assignment_id,omitempty"`
	PredictionID         string    `json:"prediction_id,omitempty"`
	DuplicateReportCount int       `json:"duplicate_report_count"`
}

// UnmarshalJSON rejects unknown fields on cohort evidence citations.
func (e *ComponentCohortFailureEvidenceV1) UnmarshalJSON(data []byte) error {
	type raw ComponentCohortFailureEvidenceV1
	var decoded raw
	if err := decodeStrictCohortObject(data, &decoded); err != nil {
		return err
	}
	*e = ComponentCohortFailureEvidenceV1(decoded)
	return nil
}

// Validate checks evidence citation identifiers, source kind, and SHA-256 digest.
func (e ComponentCohortFailureEvidenceV1) Validate() error {
	if !opaqueIDPattern.MatchString(e.EvidenceID) {
		return fmt.Errorf("invalid evidence_id %q", e.EvidenceID)
	}
	if !opaqueIDPattern.MatchString(e.DeviceID) {
		return fmt.Errorf("invalid device_id %q", e.DeviceID)
	}
	if !opaqueIDPattern.MatchString(e.ComponentID) {
		return fmt.Errorf("invalid component_id %q", e.ComponentID)
	}
	if e.InventoryRevision == 0 {
		return errors.New("inventory_revision must be >= 1")
	}
	if e.GroupID != "" && !opaqueIDPattern.MatchString(e.GroupID) {
		return fmt.Errorf("invalid group_id %q", e.GroupID)
	}
	if e.NetworkSegmentID != "" && !opaqueIDPattern.MatchString(e.NetworkSegmentID) {
		return fmt.Errorf("invalid network_segment_id %q", e.NetworkSegmentID)
	}
	if e.Window != ComponentCohortWindowBaseline && e.Window != ComponentCohortWindowCurrent {
		return fmt.Errorf("invalid window %q", e.Window)
	}
	if e.ObservedAt.IsZero() {
		return errors.New("observed_at is required")
	}
	switch e.SourceKind {
	case ComponentFailureSourceDiagnostic, ComponentFailureSourcePrediction, ComponentFailureSourceAuditEvidence:
	default:
		return fmt.Errorf("invalid source_kind %q", e.SourceKind)
	}
	if len(strings.TrimSpace(e.SourceReference)) == 0 || len(e.SourceReference) > 256 || !utf8.ValidString(e.SourceReference) {
		return errors.New("source_reference must be valid UTF-8 between 1 and 256 bytes")
	}
	if !sha256Pattern.MatchString(e.EvidenceSHA256) {
		return fmt.Errorf("invalid evidence_sha256 %q", e.EvidenceSHA256)
	}
	if e.ManifestID != "" && !opaqueIDPattern.MatchString(e.ManifestID) {
		return fmt.Errorf("invalid manifest_id %q", e.ManifestID)
	}
	if e.AssignmentID != "" && !opaqueIDPattern.MatchString(e.AssignmentID) {
		return fmt.Errorf("invalid assignment_id %q", e.AssignmentID)
	}
	if e.PredictionID != "" && !opaqueIDPattern.MatchString(e.PredictionID) {
		return fmt.Errorf("invalid prediction_id %q", e.PredictionID)
	}
	if e.DuplicateReportCount < 0 {
		return errors.New("duplicate_report_count must be non-negative")
	}
	return nil
}

// ComponentCohortV1 summarizes deduplicated failure incidence for one durable
// component (type, model) and optional group/segment cohort.
type ComponentCohortV1 struct {
	CohortID                        string                             `json:"cohort_id"`
	GroupBy                         string                             `json:"group_by"`
	GroupID                         string                             `json:"group_id,omitempty"`
	NetworkSegmentID                string                             `json:"network_segment_id,omitempty"`
	ComponentType                   string                             `json:"component_type"`
	ComponentModel                  string                             `json:"component_model"`
	Status                          string                             `json:"status"`
	Classification                  string                             `json:"classification"`
	InventoriedDevices              int                                `json:"inventoried_devices"`
	ComponentInstances              int                                `json:"component_instances"`
	CurrentAffectedDevices          int                                `json:"current_affected_devices"`
	CurrentDeduplicatedFailures     int                                `json:"current_deduplicated_failures"`
	CurrentDuplicateReportsRemoved  int                                `json:"current_duplicate_reports_removed"`
	CurrentFailureRatePercent       *float64                           `json:"current_failure_rate_percent"`
	BaselineInventoriedDevices      *int                               `json:"baseline_inventoried_devices"`
	BaselineAffectedDevices         *int                               `json:"baseline_affected_devices"`
	BaselineDeduplicatedFailures    *int                               `json:"baseline_deduplicated_failures"`
	BaselineDuplicateReportsRemoved *int                               `json:"baseline_duplicate_reports_removed"`
	BaselineFailureRatePercent      *float64                           `json:"baseline_failure_rate_percent"`
	ChangePercentagePoints          *float64                           `json:"change_percentage_points"`
	Evidence                        []ComponentCohortFailureEvidenceV1 `json:"evidence,omitempty"`
	Reasons                         []string                           `json:"reasons,omitempty"`
}

// UnmarshalJSON enforces explicit nullable and required fields on each cohort record.
func (c *ComponentCohortV1) UnmarshalJSON(data []byte) error {
	type raw ComponentCohortV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded,
		"cohort_id",
		"group_by",
		"component_type",
		"component_model",
		"status",
		"classification",
		"inventoried_devices",
		"component_instances",
		"current_affected_devices",
		"current_deduplicated_failures",
		"current_duplicate_reports_removed",
		"current_failure_rate_percent",
		"baseline_inventoried_devices",
		"baseline_affected_devices",
		"baseline_deduplicated_failures",
		"baseline_duplicate_reports_removed",
		"baseline_failure_rate_percent",
		"change_percentage_points",
	); err != nil {
		return err
	}
	*c = ComponentCohortV1(decoded)
	return nil
}

// Validate checks cohort classification, denominators, nullability, and rates.
func (c ComponentCohortV1) Validate(hasBaseline bool, minCohortDevices int) error {
	if minCohortDevices < 1 {
		minCohortDevices = 1
	}
	if len(strings.TrimSpace(c.CohortID)) == 0 || len(c.CohortID) > 256 || !utf8.ValidString(c.CohortID) {
		return errors.New("cohort_id must be valid UTF-8 between 1 and 256 bytes")
	}
	switch c.GroupBy {
	case ComponentCohortGroupByComponent:
	case ComponentCohortGroupByGroupAndComponent:
		if !opaqueIDPattern.MatchString(c.GroupID) {
			return fmt.Errorf("invalid group_id %q for group_and_component cohort", c.GroupID)
		}
	case ComponentCohortGroupBySegmentAndComponent:
		if !opaqueIDPattern.MatchString(c.NetworkSegmentID) {
			return fmt.Errorf("invalid network_segment_id %q for segment_and_component cohort", c.NetworkSegmentID)
		}
	default:
		return fmt.Errorf("invalid group_by %q", c.GroupBy)
	}
	if c.GroupID != "" && !opaqueIDPattern.MatchString(c.GroupID) {
		return fmt.Errorf("invalid group_id %q", c.GroupID)
	}
	if c.NetworkSegmentID != "" && !opaqueIDPattern.MatchString(c.NetworkSegmentID) {
		return fmt.Errorf("invalid network_segment_id %q", c.NetworkSegmentID)
	}
	if !opaqueIDPattern.MatchString(c.ComponentType) {
		return fmt.Errorf("invalid component_type %q", c.ComponentType)
	}
	if strings.TrimSpace(c.ComponentModel) == "" || len(c.ComponentModel) > 256 || !utf8.ValidString(c.ComponentModel) {
		return errors.New("component_model must be non-empty UTF-8 <= 256 bytes")
	}
	if c.Status != ComponentCohortStatusComplete && c.Status != ComponentCohortStatusInsufficientEvidence {
		return fmt.Errorf("invalid cohort status %q", c.Status)
	}
	switch c.Classification {
	case ComponentCohortClassSharedFailure,
		ComponentCohortClassIsolatedIncident,
		ComponentCohortClassBaselineOnly,
		ComponentCohortClassNoFailures,
		ComponentCohortClassInsufficientEvidence:
	default:
		return fmt.Errorf("invalid classification %q", c.Classification)
	}
	if c.InventoriedDevices < 0 || c.ComponentInstances < c.InventoriedDevices {
		return errors.New("invalid inventoried_devices or component_instances count")
	}
	if c.CurrentAffectedDevices < 0 || c.CurrentAffectedDevices > c.InventoriedDevices {
		return errors.New("current_affected_devices must be in [0, inventoried_devices]")
	}
	if c.CurrentDeduplicatedFailures < c.CurrentAffectedDevices || c.CurrentDuplicateReportsRemoved < 0 {
		return errors.New("invalid current failure or duplicate counts")
	}
	if err := validateOptionalPercent(c.CurrentFailureRatePercent, "current_failure_rate_percent"); err != nil {
		return err
	}
	if err := validateOptionalPercent(c.BaselineFailureRatePercent, "baseline_failure_rate_percent"); err != nil {
		return err
	}
	if err := validateOptionalFinite(c.ChangePercentagePoints, -100, 100, "change_percentage_points"); err != nil {
		return err
	}
	if !hasBaseline {
		if c.BaselineInventoriedDevices != nil ||
			c.BaselineAffectedDevices != nil ||
			c.BaselineDeduplicatedFailures != nil ||
			c.BaselineDuplicateReportsRemoved != nil ||
			c.BaselineFailureRatePercent != nil ||
			c.ChangePercentagePoints != nil {
			return errors.New("baseline fields must be null when no baseline window was requested")
		}
	} else {
		if c.BaselineInventoriedDevices == nil || c.BaselineAffectedDevices == nil ||
			c.BaselineDeduplicatedFailures == nil || c.BaselineDuplicateReportsRemoved == nil {
			return errors.New("baseline counts are required when baseline window is requested")
		}
		if *c.BaselineInventoriedDevices < 0 || *c.BaselineAffectedDevices < 0 ||
			*c.BaselineAffectedDevices > *c.BaselineInventoriedDevices ||
			*c.BaselineDeduplicatedFailures < *c.BaselineAffectedDevices ||
			*c.BaselineDuplicateReportsRemoved < 0 {
			return errors.New("invalid baseline denominator or failure counts")
		}
	}

	if c.Status == ComponentCohortStatusInsufficientEvidence {
		if c.CurrentFailureRatePercent != nil || c.ChangePercentagePoints != nil {
			return errors.New("insufficient_evidence cohort must keep current_failure_rate_percent and change_percentage_points null")
		}
		if len(c.Reasons) == 0 {
			return errors.New("insufficient_evidence cohort must explain why evidence is insufficient")
		}
	} else {
		if c.InventoriedDevices < minCohortDevices || c.InventoriedDevices == 0 {
			return errors.New("complete cohort cannot have fewer devices than min_cohort_devices")
		}
		if c.CurrentFailureRatePercent == nil {
			return errors.New("complete cohort requires non-null current_failure_rate_percent")
		}
		expectedCurrentRate := (float64(c.CurrentAffectedDevices) / float64(c.InventoriedDevices)) * 100.0
		if math.Abs(*c.CurrentFailureRatePercent-expectedCurrentRate) > 1e-6 {
			return fmt.Errorf("current_failure_rate_percent mismatch: got %v want %v", *c.CurrentFailureRatePercent, expectedCurrentRate)
		}
		if hasBaseline && *c.BaselineInventoriedDevices >= minCohortDevices && *c.BaselineInventoriedDevices > 0 {
			if c.BaselineFailureRatePercent == nil || c.ChangePercentagePoints == nil {
				return errors.New("complete baseline cohort requires non-null baseline_failure_rate_percent and change_percentage_points")
			}
			expectedBaselineRate := (float64(*c.BaselineAffectedDevices) / float64(*c.BaselineInventoriedDevices)) * 100.0
			if math.Abs(*c.BaselineFailureRatePercent-expectedBaselineRate) > 1e-6 {
				return fmt.Errorf("baseline_failure_rate_percent mismatch: got %v want %v", *c.BaselineFailureRatePercent, expectedBaselineRate)
			}
			expectedDelta := *c.CurrentFailureRatePercent - *c.BaselineFailureRatePercent
			if math.Abs(*c.ChangePercentagePoints-expectedDelta) > 1e-6 {
				return fmt.Errorf("change_percentage_points mismatch: got %v want %v", *c.ChangePercentagePoints, expectedDelta)
			}
		} else if c.BaselineFailureRatePercent != nil || c.ChangePercentagePoints != nil {
			return errors.New("baseline_failure_rate_percent and change_percentage_points must be null when baseline denominator is insufficient")
		}
	}

	switch c.Classification {
	case ComponentCohortClassSharedFailure:
		if c.Status != ComponentCohortStatusComplete {
			return errors.New("shared_failure classification requires complete cohort status")
		}
		if c.CurrentAffectedDevices < MinSharedFailureDevices {
			return errors.New("shared_failure classification requires at least 2 distinct affected devices")
		}
	case ComponentCohortClassIsolatedIncident:
		if c.CurrentAffectedDevices != 1 {
			return errors.New("isolated_incident classification requires exactly 1 affected device")
		}
	case ComponentCohortClassBaselineOnly:
		if !hasBaseline || c.CurrentAffectedDevices != 0 || *c.BaselineAffectedDevices == 0 {
			return errors.New("baseline_only requires zero current and nonzero baseline affected devices")
		}
	case ComponentCohortClassNoFailures:
		if c.Status != ComponentCohortStatusComplete || c.CurrentAffectedDevices != 0 {
			return errors.New("no_failures requires complete status and zero current affected devices")
		}
		if hasBaseline && *c.BaselineAffectedDevices != 0 {
			return errors.New("no_failures requires zero baseline affected devices")
		}
	case ComponentCohortClassInsufficientEvidence:
		if c.Status != ComponentCohortStatusInsufficientEvidence {
			return errors.New("insufficient_evidence classification requires insufficient_evidence status")
		}
	}

	seenEvidence := make(map[string]struct{}, len(c.Evidence))
	currentCount, baselineCount := 0, 0
	for i, item := range c.Evidence {
		if err := item.Validate(); err != nil {
			return fmt.Errorf("evidence[%d]: %w", i, err)
		}
		if _, dup := seenEvidence[item.EvidenceID]; dup {
			return fmt.Errorf("evidence[%d]: duplicate evidence_id %q", i, item.EvidenceID)
		}
		seenEvidence[item.EvidenceID] = struct{}{}
		if c.GroupID != "" && item.GroupID != c.GroupID {
			return fmt.Errorf("evidence[%d]: group_id %q does not match cohort %q", i, item.GroupID, c.GroupID)
		}
		if c.NetworkSegmentID != "" && item.NetworkSegmentID != c.NetworkSegmentID {
			return fmt.Errorf("evidence[%d]: network_segment_id %q does not match cohort %q", i, item.NetworkSegmentID, c.NetworkSegmentID)
		}
		if item.Window == ComponentCohortWindowCurrent {
			currentCount++
		} else {
			baselineCount++
		}
	}
	if len(c.Evidence) > 0 {
		if currentCount != c.CurrentDeduplicatedFailures {
			return fmt.Errorf("current evidence count %d does not match current_deduplicated_failures %d", currentCount, c.CurrentDeduplicatedFailures)
		}
		if hasBaseline && baselineCount != *c.BaselineDeduplicatedFailures {
			return fmt.Errorf("baseline evidence count %d does not match baseline_deduplicated_failures %d", baselineCount, *c.BaselineDeduplicatedFailures)
		}
	}
	return nil
}

// ComponentCohortsV1 is the top-level fleet component cohort aggregation report.
type ComponentCohortsV1 struct {
	Schema                   string                        `json:"schema"`
	GeneratedAt              time.Time                     `json:"generated_at"`
	PolicyVersion            string                        `json:"policy_version"`
	Status                   string                        `json:"status"`
	BaselineWindowStart      *time.Time                    `json:"baseline_window_start"`
	BaselineWindowEnd        *time.Time                    `json:"baseline_window_end"`
	WindowStart              time.Time                     `json:"window_start"`
	WindowEnd                time.Time                     `json:"window_end"`
	GroupBy                  string                        `json:"group_by"`
	MinCohortDevices         int                           `json:"min_cohort_devices"`
	MinSharedAffectedDevices int                           `json:"min_shared_affected_devices"`
	Denominators             ComponentCohortDenominatorsV1 `json:"denominators"`
	Cohorts                  []ComponentCohortV1           `json:"cohorts"`
	Reasons                  []string                      `json:"reasons,omitempty"`
}

// UnmarshalJSON enforces explicit required and nullable report fields.
func (r *ComponentCohortsV1) UnmarshalJSON(data []byte) error {
	type raw ComponentCohortsV1
	var decoded raw
	if err := decodeCohortObjectWithRequiredKeys(data, &decoded,
		"schema",
		"generated_at",
		"policy_version",
		"status",
		"baseline_window_start",
		"baseline_window_end",
		"window_start",
		"window_end",
		"group_by",
		"min_cohort_devices",
		"min_shared_affected_devices",
		"denominators",
		"cohorts",
	); err != nil {
		return err
	}
	*r = ComponentCohortsV1(decoded)
	return nil
}

// Validate checks report windows, policy metadata, denominators, and cohorts.
func (r ComponentCohortsV1) Validate() error {
	if r.Schema != ComponentCohortsSchemaV1 {
		return fmt.Errorf("schema must be %q", ComponentCohortsSchemaV1)
	}
	if r.GeneratedAt.IsZero() {
		return errors.New("generated_at is required")
	}
	if r.PolicyVersion != ComponentCohortsPolicyV1 {
		return fmt.Errorf("policy_version must be %q", ComponentCohortsPolicyV1)
	}
	if r.Status != ComponentCohortStatusComplete && r.Status != ComponentCohortStatusInsufficientEvidence {
		return fmt.Errorf("invalid status %q", r.Status)
	}
	if r.WindowStart.IsZero() || r.WindowEnd.IsZero() || !r.WindowEnd.After(r.WindowStart) {
		return errors.New("invalid current window bounds")
	}
	if r.GeneratedAt.Before(r.WindowEnd) {
		return errors.New("generated_at cannot precede window_end")
	}
	hasBaseline := r.BaselineWindowStart != nil || r.BaselineWindowEnd != nil
	if hasBaseline {
		if r.BaselineWindowStart == nil || r.BaselineWindowEnd == nil ||
			r.BaselineWindowStart.IsZero() || r.BaselineWindowEnd.IsZero() ||
			!r.BaselineWindowEnd.After(*r.BaselineWindowStart) ||
			r.BaselineWindowEnd.After(r.WindowStart) {
			return errors.New("invalid baseline window bounds")
		}
	}
	if r.MinCohortDevices < 1 {
		return errors.New("min_cohort_devices must be >= 1")
	}
	if r.MinSharedAffectedDevices != MinSharedFailureDevices {
		return fmt.Errorf("min_shared_affected_devices must be %d", MinSharedFailureDevices)
	}
	if err := r.Denominators.Validate(); err != nil {
		return fmt.Errorf("denominators: %w", err)
	}
	if r.Cohorts == nil {
		return errors.New("cohorts must be non-nil")
	}
	seenIDs := make(map[string]struct{}, len(r.Cohorts))
	for i, cohort := range r.Cohorts {
		if _, dup := seenIDs[cohort.CohortID]; dup {
			return fmt.Errorf("cohorts[%d]: duplicate cohort_id %q", i, cohort.CohortID)
		}
		seenIDs[cohort.CohortID] = struct{}{}
		if cohort.GroupBy != r.GroupBy {
			return fmt.Errorf("cohorts[%d]: group_by %q does not match report %q", i, cohort.GroupBy, r.GroupBy)
		}
		if err := cohort.Validate(hasBaseline, r.MinCohortDevices); err != nil {
			return fmt.Errorf("cohorts[%d]: %w", i, err)
		}
	}
	if r.Status == ComponentCohortStatusInsufficientEvidence && len(r.Reasons) == 0 {
		return errors.New("insufficient_evidence report requires explicit reasons")
	}
	return nil
}

// LifecycleV2ComponentTrends projects evaluated cohorts onto lifecycle-v2
// ComponentTrendV2 entries, preserving insufficient_evidence nullability when
// rates or baseline denominators are missing.
func (r ComponentCohortsV1) LifecycleV2ComponentTrends() ([]ComponentTrendV2, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	trends := make([]ComponentTrendV2, 0, len(r.Cohorts))
	for _, cohort := range r.Cohorts {
		category := sanitizeTrendCategory(cohort)
		var baselineSamples uint32
		if cohort.BaselineInventoriedDevices != nil && *cohort.BaselineInventoriedDevices > 0 {
			baselineSamples = uint32(*cohort.BaselineInventoriedDevices)
		}
		trend := ComponentTrendV2{
			Category:            category,
			BaselineSampleCount: baselineSamples,
			SampleCount:         uint32(cohort.InventoriedDevices),
		}
		if cohort.Status == ComponentCohortStatusComplete &&
			cohort.CurrentFailureRatePercent != nil &&
			cohort.BaselineFailureRatePercent != nil &&
			cohort.ChangePercentagePoints != nil {
			cur := *cohort.CurrentFailureRatePercent
			base := *cohort.BaselineFailureRatePercent
			delta := *cohort.ChangePercentagePoints
			trend.Status = "complete"
			trend.BaselineFailureRatePercent = &base
			trend.FailureRatePercent = &cur
			trend.ChangePercentagePoints = &delta
		} else {
			trend.Status = "insufficient_evidence"
		}
		trends = append(trends, trend)
	}
	return trends, nil
}

func sanitizeTrendCategory(cohort ComponentCohortV1) string {
	var b strings.Builder
	writeToken := func(s string) {
		for _, r := range s {
			switch {
			case (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-':
				b.WriteRune(r)
			default:
				b.WriteByte('-')
			}
		}
	}
	if cohort.GroupID != "" {
		writeToken(cohort.GroupID)
		b.WriteByte(':')
	} else if cohort.NetworkSegmentID != "" {
		writeToken(cohort.NetworkSegmentID)
		b.WriteByte(':')
	}
	writeToken(cohort.ComponentType)
	b.WriteByte(':')
	writeToken(cohort.ComponentModel)
	out := strings.Trim(b.String(), "-")
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

func validateOptionalPercent(value *float64, field string) error {
	return validateOptionalFinite(value, 0, 100, field)
}

func validateOptionalFinite(value *float64, min, max float64, field string) error {
	if value == nil {
		return nil
	}
	if math.IsNaN(*value) || math.IsInf(*value, 0) {
		return fmt.Errorf("%s must be finite", field)
	}
	if *value < min || *value > max {
		return fmt.Errorf("%s must be between %v and %v", field, min, max)
	}
	return nil
}
