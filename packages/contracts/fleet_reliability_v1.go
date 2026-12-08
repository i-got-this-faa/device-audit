package contracts

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"
)

const (
	FleetReliabilityRequestV1Version = "device-audit.fleet-reliability-request.v1"
	FleetReliabilityV1Version        = "device-audit.fleet-reliability.v1"

	ReliabilityByManufacturer          = "manufacturer"
	ReliabilityByManufacturerModel     = "manufacturer_and_model"
	ReliabilityByManufacturerModelYear = "manufacturer_model_year"
	ReliabilityByComponentMakerModel   = "component_maker_and_model"

	ReliabilityComplete             = "complete"
	ReliabilityInsufficientEvidence = "insufficient_evidence"
	MaxReliabilityCount             = math.MaxInt32
)

type ReliabilityLayer string

const (
	ReliabilityForecast   ReliabilityLayer = "model_failure_forecasts"
	ReliabilityWear       ReliabilityLayer = "hardware_wear_degradation"
	ReliabilityFault      ReliabilityLayer = "classified_recurrent_faults"
	ReliabilityDiagnostic ReliabilityLayer = "corroborated_diagnostic_failures"
	ReliabilityLoad       ReliabilityLayer = "operational_thermal_load"
)

func ReliabilityLayers() [5]ReliabilityLayer {
	return [5]ReliabilityLayer{ReliabilityForecast, ReliabilityWear, ReliabilityFault, ReliabilityDiagnostic, ReliabilityLoad}
}

func ValidReliabilityFailureMode(mode string) bool {
	return validFaultCategory(mode)
}

type ReliabilityWindowV1 struct {
	Start time.Time `json:"window_start"`
	End   time.Time `json:"window_end"`
}

func IsReliabilityDay(day time.Time) bool {
	u := day.UTC()
	return !day.IsZero() && u.Year() >= 1 && u.Year() <= 9999 && u.Equal(time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC))
}

func (w ReliabilityWindowV1) Validate() error {
	if !IsReliabilityDay(w.Start) || !IsReliabilityDay(w.End) ||
		!w.End.After(w.Start) || w.End.After(w.Start.UTC().AddDate(0, 0, 3660)) {
		return fmt.Errorf("reliability window must span 1 to 3660 whole UTC days")
	}
	return nil
}

func (w ReliabilityWindowV1) Contains(day time.Time) bool {
	return !day.Before(w.Start) && day.Before(w.End)
}

type ReliabilityFiltersV1 struct {
	Manufacturer          string `json:"manufacturer,omitempty"`
	Model                 string `json:"model,omitempty"`
	ManufactureYear       int    `json:"manufacture_year,omitempty"`
	MinManufactureYear    int    `json:"min_manufacture_year,omitempty"`
	MaxManufactureYear    int    `json:"max_manufacture_year,omitempty"`
	HardwareClass         string `json:"hardware_class,omitempty"`
	ComponentType         string `json:"component_type,omitempty"`
	ComponentManufacturer string `json:"component_manufacturer,omitempty"`
	ComponentModel        string `json:"component_model,omitempty"`
	GroupID               string `json:"group_id,omitempty"`
	NetworkSegmentID      string `json:"network_segment_id,omitempty"`
}

func (f ReliabilityFiltersV1) Validate() error {
	if err := validateHardwareMetadata(f.Manufacturer, f.Model, f.HardwareClass, f.ManufactureYear, 0); err != nil {
		return err
	}
	for _, label := range []string{f.ComponentType, f.ComponentManufacturer, f.ComponentModel} {
		if label != "" {
			if err := validateHardwareLabel(label); err != nil {
				return err
			}
		}
	}
	if !validOptionalHardwareYear(f.MinManufactureYear) || !validOptionalHardwareYear(f.MaxManufactureYear) ||
		f.ManufactureYear != 0 && (f.MinManufactureYear != 0 || f.MaxManufactureYear != 0) ||
		f.MinManufactureYear != 0 && f.MaxManufactureYear != 0 && f.MinManufactureYear > f.MaxManufactureYear {
		return fmt.Errorf("invalid manufacture year filter")
	}
	for _, id := range []string{f.GroupID, f.NetworkSegmentID} {
		if id != "" && !opaqueIDPattern.MatchString(id) {
			return fmt.Errorf("invalid group or segment filter")
		}
	}
	return nil
}

type FleetReliabilityRequestV1 struct {
	SchemaVersion string `json:"schema_version"`
	ReliabilityWindowV1
	BaselineWindow        *ReliabilityWindowV1 `json:"baseline_window"`
	GroupBy               string               `json:"group_by"`
	Filters               ReliabilityFiltersV1 `json:"filters"`
	MinCohortDevices      int                  `json:"min_cohort_devices"`
	MinObservedDeviceDays int                  `json:"min_observed_device_days"`
}

func (r FleetReliabilityRequestV1) Validate() error {
	if r.SchemaVersion != FleetReliabilityRequestV1Version || r.MinCohortDevices < 1 ||
		r.MinCohortDevices > MaxReliabilityCount || r.MinObservedDeviceDays < 1 || r.MinObservedDeviceDays > MaxReliabilityCount {
		return fmt.Errorf("invalid reliability request version or sample gates")
	}
	switch r.GroupBy {
	case ReliabilityByManufacturer, ReliabilityByManufacturerModel, ReliabilityByManufacturerModelYear, ReliabilityByComponentMakerModel:
	default:
		return fmt.Errorf("invalid reliability grouping")
	}
	if err := r.ReliabilityWindowV1.Validate(); err != nil {
		return err
	}
	if r.BaselineWindow != nil && (r.BaselineWindow.Validate() != nil || r.BaselineWindow.End.After(r.Start)) {
		return fmt.Errorf("baseline window must end at or before the current window starts")
	}
	return r.Filters.Validate()
}

type ReliabilityCohortKeyV1 struct {
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	ManufactureYear int    `json:"manufacture_year"`
}

// Compare orders keys ascending for stable output and rate ties.
func (k ReliabilityCohortKeyV1) Compare(other ReliabilityCohortKeyV1) int {
	if k.Manufacturer != other.Manufacturer {
		if k.Manufacturer < other.Manufacturer {
			return -1
		}
		return 1
	}
	if k.Model != other.Model {
		if k.Model < other.Model {
			return -1
		}
		return 1
	}
	return k.ManufactureYear - other.ManufactureYear
}

func (k ReliabilityCohortKeyV1) validate(groupBy string) error {
	requireModel := groupBy != ReliabilityByManufacturer
	requireYear := groupBy == ReliabilityByManufacturerModelYear
	if k.Manufacturer == "" || (k.Model != "") != requireModel || (k.ManufactureYear != 0) != requireYear {
		return fmt.Errorf("cohort key does not match grouping")
	}
	return validateHardwareMetadata(k.Manufacturer, k.Model, "", k.ManufactureYear, 0)
}

type ReliabilityIntervalV1 struct {
	Lower float64 `json:"lower"`
	Upper float64 `json:"upper"`
}

type ReliabilityMetricsV1 struct {
	ObservedDevices         int                    `json:"observed_devices"`
	ObservedDeviceDays      int                    `json:"observed_device_days"`
	IssueDeviceDays         int                    `json:"issue_device_days"`
	AffectedDevices         int                    `json:"affected_devices"`
	RatePer1000DeviceDays   *float64               `json:"rate_per_1000_observed_device_days"`
	RateCI95                *ReliabilityIntervalV1 `json:"rate_ci95"`
	AffectedDeviceShare     *float64               `json:"affected_device_share"`
	AffectedDeviceShareCI95 *ReliabilityIntervalV1 `json:"affected_device_share_ci95"`
}

func (m ReliabilityMetricsV1) validate() error {
	if m.ObservedDevices < 0 || m.ObservedDeviceDays < m.ObservedDevices ||
		m.ObservedDeviceDays > MaxReliabilityCount || (m.ObservedDeviceDays == 0) != (m.ObservedDevices == 0) ||
		m.IssueDeviceDays < 0 || m.IssueDeviceDays > m.ObservedDeviceDays ||
		m.AffectedDevices < 0 || m.AffectedDevices > m.ObservedDevices || m.AffectedDevices > m.IssueDeviceDays ||
		(m.IssueDeviceDays == 0) != (m.AffectedDevices == 0) ||
		m.IssueDeviceDays > m.ObservedDeviceDays-m.ObservedDevices+m.AffectedDevices {
		return fmt.Errorf("invalid reliability metric counts")
	}
	if m.ObservedDeviceDays == 0 {
		if m.RatePer1000DeviceDays != nil || m.RateCI95 != nil || m.AffectedDeviceShare != nil || m.AffectedDeviceShareCI95 != nil {
			return fmt.Errorf("unobserved metrics must be null")
		}
		return nil
	}
	rate := 1000 * float64(m.IssueDeviceDays) / float64(m.ObservedDeviceDays)
	share := float64(m.AffectedDevices) / float64(m.ObservedDevices)
	if !validReliabilityEstimate(m.RatePer1000DeviceDays, m.RateCI95, rate, math.Inf(1)) ||
		!validReliabilityEstimate(m.AffectedDeviceShare, m.AffectedDeviceShareCI95, share, 1) {
		return fmt.Errorf("invalid reliability estimates or confidence bounds")
	}
	return nil
}

func validReliabilityEstimate(value *float64, interval *ReliabilityIntervalV1, expected, maxValue float64) bool {
	return value != nil && math.Abs(*value-expected) <= 1e-12*max(1, expected) &&
		interval != nil && interval.Lower >= 0 && interval.Lower <= *value &&
		interval.Upper > interval.Lower && interval.Upper >= *value && interval.Upper <= maxValue && !math.IsInf(interval.Upper, 0)
}

type ReliabilityLayerMetricsV1 struct {
	Layer ReliabilityLayer `json:"layer"`
	ReliabilityMetricsV1
}

type ReliabilitySummaryV1 struct {
	Status                 string                      `json:"status"`
	EnrolledDevices        int                         `json:"enrolled_devices"`
	MissingMetadataDevices int                         `json:"missing_metadata_devices"`
	AnyIssue               ReliabilityMetricsV1        `json:"any_issue"`
	Layers                 []ReliabilityLayerMetricsV1 `json:"layers"`
}

func (s ReliabilitySummaryV1) validate(r FleetReliabilityRequestV1, window ReliabilityWindowV1) error {
	if s.EnrolledDevices < s.AnyIssue.ObservedDevices || s.EnrolledDevices > MaxReliabilityCount ||
		s.MissingMetadataDevices < 0 || s.MissingMetadataDevices > s.EnrolledDevices {
		return fmt.Errorf("invalid reliability population counts")
	}
	days := (window.End.Unix() - window.Start.Unix()) / 86400
	if err := s.AnyIssue.validate(); err != nil {
		return err
	}
	if int64(s.AnyIssue.ObservedDeviceDays) > days*int64(s.AnyIssue.ObservedDevices) ||
		int64(s.AnyIssue.IssueDeviceDays) > days*int64(s.AnyIssue.AffectedDevices) {
		return fmt.Errorf("reliability counts exceed window length")
	}
	status := ReliabilityInsufficientEvidence
	if s.AnyIssue.ObservedDevices >= r.MinCohortDevices && s.AnyIssue.ObservedDeviceDays >= r.MinObservedDeviceDays {
		status = ReliabilityComplete
	}
	if s.Status != status || len(s.Layers) != len(ReliabilityLayers()) {
		return fmt.Errorf("invalid reliability status or layer count")
	}
	var observedDevices, observedDays, affectedDevices, issueDays int64
	for i, layer := range s.Layers {
		m := layer.ReliabilityMetricsV1
		a := s.AnyIssue
		if layer.Layer != ReliabilityLayers()[i] || m.validate() != nil ||
			m.ObservedDevices > a.ObservedDevices || m.ObservedDeviceDays > a.ObservedDeviceDays ||
			m.AffectedDevices > a.AffectedDevices || m.IssueDeviceDays > a.IssueDeviceDays ||
			int64(m.ObservedDeviceDays) > days*int64(m.ObservedDevices) ||
			int64(m.IssueDeviceDays) > days*int64(m.AffectedDevices) {
			return fmt.Errorf("invalid reliability layer metrics")
		}
		observedDevices += int64(m.ObservedDevices)
		observedDays += int64(m.ObservedDeviceDays)
		affectedDevices += int64(m.AffectedDevices)
		issueDays += int64(m.IssueDeviceDays)
	}
	if int64(s.AnyIssue.AffectedDevices) > affectedDevices || int64(s.AnyIssue.IssueDeviceDays) > issueDays {
		return fmt.Errorf("any-issue findings exceed summed layer findings")
	}
	// Telemetry days add any-issue coverage only for device grouping. A
	// component cohort observes only component-attributed layer evaluations.
	if r.GroupBy == ReliabilityByComponentMakerModel &&
		(int64(s.AnyIssue.ObservedDevices) > observedDevices || int64(s.AnyIssue.ObservedDeviceDays) > observedDays) {
		return fmt.Errorf("component any-issue coverage exceeds summed layer coverage")
	}
	return nil
}

type ReliabilityComparisonV1 struct {
	Cohort    ReliabilityMetricsV1 `json:"cohort"`
	Reference ReliabilityMetricsV1 `json:"reference"`
	RateRatio *float64             `json:"rate_ratio"`
	Direction string               `json:"direction"`
}

// CompareReliabilityRates orders exact rate fractions without float ties.
func CompareReliabilityRates(a, b ReliabilityMetricsV1) int {
	left := int64(a.IssueDeviceDays) * int64(b.ObservedDeviceDays)
	right := int64(b.IssueDeviceDays) * int64(a.ObservedDeviceDays)
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func (c ReliabilityComparisonV1) validate(r FleetReliabilityRequestV1, cohort ReliabilityMetricsV1) error {
	for _, m := range []ReliabilityMetricsV1{c.Cohort, c.Reference} {
		if m.validate() != nil || m.ObservedDevices < r.MinCohortDevices || m.ObservedDeviceDays < r.MinObservedDeviceDays {
			return fmt.Errorf("invalid comparison sample")
		}
	}
	if c.Cohort.ObservedDevices > cohort.ObservedDevices || c.Cohort.ObservedDeviceDays > cohort.ObservedDeviceDays ||
		c.Cohort.AffectedDevices > cohort.AffectedDevices || c.Cohort.IssueDeviceDays > cohort.IssueDeviceDays {
		return fmt.Errorf("comparison sample exceeds cohort totals")
	}
	ratio, direction := ReliabilityRateComparison(c.Cohort, c.Reference)
	if c.Direction != direction || (c.RateRatio == nil) != (ratio == nil) {
		return fmt.Errorf("invalid rate ratio or outlier direction")
	}
	if ratio != nil && (!(*c.RateRatio >= 0) || math.Abs(*c.RateRatio-*ratio) > 1e-12*max(1, *ratio)) {
		return fmt.Errorf("invalid rate ratio")
	}
	return nil
}

// ReliabilityRateComparison compares validated point estimates and uses
// separated 95% rate intervals for its descriptive outlier flag.
func ReliabilityRateComparison(cohort, reference ReliabilityMetricsV1) (*float64, string) {
	if cohort.ObservedDeviceDays <= 0 || reference.ObservedDeviceDays <= 0 || cohort.RateCI95 == nil || reference.RateCI95 == nil {
		return nil, "undetermined"
	}
	if reference.IssueDeviceDays == 0 {
		if cohort.IssueDeviceDays > 0 && cohort.RateCI95.Lower > reference.RateCI95.Upper {
			return nil, "elevated"
		}
		return nil, "undetermined"
	}
	numerator := int64(cohort.IssueDeviceDays) * int64(reference.ObservedDeviceDays)
	denominator := int64(reference.IssueDeviceDays) * int64(cohort.ObservedDeviceDays)
	ratio := float64(numerator) / float64(denominator)
	switch {
	case numerator >= 2*denominator && cohort.RateCI95.Lower > reference.RateCI95.Upper:
		return &ratio, "elevated"
	case 2*numerator <= denominator && cohort.RateCI95.Upper < reference.RateCI95.Lower:
		return &ratio, "reduced"
	default:
		return &ratio, "none"
	}
}

type ReliabilityFailureModeV1 struct {
	Layer           ReliabilityLayer `json:"layer"`
	Mode            string           `json:"mode"`
	IssueDeviceDays int              `json:"issue_device_days"`
}

type ReliabilityTrendV1 struct {
	ReliabilityWindowV1
	Summary ReliabilitySummaryV1 `json:"summary"`
}

// ReliabilityMonthEnd returns the next clipped UTC calendar month boundary.
func ReliabilityMonthEnd(start, end time.Time) time.Time {
	u := start.UTC()
	next := time.Date(u.Year(), u.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	if end.Before(next) {
		return end
	}
	return next
}

type ReliabilityCohortV1 struct {
	Key              ReliabilityCohortKeyV1     `json:"key"`
	Summary          ReliabilitySummaryV1       `json:"summary"`
	LowestIssueRank  *int                       `json:"lowest_issue_rank"`
	HighestIssueRank *int                       `json:"highest_issue_rank"`
	FleetBaseline    *ReliabilityComparisonV1   `json:"fleet_baseline"`
	Peers            *ReliabilityComparisonV1   `json:"peers"`
	TopFailureModes  []ReliabilityFailureModeV1 `json:"top_failure_modes"`
	Breakdown        ReliabilityBreakdownV1     `json:"breakdown"`
	Trends           []ReliabilityTrendV1       `json:"trends"`
}

type FleetReliabilityV1 struct {
	SchemaVersion  string                    `json:"schema_version"`
	Request        FleetReliabilityRequestV1 `json:"request"`
	Fleet          ReliabilitySummaryV1      `json:"fleet"`
	FleetBreakdown ReliabilityBreakdownV1    `json:"fleet_breakdown"`
	Cohorts        []ReliabilityCohortV1     `json:"cohorts"`
}

func (r FleetReliabilityV1) Validate() error {
	if r.SchemaVersion != FleetReliabilityV1Version || r.Cohorts == nil {
		return fmt.Errorf("invalid reliability report version or cohorts")
	}
	if err := r.Request.Validate(); err != nil {
		return err
	}
	if err := r.Fleet.validate(r.Request, r.Request.ReliabilityWindowV1); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	if err := r.FleetBreakdown.validate(r.Request, r.Fleet); err != nil {
		return fmt.Errorf("fleet breakdown: %w", err)
	}
	ranked := make([]ReliabilityCohortV1, 0, len(r.Cohorts))
	for i, c := range r.Cohorts {
		if c.Key.validate(r.Request.GroupBy) != nil || i > 0 && r.Cohorts[i-1].Key.Compare(c.Key) >= 0 {
			return fmt.Errorf("invalid, duplicate or unordered cohort key")
		}
		if err := c.validate(r.Request, r.Fleet); err != nil {
			return fmt.Errorf("cohorts[%d]: %w", i, err)
		}
		if c.Summary.Status == ReliabilityComplete {
			ranked = append(ranked, c)
		}
	}
	for _, highest := range []bool{false, true} {
		slices.SortFunc(ranked, func(a, b ReliabilityCohortV1) int { return a.CompareRank(b, highest) })
		for i, c := range ranked {
			rank := c.LowestIssueRank
			if highest {
				rank = c.HighestIssueRank
			}
			if rank == nil || *rank != i+1 {
				return fmt.Errorf("invalid cohort ranking")
			}
		}
	}
	return nil
}

func (c ReliabilityCohortV1) CompareRank(other ReliabilityCohortV1, highest bool) int {
	order := CompareReliabilityRates(c.Summary.AnyIssue, other.Summary.AnyIssue)
	if order == 0 {
		return c.Key.Compare(other.Key)
	}
	if highest {
		return -order
	}
	return order
}

func (c ReliabilityCohortV1) validate(r FleetReliabilityRequestV1, fleet ReliabilitySummaryV1) error {
	if c.Summary.EnrolledDevices == 0 || c.Summary.EnrolledDevices > fleet.EnrolledDevices ||
		c.Summary.AnyIssue.ObservedDevices > fleet.AnyIssue.ObservedDevices ||
		c.Summary.AnyIssue.ObservedDeviceDays > fleet.AnyIssue.ObservedDeviceDays ||
		c.Summary.AnyIssue.AffectedDevices > fleet.AnyIssue.AffectedDevices ||
		c.Summary.AnyIssue.IssueDeviceDays > fleet.AnyIssue.IssueDeviceDays ||
		c.Summary.MissingMetadataDevices != 0 {
		return fmt.Errorf("invalid cohort population")
	}
	if err := c.Summary.validate(r, r.ReliabilityWindowV1); err != nil {
		return err
	}
	if c.Summary.Status == ReliabilityInsufficientEvidence &&
		(c.LowestIssueRank != nil || c.HighestIssueRank != nil || c.FleetBaseline != nil || c.Peers != nil) {
		return fmt.Errorf("insufficient evidence cohort cannot be ranked or compared")
	}
	for _, comparison := range []*ReliabilityComparisonV1{c.FleetBaseline, c.Peers} {
		if comparison != nil {
			if err := comparison.validate(r, c.Summary.AnyIssue); err != nil {
				return err
			}
		}
	}
	if c.TopFailureModes == nil || len(c.TopFailureModes) > 5 || c.Trends == nil {
		return fmt.Errorf("invalid failure modes or trends")
	}
	if err := c.Breakdown.validate(r, c.Summary); err != nil {
		return err
	}
	seen := make(map[[2]string]bool, len(c.TopFailureModes))
	layers := ReliabilityLayers()
	for i, mode := range c.TopFailureModes {
		layer := slices.Index(layers[:], mode.Layer)
		key := [2]string{string(mode.Layer), mode.Mode}
		if layer < 0 || !ValidReliabilityFailureMode(mode.Mode) || seen[key] ||
			mode.IssueDeviceDays < 1 || mode.IssueDeviceDays > c.Summary.Layers[layer].IssueDeviceDays ||
			i > 0 && c.TopFailureModes[i-1].Compare(mode) >= 0 {
			return fmt.Errorf("invalid or unordered failure mode")
		}
		seen[key] = true
	}

	start := r.Start
	var days, issues int64
	for _, trend := range c.Trends {
		if !start.Before(r.End) || !trend.Start.Equal(start) || !trend.End.Equal(ReliabilityMonthEnd(start, r.End)) ||
			trend.Summary.EnrolledDevices > c.Summary.EnrolledDevices || trend.Summary.MissingMetadataDevices != 0 ||
			trend.Summary.AnyIssue.ObservedDevices > c.Summary.AnyIssue.ObservedDevices ||
			trend.Summary.AnyIssue.AffectedDevices > c.Summary.AnyIssue.AffectedDevices {
			return fmt.Errorf("invalid monthly trend bounds or population")
		}
		if err := trend.Summary.validate(r, trend.ReliabilityWindowV1); err != nil {
			return err
		}
		days += int64(trend.Summary.AnyIssue.ObservedDeviceDays)
		issues += int64(trend.Summary.AnyIssue.IssueDeviceDays)
		start = trend.End
	}
	if !start.Equal(r.End) || days != int64(c.Summary.AnyIssue.ObservedDeviceDays) || issues != int64(c.Summary.AnyIssue.IssueDeviceDays) {
		return fmt.Errorf("monthly trends must cover the window and reconcile to cohort device-days")
	}
	return nil
}

func (m ReliabilityFailureModeV1) Compare(other ReliabilityFailureModeV1) int {
	if m.IssueDeviceDays != other.IssueDeviceDays {
		return other.IssueDeviceDays - m.IssueDeviceDays
	}
	if m.Layer < other.Layer || m.Layer == other.Layer && m.Mode < other.Mode {
		return -1
	}
	if m.Layer == other.Layer && m.Mode == other.Mode {
		return 0
	}
	return 1
}

func (w *ReliabilityWindowV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityWindowV1
	return decodeEnvelopeJSON(data, (*wire)(w), []string{"window_start", "window_end"})
}

func (f *ReliabilityFiltersV1) UnmarshalJSON(data []byte) error {
	names := []string{"manufacturer", "model", "hardware_class", "component_type", "component_manufacturer",
		"component_model", "group_id", "network_segment_id"}
	years := []string{"manufacture_year", "min_manufacture_year", "max_manufacture_year"}
	if err := requireJSONFieldNames(data, append(slices.Clone(names), years...)...); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("filters must be an object")
	}
	if err := validatePresentHardwareFields(fields, names, years); err != nil {
		return err
	}
	type wire ReliabilityFiltersV1
	return json.Unmarshal(data, (*wire)(f))
}

func (r *FleetReliabilityRequestV1) UnmarshalJSON(data []byte) error {
	// An embedded window implements UnmarshalJSON. Use a flat wire type so
	// its method cannot consume the enclosing object.
	var decoded struct {
		SchemaVersion string               `json:"schema_version"`
		Start         time.Time            `json:"window_start"`
		End           time.Time            `json:"window_end"`
		Baseline      *ReliabilityWindowV1 `json:"baseline_window"`
		GroupBy       string               `json:"group_by"`
		Filters       ReliabilityFiltersV1 `json:"filters"`
		MinDevices    int                  `json:"min_cohort_devices"`
		MinDays       int                  `json:"min_observed_device_days"`
	}
	if err := decodeEnvelopeJSON(data, &decoded, []string{"schema_version", "window_start", "window_end", "baseline_window",
		"group_by", "filters", "min_cohort_devices", "min_observed_device_days"}, "baseline_window"); err != nil {
		return err
	}
	*r = FleetReliabilityRequestV1{SchemaVersion: decoded.SchemaVersion, ReliabilityWindowV1: ReliabilityWindowV1{Start: decoded.Start, End: decoded.End},
		BaselineWindow: decoded.Baseline, GroupBy: decoded.GroupBy, Filters: decoded.Filters, MinCohortDevices: decoded.MinDevices, MinObservedDeviceDays: decoded.MinDays}
	return nil
}

func (k *ReliabilityCohortKeyV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityCohortKeyV1
	return decodeEnvelopeJSON(data, (*wire)(k), []string{"manufacturer", "model", "manufacture_year"})
}

func (i *ReliabilityIntervalV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityIntervalV1
	return decodeEnvelopeJSON(data, (*wire)(i), []string{"lower", "upper"})
}

func (m *ReliabilityMetricsV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityMetricsV1
	return decodeEnvelopeJSON(data, (*wire)(m), reliabilityMetricFields(), reliabilityNullableMetrics()...)
}

func reliabilityMetricFields() []string {
	return append([]string{"observed_devices", "observed_device_days", "issue_device_days", "affected_devices"}, reliabilityNullableMetrics()...)
}

func reliabilityNullableMetrics() []string {
	return []string{"rate_per_1000_observed_device_days", "rate_ci95", "affected_device_share", "affected_device_share_ci95"}
}

func (m *ReliabilityLayerMetricsV1) UnmarshalJSON(data []byte) error {
	type metrics ReliabilityMetricsV1
	var decoded struct {
		Layer ReliabilityLayer `json:"layer"`
		metrics
	}
	if err := decodeEnvelopeJSON(data, &decoded, append(reliabilityMetricFields(), "layer"), reliabilityNullableMetrics()...); err != nil {
		return err
	}
	*m = ReliabilityLayerMetricsV1{Layer: decoded.Layer, ReliabilityMetricsV1: ReliabilityMetricsV1(decoded.metrics)}
	return nil
}

func (s *ReliabilitySummaryV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilitySummaryV1
	return decodeEnvelopeJSON(data, (*wire)(s), []string{"status", "enrolled_devices", "missing_metadata_devices", "any_issue", "layers"})
}

func (c *ReliabilityComparisonV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityComparisonV1
	return decodeEnvelopeJSON(data, (*wire)(c), []string{"cohort", "reference", "rate_ratio", "direction"}, "rate_ratio")
}

func (m *ReliabilityFailureModeV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityFailureModeV1
	return decodeEnvelopeJSON(data, (*wire)(m), []string{"layer", "mode", "issue_device_days"})
}

func (t *ReliabilityTrendV1) UnmarshalJSON(data []byte) error {
	type window ReliabilityWindowV1
	var decoded struct {
		window
		Summary ReliabilitySummaryV1 `json:"summary"`
	}
	if err := decodeEnvelopeJSON(data, &decoded, []string{"window_start", "window_end", "summary"}); err != nil {
		return err
	}
	*t = ReliabilityTrendV1{ReliabilityWindowV1: ReliabilityWindowV1(decoded.window), Summary: decoded.Summary}
	return nil
}

func (c *ReliabilityCohortV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityCohortV1
	nullable := []string{"lowest_issue_rank", "highest_issue_rank", "fleet_baseline", "peers"}
	return decodeEnvelopeJSON(data, (*wire)(c), append([]string{"key", "summary", "top_failure_modes", "breakdown", "trends"}, nullable...), nullable...)
}

func (r *FleetReliabilityV1) UnmarshalJSON(data []byte) error {
	type wire FleetReliabilityV1
	return decodeEnvelopeJSON(data, (*wire)(r), []string{"schema_version", "request", "fleet", "fleet_breakdown", "cohorts"})
}
