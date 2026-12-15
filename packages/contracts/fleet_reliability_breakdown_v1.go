package contracts

import (
	"fmt"
	"math"
	"slices"
)

// Hardware breakdown and wear projections for fleet-reliability.v1 (#358).
// Causes say why a category had issues; wear projections say how long a
// battery or drive lasts if each device keeps wearing at its observed rate.

const (
	ReliabilityGaugeBatteryHealth    = "battery_health"         // lowest full-charge share of design capacity
	ReliabilityGaugeStorageEndurance = "storage_endurance_used" // highest NVMe rated endurance used
	// Replacement thresholds equal the condition-rules.v1 critical bounds.
	ReliabilityBatteryReplaceBelowPercent  = 60.0
	ReliabilityStorageReplaceAtPercent     = 100.0
	ReliabilityWearMinSpanDays             = 14
	ReliabilityWearHorizonMonths           = 60.0
	ReliabilityDaysPerMonth                = 30.4375
	maxReliabilityWearReading              = 255.0
	reliabilityWearUnit                    = "percent"
	ReliabilityCauseModelForecast          = "model_forecast"
	ReliabilityCauseRecurrentFault         = "recurrent_fault"
	ReliabilityCauseDiagnosticFailure      = "diagnostic_failure"
	reliabilityMaxCausesPerHardwareSummary = 32
)

// reliabilityConditionCauses are the condition-rules.v1 signals that can
// raise a hardware wear or operational load issue.
var reliabilityConditionCauses = []string{
	"acpi_temperature_c", "available_spare", "battery_health", "corrected_memory_errors", "cpu_load", "critical_temperature_minutes",
	"critical_warning_flags", "cycle_count", "disk_used_percent", "error_log_entries", "failure_predicted",
	"gpu_temperature_c", "media_errors", "memory_pressure", "pending_sectors", "percentage_used",
	"reallocated_sectors", "temperature_c", "thermal_throttle", "uncorrectable_sectors", "uncorrected_memory_errors",
	"warning_temperature_minutes",
}

// ValidReliabilityCause reports whether cause is a condition signal or a
// layer cause.
func ValidReliabilityCause(cause string) bool {
	return slices.Contains(reliabilityConditionCauses, cause) || cause == ReliabilityCauseModelForecast ||
		cause == ReliabilityCauseRecurrentFault || cause == ReliabilityCauseDiagnosticFailure
}

// ReliabilityLayerCause is the cause for layers whose findings carry no
// condition signal. Wear and load layers return "" and record signals.
func ReliabilityLayerCause(layer ReliabilityLayer) string {
	switch layer {
	case ReliabilityForecast:
		return ReliabilityCauseModelForecast
	case ReliabilityFault:
		return ReliabilityCauseRecurrentFault
	case ReliabilityDiagnostic:
		return ReliabilityCauseDiagnosticFailure
	}
	return ""
}

// ReliabilityWearGauge describes one projected gauge. Falling gauges wear
// down toward the threshold; rising gauges wear up to it.
type ReliabilityWearGauge struct {
	Name      string
	Threshold float64
	Falling   bool
}

func ReliabilityWearGauges() [2]ReliabilityWearGauge {
	return [2]ReliabilityWearGauge{
		{Name: ReliabilityGaugeBatteryHealth, Threshold: ReliabilityBatteryReplaceBelowPercent, Falling: true},
		{Name: ReliabilityGaugeStorageEndurance, Threshold: ReliabilityStorageReplaceAtPercent},
	}
}

// ValidReliabilityWearReading reports whether value is a reading for a known gauge.
func ValidReliabilityWearReading(gauge string, value float64) bool {
	gauges := ReliabilityWearGauges()
	return slices.ContainsFunc(gauges[:], func(g ReliabilityWearGauge) bool { return g.Name == gauge }) &&
		!math.IsNaN(value) && value >= 0 && value <= maxReliabilityWearReading
}

type ReliabilityCauseV1 struct {
	Cause           string `json:"cause"`
	IssueDeviceDays int    `json:"issue_device_days"`
}

// ReliabilityHardwareV1 counts device-days on which any layer reported an
// issue in this hardware category, and the causes behind them. A device-day
// can carry several causes, so cause counts may sum to more than the total;
// an issue rolled up without a recorded cause adds to no cause.
type ReliabilityHardwareV1 struct {
	Category        string               `json:"category"`
	IssueDeviceDays int                  `json:"issue_device_days"`
	AffectedDevices int                  `json:"affected_devices"`
	Causes          []ReliabilityCauseV1 `json:"causes"`
}

// ReliabilityWearV1 projects months until the replacement threshold from each
// device's least-squares wear rate over the current window. Devices already
// past it count as 0 months; devices not wearing or slower than the horizon
// count as beyond it. Medians are over all measured devices.
type ReliabilityWearV1 struct {
	Gauge                    string   `json:"gauge"`
	Unit                     string   `json:"unit"`
	ReplacementThreshold     float64  `json:"replacement_threshold"`
	HorizonMonths            float64  `json:"horizon_months"`
	ReportingDevices         int      `json:"reporting_devices"`
	MeasuredDevices          int      `json:"measured_devices"`
	PastThresholdDevices     int      `json:"past_threshold_devices"`
	ProjectedDevices         int      `json:"projected_devices"`
	BeyondHorizonDevices     int      `json:"beyond_horizon_devices"`
	Status                   string   `json:"status"`
	MedianReading            *float64 `json:"median_reading"`
	MedianWearPerMonth       *float64 `json:"median_wear_per_month"`
	MedianMonthsToThreshold  *float64 `json:"median_months_to_threshold"`
	SoonestMonthsToThreshold *float64 `json:"soonest_months_to_threshold"`
}

type ReliabilityBreakdownV1 struct {
	Hardware []ReliabilityHardwareV1 `json:"hardware"`
	Wear     []ReliabilityWearV1     `json:"wear"`
}

func (b ReliabilityBreakdownV1) validate(r FleetReliabilityRequestV1, summary ReliabilitySummaryV1) error {
	if b.Hardware == nil || b.Wear == nil {
		return fmt.Errorf("breakdown hardware and wear are required")
	}
	for i, h := range b.Hardware {
		if !ValidReliabilityFailureMode(h.Category) || h.IssueDeviceDays < 1 || h.AffectedDevices < 1 ||
			h.AffectedDevices > h.IssueDeviceDays || h.IssueDeviceDays > summary.AnyIssue.IssueDeviceDays ||
			h.AffectedDevices > summary.AnyIssue.AffectedDevices || i > 0 && b.Hardware[i-1].Compare(h) >= 0 {
			return fmt.Errorf("invalid or unordered hardware breakdown")
		}
		if h.Causes == nil || len(h.Causes) > reliabilityMaxCausesPerHardwareSummary {
			return fmt.Errorf("invalid hardware causes")
		}
		for j, cause := range h.Causes {
			if !ValidReliabilityCause(cause.Cause) || cause.IssueDeviceDays < 1 || cause.IssueDeviceDays > h.IssueDeviceDays ||
				j > 0 && h.Causes[j-1].Compare(cause) >= 0 {
				return fmt.Errorf("invalid or unordered hardware cause")
			}
		}
	}
	gauges := ReliabilityWearGauges()
	last := -1
	for _, w := range b.Wear {
		index := slices.IndexFunc(gauges[:], func(g ReliabilityWearGauge) bool { return g.Name == w.Gauge })
		if index <= last {
			return fmt.Errorf("invalid or unordered wear gauge")
		}
		last = index
		if err := w.validate(r, gauges[index], summary); err != nil {
			return err
		}
	}
	return nil
}

func (w ReliabilityWearV1) validate(r FleetReliabilityRequestV1, gauge ReliabilityWearGauge, summary ReliabilitySummaryV1) error {
	if w.Unit != reliabilityWearUnit || w.ReplacementThreshold != gauge.Threshold || w.HorizonMonths != ReliabilityWearHorizonMonths ||
		w.ReportingDevices < 1 || w.ReportingDevices > summary.EnrolledDevices || w.MeasuredDevices > w.ReportingDevices ||
		w.PastThresholdDevices < 0 || w.ProjectedDevices < 0 || w.BeyondHorizonDevices < 0 ||
		w.PastThresholdDevices+w.ProjectedDevices+w.BeyondHorizonDevices != w.MeasuredDevices {
		return fmt.Errorf("invalid wear projection counts")
	}
	complete := w.MeasuredDevices >= r.MinCohortDevices && w.MeasuredDevices > 0
	if complete != (w.Status == ReliabilityComplete) || !complete && w.Status != ReliabilityInsufficientEvidence {
		return fmt.Errorf("invalid wear projection status")
	}
	months := func(v *float64) bool {
		return v == nil || !math.IsNaN(*v) && *v >= 0 && *v <= ReliabilityWearHorizonMonths
	}
	if !complete && (w.MedianReading != nil || w.MedianWearPerMonth != nil || w.MedianMonthsToThreshold != nil || w.SoonestMonthsToThreshold != nil) ||
		complete && (w.MedianReading == nil || w.MedianWearPerMonth == nil) ||
		complete && (w.SoonestMonthsToThreshold == nil) != (w.PastThresholdDevices+w.ProjectedDevices == 0) ||
		complete && (w.MedianMonthsToThreshold == nil) != ReliabilityMedianBeyondHorizon(w.BeyondHorizonDevices, w.MeasuredDevices) ||
		!months(w.MedianMonthsToThreshold) || !months(w.SoonestMonthsToThreshold) ||
		w.MedianReading != nil && !ValidReliabilityWearReading(w.Gauge, *w.MedianReading) ||
		w.MedianWearPerMonth != nil && (math.IsNaN(*w.MedianWearPerMonth) || math.IsInf(*w.MedianWearPerMonth, 0)) {
		return fmt.Errorf("invalid wear projection values")
	}
	return nil
}

// ReliabilityMedianBeyondHorizon reports whether the median of measured
// devices falls beyond the horizon. Beyond-horizon devices sort last; an even
// count averages the two middle devices.
func ReliabilityMedianBeyondHorizon(beyond, measured int) bool {
	return measured > 0 && beyond >= measured-measured/2
}

// Compare orders hardware categories by most issue days, then name.
func (h ReliabilityHardwareV1) Compare(other ReliabilityHardwareV1) int {
	if h.IssueDeviceDays != other.IssueDeviceDays {
		return other.IssueDeviceDays - h.IssueDeviceDays
	}
	return compareStrings(h.Category, other.Category)
}

// Compare orders causes by most issue days, then name.
func (c ReliabilityCauseV1) Compare(other ReliabilityCauseV1) int {
	if c.IssueDeviceDays != other.IssueDeviceDays {
		return other.IssueDeviceDays - c.IssueDeviceDays
	}
	return compareStrings(c.Cause, other.Cause)
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (b *ReliabilityBreakdownV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityBreakdownV1
	return decodeEnvelopeJSON(data, (*wire)(b), []string{"hardware", "wear"})
}

func (h *ReliabilityHardwareV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityHardwareV1
	return decodeEnvelopeJSON(data, (*wire)(h), []string{"category", "issue_device_days", "affected_devices", "causes"})
}

func (c *ReliabilityCauseV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityCauseV1
	return decodeEnvelopeJSON(data, (*wire)(c), []string{"cause", "issue_device_days"})
}

func (w *ReliabilityWearV1) UnmarshalJSON(data []byte) error {
	type wire ReliabilityWearV1
	nullable := []string{"median_reading", "median_wear_per_month", "median_months_to_threshold", "soonest_months_to_threshold"}
	return decodeEnvelopeJSON(data, (*wire)(w), append([]string{"gauge", "unit", "replacement_threshold", "horizon_months",
		"reporting_devices", "measured_devices", "past_threshold_devices", "projected_devices", "beyond_horizon_devices", "status"}, nullable...), nullable...)
}
