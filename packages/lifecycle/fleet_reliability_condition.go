package lifecycle

import (
	"slices"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// AddReliabilityFinding merges one finding into a layer result. An issue in
// a valid failure mode records the mode and, when given, the cause.
func AddReliabilityFinding(e ReliabilityDayEvidence, layer c.ReliabilityLayer, issue bool, mode, cause string) {
	result := e[layer]
	result.Issue = result.Issue || issue
	if issue && c.ValidReliabilityFailureMode(mode) {
		if !slices.Contains(result.FailureModes, mode) {
			result.FailureModes = append(result.FailureModes, mode)
			slices.Sort(result.FailureModes)
		}
		if c.ValidReliabilityCause(cause) && !slices.Contains(result.Causes[mode], cause) {
			if result.Causes == nil {
				result.Causes = make(map[string][]string)
			}
			result.Causes[mode] = append(result.Causes[mode], cause)
			slices.Sort(result.Causes[mode])
		}
	}
	e[layer] = result
}

// ReliabilityConditionFinding maps a graded condition-rules.v1 finding to its
// layer, issue flag and failure mode. Unknown and informational findings
// give ok false.
func ReliabilityConditionFinding(f health.ConditionFinding) (layer c.ReliabilityLayer, issue bool, mode string, ok bool) {
	issue = f.Status == health.ConditionDegraded || f.Status == health.ConditionCritical
	if !issue && f.Status != health.ConditionHealthy {
		return "", false, "", false
	}
	layer = c.ReliabilityLoad
	if f.Domain == health.DomainHardwareWear {
		layer = c.ReliabilityWear
	}
	mode = f.Kind
	if mode == "disk" {
		mode = "storage"
	}
	return layer, issue, mode, true
}

// ReliabilityWearReadings returns the wear gauges in one assessment: the
// lowest battery health and the highest NVMe endurance used.
func ReliabilityWearReadings(assessment health.ConditionAssessment) map[string]float64 {
	readings := make(map[string]float64)
	for _, f := range assessment.Findings {
		if f.Value == nil {
			continue
		}
		gauge := ""
		switch f.Signal {
		case "battery_health":
			gauge = c.ReliabilityGaugeBatteryHealth
		case "percentage_used":
			gauge = c.ReliabilityGaugeStorageEndurance
		default:
			continue
		}
		prior, seen := readings[gauge]
		worse := gauge == c.ReliabilityGaugeBatteryHealth && *f.Value < prior || gauge == c.ReliabilityGaugeStorageEndurance && *f.Value > prior
		if (!seen || worse) && c.ValidReliabilityWearReading(gauge, *f.Value) {
			readings[gauge] = *f.Value
		}
	}
	return readings
}
