package health

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ConditionRulesVersion names the deterministic component-condition checks.
// They compare reported counters with fixed thresholds. They are not a trained
// forecast, carry no probability or horizon, and never change the model-based
// HealthV2 verdict that AssessHealth assigns.
const ConditionRulesVersion = "condition-rules.v1"

// Finding statuses. Info findings are context and never set the overall status.
const (
	ConditionHealthy  = "healthy"
	ConditionDegraded = "degraded"
	ConditionCritical = "critical"
	ConditionUnknown  = "unknown"
	ConditionInfo     = "info"
)

// condition-rules.v1 thresholds.
const (
	BatteryDegradedBelowPercent = 80.0
	BatteryCriticalBelowPercent = 60.0
	WearDegradedAtPercent       = 80.0
	WearCriticalAtPercent       = 100.0
	SustainedCPUPercent         = 85.0
	// SustainedCPUMinSamples keeps a short burst from reading as sustained load.
	SustainedCPUMinSamples = 12
)

// CPULoad summarizes CPU utilization over a window of retained samples.
type CPULoad struct {
	Window  time.Duration
	Samples int // samples with a known CPU value
	Average *float64
	Peak    *float64
}

// CPULoadFrom averages the known CPU utilization values. Unknown values are
// skipped, never counted as zero.
func CPULoadFrom(window time.Duration, metrics []contracts.MetricsV2) CPULoad {
	load := CPULoad{Window: window}
	var sum, peak float64
	for _, m := range metrics {
		if m.CPUUtilization == nil || m.CPUUtilization.Value == nil {
			continue
		}
		v := *m.CPUUtilization.Value
		sum += v
		if load.Samples == 0 || v > peak {
			peak = v
		}
		load.Samples++
	}
	if load.Samples > 0 {
		avg := sum / float64(load.Samples)
		load.Average, load.Peak = &avg, &peak
	}
	return load
}

// ConditionFinding is one checked signal. Value is nil when the counter was
// not readable; MissingReason then says why.
type ConditionFinding struct {
	Component     string
	Kind          string // battery, storage or cpu
	Signal        string
	Label         string
	Value         *float64
	Unit          string
	MissingReason string
	Status        string
	Rule          string
}

// ConditionAssessment is the condition-rules.v1 result for one sample.
type ConditionAssessment struct {
	RulesVersion string
	// Reported is false when the sample had no condition block.
	Reported bool
	Status   string
	Findings []ConditionFinding
}

// AssessCondition applies condition-rules.v1 to one sample's condition block
// and an optional CPU load window. The overall status is the worst graded
// finding; with no readable graded signal it is unknown.
func AssessCondition(condition *contracts.ConditionV1, cpu *CPULoad) ConditionAssessment {
	out := ConditionAssessment{RulesVersion: ConditionRulesVersion, Reported: condition != nil}
	if condition != nil {
		batteries := append([]contracts.BatteryConditionV1(nil), condition.Batteries...)
		sort.Slice(batteries, func(i, j int) bool { return batteries[i].ID < batteries[j].ID })
		for _, b := range batteries {
			out.Findings = append(out.Findings, batteryFindings(b)...)
		}
		storage := append([]contracts.StorageConditionV1(nil), condition.Storage...)
		sort.Slice(storage, func(i, j int) bool { return storage[i].ID < storage[j].ID })
		for _, s := range storage {
			out.Findings = append(out.Findings, storageFindings(s)...)
		}
	}
	if cpu != nil {
		out.Findings = append(out.Findings, cpuFinding(*cpu))
	}
	out.Status = ConditionUnknown
	rank := map[string]int{ConditionHealthy: 1, ConditionDegraded: 2, ConditionCritical: 3}
	for _, f := range out.Findings {
		if rank[f.Status] > rank[out.Status] {
			out.Status = f.Status
		}
	}
	return out
}

func finding(component, kind, signal, label string, m *contracts.MetricV2, unit string) ConditionFinding {
	f := ConditionFinding{Component: component, Kind: kind, Signal: signal, Label: label, Unit: unit, Status: ConditionUnknown}
	if m != nil {
		f.Unit = m.Unit
		if m.Value != nil {
			v := *m.Value
			f.Value = &v
		} else {
			f.MissingReason = m.MissingReason
		}
	}
	return f
}

func batteryFindings(b contracts.BatteryConditionV1) []ConditionFinding {
	health := ConditionFinding{Component: b.ID, Kind: "battery", Signal: "battery_health", Label: "Battery health",
		Unit: "percent", Status: ConditionUnknown,
		Rule: fmt.Sprintf("Full-charge capacity as a share of design capacity: degraded below %g%%, critical below %g%%.", BatteryDegradedBelowPercent, BatteryCriticalBelowPercent)}
	if pct, ok := b.BatteryHealthPercent(); ok {
		// Grade the exact share; round only the displayed value.
		shown := math.Round(pct*10) / 10
		health.Value = &shown
		switch {
		case pct < BatteryCriticalBelowPercent:
			health.Status = ConditionCritical
		case pct < BatteryDegradedBelowPercent:
			health.Status = ConditionDegraded
		default:
			health.Status = ConditionHealthy
		}
	} else {
		health.MissingReason = firstMissing(b.FullChargeCapacity, b.DesignCapacity)
	}
	cycles := finding(b.ID, "battery", "cycle_count", "Charge cycles", b.CycleCount, "count")
	cycles.Status, cycles.Rule = ConditionInfo, "Context only; cycle ratings differ by battery."
	if b.CycleCount == nil {
		return []ConditionFinding{health}
	}
	return []ConditionFinding{health, cycles}
}

func storageFindings(s contracts.StorageConditionV1) []ConditionFinding {
	var out []ConditionFinding
	add := func(f ConditionFinding, m *contracts.MetricV2, grade func(v float64) string, rule string) {
		if m == nil {
			return
		}
		f.Rule = rule
		if f.Value != nil {
			f.Status = grade(*f.Value)
		}
		out = append(out, f)
	}
	nonzero := func(v float64) string {
		if v > 0 {
			return ConditionDegraded
		}
		return ConditionHealthy
	}
	info := func(float64) string { return ConditionInfo }
	add(finding(s.ID, "storage", "failure_predicted", "Drive failure prediction", s.FailurePredicted, "flag"), s.FailurePredicted,
		func(v float64) string {
			if v >= 1 {
				return ConditionCritical
			}
			return ConditionHealthy
		}, "The drive's own prediction: critical when it predicts failure.")
	add(finding(s.ID, "storage", "critical_warning_flags", "NVMe critical warning flags", s.CriticalWarningFlags, "bitmask"), s.CriticalWarningFlags,
		func(v float64) string {
			bits := uint8(v)
			if bits&0x0D != 0 {
				return ConditionCritical
			}
			if bits != 0 {
				return ConditionDegraded
			}
			return ConditionHealthy
		}, "NVMe Critical Warning byte: critical on spare/reliability/read-only bits (0, 2, 3), degraded on thermal or volatile-backup bits.")
	add(finding(s.ID, "storage", "percentage_used", "Rated endurance used", s.PercentageUsed, "percent"), s.PercentageUsed,
		func(v float64) string {
			switch {
			case v >= WearCriticalAtPercent:
				return ConditionCritical
			case v >= WearDegradedAtPercent:
				return ConditionDegraded
			}
			return ConditionHealthy
		}, fmt.Sprintf("NVMe Percentage Used: degraded from %g%%, critical from %g%%.", WearDegradedAtPercent, WearCriticalAtPercent))
	if s.AvailableSpare != nil {
		f := finding(s.ID, "storage", "available_spare", "Available spare", s.AvailableSpare, "percent")
		f.Rule = "Critical below the drive's own spare threshold."
		var threshold *float64
		if s.AvailableSpareThreshold != nil {
			threshold = s.AvailableSpareThreshold.Value
		}
		switch {
		case f.Value == nil:
		case threshold == nil:
			f.Status, f.Rule = ConditionInfo, "The drive did not report its spare threshold, so spare is context only."
		case *f.Value < *threshold:
			f.Status = ConditionCritical
		default:
			f.Status = ConditionHealthy
		}
		out = append(out, f)
	}
	add(finding(s.ID, "storage", "media_errors", "Media and integrity errors", s.MediaErrors, "count"), s.MediaErrors, nonzero, "Degraded when any error is recorded.")
	add(finding(s.ID, "storage", "reallocated_sectors", "Reallocated sectors (SMART 5)", s.ReallocatedSectors, "count"), s.ReallocatedSectors, nonzero, "Degraded when any sector has been reallocated.")
	add(finding(s.ID, "storage", "pending_sectors", "Pending sectors (SMART 197)", s.PendingSectors, "count"), s.PendingSectors, nonzero, "Degraded when any sector waits for reallocation.")
	add(finding(s.ID, "storage", "uncorrectable_sectors", "Uncorrectable sectors (SMART 198)", s.UncorrectableSectors, "count"), s.UncorrectableSectors, nonzero, "Degraded when any sector is uncorrectable.")
	add(finding(s.ID, "storage", "power_on_hours", "Power-on hours", s.PowerOnHours, "hours"), s.PowerOnHours, info, "Context only.")
	add(finding(s.ID, "storage", "unsafe_shutdowns", "Unsafe shutdowns", s.UnsafeShutdowns, "count"), s.UnsafeShutdowns, info, "Context only.")
	add(finding(s.ID, "storage", "temperature_c", "Drive temperature", s.TemperatureC, "celsius"), s.TemperatureC, info, "Context only; safe limits differ by drive.")
	for i := range out {
		if out[i].Value == nil && out[i].Status == ConditionInfo {
			out[i].Status = ConditionUnknown
		}
	}
	return out
}

func cpuFinding(load CPULoad) ConditionFinding {
	f := ConditionFinding{Component: "cpu", Kind: "cpu", Signal: "cpu_load", Label: "Average CPU utilization",
		Unit: "percent", Status: ConditionUnknown,
		Rule: fmt.Sprintf("Workload, not hardware wear: degraded when the %s average is at least %g%% over %d or more samples.", humanWindow(load.Window), SustainedCPUPercent, SustainedCPUMinSamples)}
	if load.Average == nil {
		f.MissingReason = "sensor_unavailable"
		return f
	}
	shown := math.Round(*load.Average*10) / 10
	f.Value = &shown
	switch {
	case load.Samples < SustainedCPUMinSamples:
		f.Status = ConditionInfo
	case *load.Average >= SustainedCPUPercent:
		f.Status = ConditionDegraded
	default:
		f.Status = ConditionHealthy
	}
	return f
}

func firstMissing(metrics ...*contracts.MetricV2) string {
	for _, m := range metrics {
		if m != nil && m.Value == nil && m.MissingReason != "" {
			return m.MissingReason
		}
	}
	return "sensor_unavailable"
}

func humanWindow(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return d.String()
}
