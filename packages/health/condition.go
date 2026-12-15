package health

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ConditionRulesVersion names the deterministic component-condition and
// operational-pressure checks. They compare reported counters against fixed
// thresholds, separate hardware wear from operational workload/thermal load,
// carry no probability or horizon, and never fabricate a model forecast.
const ConditionRulesVersion = "condition-rules.v1"

// Finding statuses. Info findings are context and never set the overall status.
const (
	ConditionHealthy  = "healthy"
	ConditionDegraded = "degraded"
	ConditionCritical = "critical"
	ConditionUnknown  = "unknown"
	ConditionInfo     = "info"
)

// Finding domains keep hardware wear/failure signals separate from operational
// workload and thermal pressure.
const (
	DomainHardwareWear        = "hardware_wear"
	DomainOperationalPressure = "operational_pressure"
)

// NVMe Critical Warning bitmask bits (log page 02h byte 0).
const (
	NVMeWarnSpareBelowThreshold = 1 << 0
	NVMeWarnTemperature         = 1 << 1
	NVMeWarnReliabilityDegraded = 1 << 2
	NVMeWarnMediaReadOnly       = 1 << 3
	NVMeWarnVolatileBackup      = 1 << 4
	NVMeWarnCriticalMask        = NVMeWarnSpareBelowThreshold | NVMeWarnReliabilityDegraded | NVMeWarnMediaReadOnly
)

// condition-rules.v1 thresholds.
const (
	BatteryDegradedBelowPercent = 80.0
	BatteryCriticalBelowPercent = 60.0
	WearDegradedAtPercent       = 80.0
	WearCriticalAtPercent       = 100.0

	// Operational & thermal thresholds (DomainOperationalPressure).
	SustainedCPUPercent        = 85.0
	SustainedMemoryDegradedPct = 90.0
	SustainedMemoryCriticalPct = 95.0
	DiskUsedDegradedPercent    = 85.0
	DiskUsedCriticalPercent    = 95.0
	SustainedACPITempDegradedC = 85.0
	SustainedACPITempCriticalC = 95.0
	SustainedGPUTempDegradedC  = 85.0
	SustainedGPUTempCriticalC  = 92.0
	DriveTempDegradedC         = 70.0
	DriveTempCriticalC         = 80.0
	// ThermalThrottleDegradedPercent flags any sample whose thermal zones
	// withheld processor performance; ThermalThrottleCriticalPercent flags a
	// sustained heavy throttle.
	ThermalThrottleDegradedPercent = 1.0
	ThermalThrottleCriticalPercent = 25.0

	// SustainedWindowMinSamples keeps a short burst from reading as sustained load.
	SustainedWindowMinSamples = 12
	// SustainedCPUMinSamples aliases SustainedWindowMinSamples for CPU checks.
	SustainedCPUMinSamples = SustainedWindowMinSamples
)

// MetricWindow summarizes one telemetry v2 metric across a retained window.
// Unknown/null samples are skipped for averages and never counted as zero.
type MetricWindow struct {
	Window        time.Duration
	Observed      int // samples that included this metric object (known or null)
	Samples       int // samples with a known non-nil value
	Average       *float64
	Peak          *float64
	Latest        *float64
	MissingReason string // last observed missing_reason when Samples == 0
}

// OperationalSummary aggregates operational and thermal metrics over one
// retained sample window.
type OperationalSummary struct {
	Window           time.Duration
	CPU              MetricWindow
	Memory           MetricWindow
	DiskUsed         MetricWindow
	ACPITemperatureC MetricWindow
	GPUTemperatureC  MetricWindow
	ThermalThrottle  MetricWindow
}

// OperationalSummaryFrom summarizes CPU, memory, fixed-volume space, ACPI
// thermal zone, GPU temperature and thermal throttle readings over a window
// of retained samples. Samples must be ordered oldest to newest so Latest
// reflects the newest value.
func OperationalSummaryFrom(window time.Duration, metrics []contracts.MetricsV2) OperationalSummary {
	return OperationalSummary{
		Window:           window,
		CPU:              metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.CPUUtilization }),
		Memory:           metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.MemoryPercent }),
		DiskUsed:         metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.DiskUsedPercent }),
		ACPITemperatureC: metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.TemperatureC }),
		GPUTemperatureC:  metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.GPUTemperatureC }),
		ThermalThrottle:  metricWindowFrom(window, metrics, func(m contracts.MetricsV2) *contracts.MetricV2 { return m.ThermalThrottlePercent }),
	}
}

func metricWindowFrom(window time.Duration, metrics []contracts.MetricsV2, pick func(contracts.MetricsV2) *contracts.MetricV2) MetricWindow {
	out := MetricWindow{Window: window}
	var sum, peak, latest float64
	for _, item := range metrics {
		m := pick(item)
		if m == nil {
			continue
		}
		out.Observed++
		if m.Value == nil {
			if m.MissingReason != "" {
				out.MissingReason = m.MissingReason
			}
			continue
		}
		v := *m.Value
		sum += v
		if out.Samples == 0 || v > peak {
			peak = v
		}
		latest = v
		out.Samples++
	}
	if out.Samples > 0 {
		avg := sum / float64(out.Samples)
		out.Average, out.Peak, out.Latest = &avg, &peak, &latest
		out.MissingReason = ""
	}
	return out
}

// StorageCounterDelta holds non-negative monotonic counter increases for one
// storage device over a retained window. Nil means fewer than two known
// readings were observed (never treated as zero).
type StorageCounterDelta struct {
	WarningTemperatureMinutes  *float64
	CriticalTemperatureMinutes *float64
	ErrorLogEntries            *float64
}

// StorageDeltasFrom computes earliest-to-latest non-negative counter deltas per
// storage device across chronological condition snapshots. Null readings are
// skipped; counter resets (latest < earliest) leave the delta nil.
func StorageDeltasFrom(conditions []*contracts.ConditionV1) map[string]StorageCounterDelta {
	type span struct {
		first, last float64
		count       int
	}
	type track struct {
		warnTemp, critTemp, errLog span
	}
	update := func(s *span, m *contracts.MetricV2) {
		if m == nil || m.Value == nil {
			return
		}
		v := *m.Value
		if s.count == 0 {
			s.first = v
		}
		s.last = v
		s.count++
	}
	delta := func(s span) *float64 {
		if s.count < 2 || s.last < s.first {
			return nil
		}
		d := s.last - s.first
		return &d
	}
	tracks := map[string]*track{}
	for _, c := range conditions {
		if c == nil {
			continue
		}
		for _, s := range c.Storage {
			t := tracks[s.ID]
			if t == nil {
				t = &track{}
				tracks[s.ID] = t
			}
			update(&t.warnTemp, s.WarningTemperatureMinutes)
			update(&t.critTemp, s.CriticalTemperatureMinutes)
			update(&t.errLog, s.ErrorLogEntries)
		}
	}
	out := make(map[string]StorageCounterDelta, len(tracks))
	for id, t := range tracks {
		out[id] = StorageCounterDelta{
			WarningTemperatureMinutes:  delta(t.warnTemp),
			CriticalTemperatureMinutes: delta(t.critTemp),
			ErrorLogEntries:            delta(t.errLog),
		}
	}
	return out
}

// ConditionInput supplies the latest condition block, optional operational
// metric window, and optional storage counter deltas.
type ConditionInput struct {
	Latest       *contracts.ConditionV1
	Operational  *OperationalSummary
	StorageDelta map[string]StorageCounterDelta
}

// ConditionFinding is one checked signal. Value is nil when the counter was
// not readable; MissingReason then says why.
type ConditionFinding struct {
	Component     string
	Kind          string // battery, storage, cpu, memory, disk, thermal or gpu
	Domain        string // DomainHardwareWear or DomainOperationalPressure
	Signal        string
	Label         string
	Value         *float64
	Unit          string
	MissingReason string
	Status        string
	Rule          string
}

// ConditionAssessment is the condition-rules.v1 result. Status reflects
// HardwareStatus so sustained operational load never impersonates hardware wear.
type ConditionAssessment struct {
	RulesVersion string
	// Reported is false when the sample had no condition block.
	Reported          bool
	Status            string
	HardwareStatus    string
	OperationalStatus string
	Findings          []ConditionFinding
}

// AssessCondition applies condition-rules.v1 to one sample's condition block
// and optional operational window. HardwareStatus and OperationalStatus are
// graded independently; Status mirrors HardwareStatus.
func AssessCondition(input ConditionInput) ConditionAssessment {
	out := ConditionAssessment{RulesVersion: ConditionRulesVersion, Reported: input.Latest != nil}
	if input.Latest != nil {
		batteries := append([]contracts.BatteryConditionV1(nil), input.Latest.Batteries...)
		sort.Slice(batteries, func(i, j int) bool { return batteries[i].ID < batteries[j].ID })
		for _, b := range batteries {
			out.Findings = append(out.Findings, batteryFindings(b)...)
		}
		storage := append([]contracts.StorageConditionV1(nil), input.Latest.Storage...)
		sort.Slice(storage, func(i, j int) bool { return storage[i].ID < storage[j].ID })
		for _, s := range storage {
			var delta StorageCounterDelta
			if input.StorageDelta != nil {
				delta = input.StorageDelta[s.ID]
			}
			out.Findings = append(out.Findings, storageFindings(s, delta)...)
		}
		if input.Latest.Memory != nil {
			out.Findings = append(out.Findings, memoryFindings(*input.Latest.Memory)...)
		}
	}
	if input.Operational != nil {
		out.Findings = append(out.Findings, operationalFindings(*input.Operational)...)
	}
	out.HardwareStatus = worstDomainStatus(out.Findings, DomainHardwareWear)
	out.OperationalStatus = worstDomainStatus(out.Findings, DomainOperationalPressure)
	out.Status = out.HardwareStatus
	return out
}

func worstDomainStatus(findings []ConditionFinding, domain string) string {
	status := ConditionUnknown
	rank := map[string]int{ConditionHealthy: 1, ConditionDegraded: 2, ConditionCritical: 3}
	for _, f := range findings {
		if f.Domain != domain {
			continue
		}
		if rank[f.Status] > rank[status] {
			status = f.Status
		}
	}
	return status
}

func finding(component, kind, domain, signal, label string, m *contracts.MetricV2, unit string) ConditionFinding {
	f := ConditionFinding{Component: component, Kind: kind, Domain: domain, Signal: signal, Label: label, Unit: unit, Status: ConditionUnknown}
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
	health := ConditionFinding{
		Component: b.ID, Kind: "battery", Domain: DomainHardwareWear, Signal: "battery_health", Label: "Battery health",
		Unit: "percent", Status: ConditionUnknown,
		Rule: fmt.Sprintf("Full-charge capacity as a share of design capacity: degraded below %g%%, critical below %g%%.", BatteryDegradedBelowPercent, BatteryCriticalBelowPercent),
	}
	if pct, ok := b.BatteryHealthPercent(); ok {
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
	cycles := finding(b.ID, "battery", DomainHardwareWear, "cycle_count", "Charge cycles", b.CycleCount, "count")
	cycles.Status, cycles.Rule = ConditionInfo, "Aging context only; cycle ratings differ by battery."
	if b.CycleCount == nil {
		return []ConditionFinding{health}
	}
	if cycles.Value == nil {
		cycles.Status = ConditionUnknown
	}
	return []ConditionFinding{health, cycles}
}

func storageFindings(s contracts.StorageConditionV1, delta StorageCounterDelta) []ConditionFinding {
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

	add(finding(s.ID, "storage", DomainHardwareWear, "failure_predicted", "Drive failure prediction", s.FailurePredicted, "flag"), s.FailurePredicted,
		func(v float64) string {
			if v >= 1 {
				return ConditionCritical
			}
			return ConditionHealthy
		}, "SATA/ATA drive failure prediction (IOCTL_STORAGE_PREDICT_FAILURE): critical when predicted.")

	add(finding(s.ID, "storage", DomainHardwareWear, "critical_warning_flags", "NVMe critical warning flags", s.CriticalWarningFlags, "bitmask"), s.CriticalWarningFlags,
		func(v float64) string {
			mask := uint8(v)
			if mask&NVMeWarnCriticalMask != 0 {
				return ConditionCritical
			}
			if mask != 0 {
				return ConditionDegraded
			}
			return ConditionHealthy
		}, "NVMe log page 02h bitmask: critical on spare/reliability/read-only bits, degraded on thermal or volatile-backup warning bits.")

	add(finding(s.ID, "storage", DomainHardwareWear, "percentage_used", "Rated endurance used", s.PercentageUsed, "percent"), s.PercentageUsed,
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
		f := finding(s.ID, "storage", DomainHardwareWear, "available_spare", "Available spare", s.AvailableSpare, "percent")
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

	add(finding(s.ID, "storage", DomainHardwareWear, "media_errors", "Media and integrity errors", s.MediaErrors, "count"), s.MediaErrors, nonzero, "Degraded when any error is recorded.")

	add(finding(s.ID, "storage", DomainHardwareWear, "critical_temperature_minutes", "Critical temperature time", s.CriticalTemperatureMinutes, "minutes"), s.CriticalTemperatureMinutes,
		func(v float64) string {
			if delta.CriticalTemperatureMinutes != nil && *delta.CriticalTemperatureMinutes > 0 {
				return ConditionCritical
			}
			if v > 0 {
				return ConditionDegraded
			}
			return ConditionHealthy
		}, "NVMe critical composite temperature time: critical when actively increasing, degraded when non-zero over lifetime.")

	add(finding(s.ID, "storage", DomainHardwareWear, "warning_temperature_minutes", "Warning temperature time", s.WarningTemperatureMinutes, "minutes"), s.WarningTemperatureMinutes,
		func(v float64) string {
			if delta.WarningTemperatureMinutes != nil && *delta.WarningTemperatureMinutes > 0 {
				return ConditionDegraded
			}
			if v > 0 {
				return ConditionInfo
			}
			return ConditionHealthy
		}, "NVMe warning composite temperature time: degraded when increasing over the window; historical non-zero time is context.")

	add(finding(s.ID, "storage", DomainHardwareWear, "error_log_entries", "NVMe error log entries", s.ErrorLogEntries, "count"), s.ErrorLogEntries,
		func(v float64) string {
			if delta.ErrorLogEntries != nil && *delta.ErrorLogEntries > 0 {
				return ConditionDegraded
			}
			if v > 0 {
				return ConditionInfo
			}
			return ConditionHealthy
		}, "NVMe controller error log entries: degraded when increasing over the window; lifetime total is context.")

	add(finding(s.ID, "storage", DomainHardwareWear, "reallocated_sectors", "Reallocated sectors (SMART 5)", s.ReallocatedSectors, "count"), s.ReallocatedSectors, nonzero, "Degraded when any sector has been reallocated.")
	add(finding(s.ID, "storage", DomainHardwareWear, "pending_sectors", "Pending sectors (SMART 197)", s.PendingSectors, "count"), s.PendingSectors, nonzero, "Degraded when any sector waits for reallocation.")
	add(finding(s.ID, "storage", DomainHardwareWear, "uncorrectable_sectors", "Uncorrectable sectors (SMART 198)", s.UncorrectableSectors, "count"), s.UncorrectableSectors, nonzero, "Degraded when any sector is uncorrectable.")
	add(finding(s.ID, "storage", DomainHardwareWear, "power_on_hours", "Power-on hours", s.PowerOnHours, "hours"), s.PowerOnHours, info, "Aging context only.")
	add(finding(s.ID, "storage", DomainHardwareWear, "unsafe_shutdowns", "Unsafe shutdowns", s.UnsafeShutdowns, "count"), s.UnsafeShutdowns, info, "Aging context only.")

	add(finding(s.ID, "storage", DomainOperationalPressure, "temperature_c", "Drive temperature", s.TemperatureC, "celsius"), s.TemperatureC,
		func(v float64) string {
			switch {
			case v >= DriveTempCriticalC:
				return ConditionCritical
			case v >= DriveTempDegradedC:
				return ConditionDegraded
			}
			return ConditionHealthy
		}, fmt.Sprintf("Thermal stress (operational, not wear): degraded from %g°C, critical from %g°C.", DriveTempDegradedC, DriveTempCriticalC))

	for i := range out {
		if out[i].Value == nil && out[i].Status == ConditionInfo {
			out[i].Status = ConditionUnknown
		}
	}
	return out
}

func memoryFindings(m contracts.MemoryConditionV1) []ConditionFinding {
	days := fmt.Sprintf("%g days", math.Round(float64(m.WindowHours)/24*10)/10)
	var out []ConditionFinding
	if m.UncorrectedErrors != nil {
		f := finding("memory", "memory", DomainHardwareWear, "uncorrected_memory_errors", "Uncorrected memory errors", m.UncorrectedErrors, "count")
		f.Rule = fmt.Sprintf("Fatal memory errors the OS recorded in the last %s (Windows WHEA-Logger event 46): critical when any is recorded.", days)
		if f.Value != nil {
			f.Status = ConditionHealthy
			if *f.Value > 0 {
				f.Status = ConditionCritical
			}
		}
		out = append(out, f)
	}
	if m.CorrectedErrors != nil {
		f := finding("memory", "memory", DomainHardwareWear, "corrected_memory_errors", "Corrected memory errors", m.CorrectedErrors, "count")
		f.Rule = fmt.Sprintf("Memory errors the hardware corrected in the last %s (Windows WHEA-Logger event 47): degraded when any is recorded.", days)
		if f.Value != nil {
			f.Status = ConditionHealthy
			if *f.Value > 0 {
				f.Status = ConditionDegraded
			}
		}
		out = append(out, f)
	}
	return out
}

func operationalFindings(op OperationalSummary) []ConditionFinding {
	var out []ConditionFinding
	if f, ok := thermalThrottleFinding(op.ThermalThrottle); ok {
		out = append(out, f)
	}
	if f, ok := sustainedAverageFinding("cpu", "cpu", "cpu_load", "Average CPU utilization", "percent", op.CPU, SustainedCPUPercent, 0,
		fmt.Sprintf("Workload, not hardware wear: degraded when the %s average is at least %g%% over %d or more samples.", humanWindow(op.CPU.Window), SustainedCPUPercent, SustainedWindowMinSamples)); ok {
		out = append(out, f)
	}
	if f, ok := sustainedAverageFinding("memory", "memory", "memory_pressure", "Average memory utilization", "percent", op.Memory, SustainedMemoryDegradedPct, SustainedMemoryCriticalPct,
		fmt.Sprintf("Operational memory pressure (not hardware wear): degraded from %g%%, critical from %g%% over %d or more samples.", SustainedMemoryDegradedPct, SustainedMemoryCriticalPct, SustainedWindowMinSamples)); ok {
		out = append(out, f)
	}
	if f, ok := latestThresholdFinding("disk", "disk", "disk_used_percent", "Fixed-volume space used", "percent", op.DiskUsed, DiskUsedDegradedPercent, DiskUsedCriticalPercent,
		fmt.Sprintf("Operational capacity risk (not hardware wear): degraded from %g%%, critical from %g%%.", DiskUsedDegradedPercent, DiskUsedCriticalPercent)); ok {
		out = append(out, f)
	}
	if f, ok := sustainedAverageFinding("thermal", "thermal", "acpi_temperature_c", "System thermal zone", "celsius", op.ACPITemperatureC, SustainedACPITempDegradedC, SustainedACPITempCriticalC,
		fmt.Sprintf("Sustained thermal load: degraded from %g°C, critical from %g°C over %d or more samples.", SustainedACPITempDegradedC, SustainedACPITempCriticalC, SustainedWindowMinSamples)); ok {
		out = append(out, f)
	}
	if f, ok := sustainedAverageFinding("gpu", "gpu", "gpu_temperature_c", "GPU temperature", "celsius", op.GPUTemperatureC, SustainedGPUTempDegradedC, SustainedGPUTempCriticalC,
		fmt.Sprintf("Sustained GPU thermal load: degraded from %g°C, critical from %g°C over %d or more samples.", SustainedGPUTempDegradedC, SustainedGPUTempCriticalC, SustainedWindowMinSamples)); ok {
		out = append(out, f)
	}
	return out
}

// thermalThrottleFinding grades the share of processor performance the
// thermal zones withheld. Any throttled sample is degraded; a heavy average
// over a sustained window is critical.
func thermalThrottleFinding(w MetricWindow) (ConditionFinding, bool) {
	if w.Observed == 0 {
		return ConditionFinding{}, false
	}
	f := ConditionFinding{Component: "cpu", Kind: "cpu", Domain: DomainOperationalPressure, Signal: "thermal_throttle",
		Label: "CPU thermal throttling", Unit: "percent", Status: ConditionUnknown,
		Rule: fmt.Sprintf("Performance withheld by ACPI passive cooling: degraded when any sample is throttled by %g%% or more, critical when the %s average is at least %g%% over %d or more samples.",
			ThermalThrottleDegradedPercent, humanWindow(w.Window), ThermalThrottleCriticalPercent, SustainedWindowMinSamples)}
	if w.Peak == nil {
		f.MissingReason = w.MissingReason
		if f.MissingReason == "" {
			f.MissingReason = "sensor_unavailable"
		}
		return f, true
	}
	shown := math.Round(*w.Peak*10) / 10
	f.Value = &shown
	switch {
	case w.Samples >= SustainedWindowMinSamples && *w.Average >= ThermalThrottleCriticalPercent:
		f.Status = ConditionCritical
	case *w.Peak >= ThermalThrottleDegradedPercent:
		f.Status = ConditionDegraded
	default:
		f.Status = ConditionHealthy
	}
	return f, true
}

func sustainedAverageFinding(component, kind, signal, label, unit string, w MetricWindow, degradedAt, criticalAt float64, rule string) (ConditionFinding, bool) {
	if w.Observed == 0 {
		return ConditionFinding{}, false
	}
	f := ConditionFinding{Component: component, Kind: kind, Domain: DomainOperationalPressure, Signal: signal, Label: label, Unit: unit, Status: ConditionUnknown, Rule: rule}
	if w.Average == nil {
		f.MissingReason = w.MissingReason
		if f.MissingReason == "" {
			f.MissingReason = "sensor_unavailable"
		}
		return f, true
	}
	shown := math.Round(*w.Average*10) / 10
	f.Value = &shown
	switch {
	case w.Samples < SustainedWindowMinSamples:
		f.Status = ConditionInfo
	case criticalAt > 0 && *w.Average >= criticalAt:
		f.Status = ConditionCritical
	case *w.Average >= degradedAt:
		f.Status = ConditionDegraded
	default:
		f.Status = ConditionHealthy
	}
	return f, true
}

func latestThresholdFinding(component, kind, signal, label, unit string, w MetricWindow, degradedAt, criticalAt float64, rule string) (ConditionFinding, bool) {
	if w.Observed == 0 {
		return ConditionFinding{}, false
	}
	f := ConditionFinding{Component: component, Kind: kind, Domain: DomainOperationalPressure, Signal: signal, Label: label, Unit: unit, Status: ConditionUnknown, Rule: rule}
	if w.Latest == nil {
		f.MissingReason = w.MissingReason
		if f.MissingReason == "" {
			f.MissingReason = "sensor_unavailable"
		}
		return f, true
	}
	shown := math.Round(*w.Latest*10) / 10
	f.Value = &shown
	switch {
	case *w.Latest >= criticalAt:
		f.Status = ConditionCritical
	case *w.Latest >= degradedAt:
		f.Status = ConditionDegraded
	default:
		f.Status = ConditionHealthy
	}
	return f, true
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
	if d <= 0 {
		return "window"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return d.String()
}
