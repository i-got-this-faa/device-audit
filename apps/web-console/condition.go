package webconsole

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// CPU windows read for the condition view. Each read stops after
// conditionHistoryPages pages and is then reported as partial.
const (
	ConditionShortWindow  = time.Hour
	ConditionLongWindow   = 24 * time.Hour
	conditionHistoryPages = 60
)

var conditionStatusLabels = map[string]string{
	// Only reported readings are judged, so a clean result is "within limits".
	health.ConditionHealthy: "Within limits", health.ConditionDegraded: "Degraded", health.ConditionCritical: "Critical",
	health.ConditionUnknown: "Unknown", health.ConditionInfo: "Context",
}

// ConditionRow is one checked counter.
type ConditionRow struct {
	Label, Value, Unit  string
	Known               bool
	Status, StatusLabel string
	Rule, Missing       string
}

// ConditionGroup is one component: a battery, a drive or an operational/thermal source.
type ConditionGroup struct {
	Kind, Domain, Title, Subtitle string
	Status, StatusLabel           string
	Rows                          []ConditionRow
}

// CPUWindow is the CPU utilization average over one window.
type CPUWindow struct {
	Label, Average, Peak string
	Known, Partial       bool
	Samples              int
}

// ConditionView is the rule-based component condition of one device. State is
// ready, not-reported (the latest sample carries no condition block),
// no-sample or error.
type ConditionView struct {
	State, RulesVersion                       string
	Status, StatusLabel                       string
	OperationalStatus, OperationalStatusLabel string
	SampleAt                                  string
	FixtureSource, Stale                      bool
	Groups                                    []ConditionGroup
	CPUShort, CPULong                         CPUWindow
}

// ConditionSummary is the workspace's one-line condition for a device.
type ConditionSummary struct {
	Reported            bool
	BatteryGraded       bool
	StorageGraded       bool
	Status, StatusLabel string
	Chip                string // roster label for a degraded or critical device
	BatteryHealth       string // "78%" or empty
	BatteryHealthVal    *float64
	Wear                string // worst NVMe percentage used, or empty
	WearVal             *float64
	TopSignal           string // highest-severity active S/A/B-tier signal label
	TopSignalID         string // signal key (e.g. "failure_predicted")
	TopSignalTier       string // "S", "A", or "B"
	// ActiveSignals is ordered worst first: critical before degraded, then
	// by tier and label.
	ActiveSignals []ConditionSignalHit
	// MemoryErrors is the latest sample's OS-reported memory error block, or
	// nil when the endpoint sent none. Nil never means error-free.
	MemoryErrors *MemoryErrorSummary
	// Subsystems has one entry per SubsystemOrder key.
	Subsystems []SubsystemState
}

// ConditionAssessmentReader optionally supplies the controller's exact
// condition-rules.v1 assessment (including 24h storage counter deltas)
// so console views cannot diverge from controller grading.
type ConditionAssessmentReader interface {
	DeviceConditionAssessment(ctx context.Context, deviceID string, asOf time.Time) (health.ConditionAssessment, error)
}

// ConditionSignalHit records one active hardware or operational signal on a device.
type ConditionSignalHit struct {
	Signal string
	Label  string
	Tier   string // "S", "A", or "B"
	Status string // "critical" or "degraded"
}

// MemoryErrorSummary counts the memory errors the operating system recorded
// in the WindowHours before collection. A nil count was not readable.
type MemoryErrorSummary struct {
	WindowHours            int
	Corrected, Uncorrected *float64
}

// SubsystemOrder is the fixed order of the dashboard subsystems.
var SubsystemOrder = []string{"battery", "storage", "disk", "ram", "cpu", "thermal", "gpu"}

// SubsystemState is one dashboard subsystem of one device's latest sample.
// Reported means the sample carries any reading for the subsystem. Checked
// means it carries the reading the subsystem's signals are graded from: the
// thermal throttle metric for cpu, a memory error counter for ram or a graded
// storage reading. Otherwise Checked equals Reported. Status is critical or degraded
// when one of the subsystem's signals is active, healthy when it was checked
// and no signal is active, and unknown otherwise.
type SubsystemState struct {
	Key               string
	Reported, Checked bool
	Status            string
	// TopSignal is the label of the subsystem's worst active signal, or empty.
	TopSignal string `json:",omitempty"`
}

// signalSubsystem maps a dashboard signal to the subsystem it flags.
func signalSubsystem(signal string) string {
	switch signal {
	case "battery_health":
		return "battery"
	case "failure_predicted", "reallocated_sectors", "pending_sectors", "percentage_used",
		"available_spare", "media_errors", "uncorrectable_sectors", "critical_warning_flags",
		"warning_temperature_minutes", "critical_temperature_minutes", "error_log_entries":
		return "storage"
	case "disk_used_percent":
		return "disk"
	case "corrected_memory_errors", "uncorrected_memory_errors":
		return "ram"
	case "thermal_throttle":
		return "cpu"
	case "acpi_temperature_c":
		return "thermal"
	case "gpu_temperature_c", "gpu_utilization":
		return "gpu"
	}
	return ""
}

// hardwareSignalMeta labels and tiers every dashboard signal. S marks wear or
// failure evidence that predicts replacement, A error counters, warnings and
// active throttling, and B operational load.
var hardwareSignalMeta = map[string]struct {
	label string
	tier  string
}{
	"failure_predicted":            {"Failure predicted", "S"},
	"reallocated_sectors":          {"Reallocated sectors", "S"},
	"pending_sectors":              {"Pending sectors", "S"},
	"percentage_used":              {"SSD endurance used", "S"},
	"available_spare":              {"NVMe spare low", "S"},
	"battery_health":               {"Battery capacity worn", "S"},
	"uncorrected_memory_errors":    {"Uncorrected memory errors", "S"},
	"media_errors":                 {"NVMe media errors", "A"},
	"uncorrectable_sectors":        {"Uncorrectable sectors", "A"},
	"critical_warning_flags":       {"NVMe critical warning", "A"},
	"warning_temperature_minutes":  {"Drive warning temp", "A"},
	"critical_temperature_minutes": {"Drive critical temp", "A"},
	"error_log_entries":            {"NVMe error log", "A"},
	"corrected_memory_errors":      {"Corrected memory errors", "A"},
	"thermal_throttle":             {"CPU thermal throttling", "A"},
	"disk_used_percent":            {"Disk almost full", "B"},
	"acpi_temperature_c":           {"System running hot", "B"},
	"gpu_temperature_c":            {"GPU running hot", "B"},
	"gpu_utilization":              {"High GPU load", "B"},
}

func signalPriority(hit ConditionSignalHit) int {
	p := 0
	if hit.Status == health.ConditionCritical {
		p += 10
	}
	switch hit.Tier {
	case "S":
		p += 3
	case "A":
		p += 2
	case "B":
		p += 1
	}
	return p
}

// SummarizeCondition grades a latest sample's condition block with
// condition-rules.v1 and checks the latest thermal throttle, disk space,
// system temperature and GPU readings against the same rules' thresholds.
// CPU is flagged only by thermal throttling and RAM only by OS-reported memory
// errors; utilization alone never flags either.
func SummarizeCondition(latest *contracts.LatestSampleV1) ConditionSummary {
	s := ConditionSummary{Status: health.ConditionUnknown, StatusLabel: "Not reported"}
	if latest == nil {
		s.Subsystems = subsystemStates(nil, nil)
		return s
	}
	seen := map[string]ConditionSignalHit{}
	addHit := func(signal, status string) {
		meta, ok := hardwareSignalMeta[signal]
		if !ok {
			return
		}
		prev, exists := seen[signal]
		if !exists || (prev.Status != health.ConditionCritical && status == health.ConditionCritical) {
			seen[signal] = ConditionSignalHit{Signal: signal, Label: meta.label, Tier: meta.tier, Status: status}
		}
	}

	if latest.Condition != nil {
		a := health.AssessCondition(health.ConditionInput{Latest: latest.Condition})
		s.Reported = true
		s.Status = a.Status
		s.StatusLabel = conditionStatusLabels[a.Status]
		switch a.Status {
		case health.ConditionCritical:
			s.Chip = "Condition critical"
		case health.ConditionDegraded:
			s.Chip = "Condition degraded"
		}
		worstWear := -1.0
		for _, f := range a.Findings {
			if f.Domain == health.DomainHardwareWear &&
				(f.Status == health.ConditionHealthy || f.Status == health.ConditionDegraded || f.Status == health.ConditionCritical) {
				switch f.Kind {
				case "battery":
					s.BatteryGraded = true
				case "storage":
					s.StorageGraded = true
				}
			}
			if f.Value != nil {
				switch f.Signal {
				case "battery_health":
					if s.BatteryHealth == "" {
						v := *f.Value
						s.BatteryHealth = compactNumber(v) + "%"
						s.BatteryHealthVal = &v
					}
				case "percentage_used":
					worstWear = max(worstWear, *f.Value)
				}
			}
			if f.Status == health.ConditionCritical || f.Status == health.ConditionDegraded {
				addHit(f.Signal, f.Status)
			}
		}
		if worstWear >= 0 {
			s.Wear = compactNumber(worstWear) + "%"
			v := worstWear
			s.WearVal = &v
		}
		if m := latest.Condition.Memory; m != nil {
			s.MemoryErrors = &MemoryErrorSummary{WindowHours: m.WindowHours, Corrected: knownCopy(m.CorrectedErrors), Uncorrected: knownCopy(m.UncorrectedErrors)}
		}
	}

	// Latest-sample thresholds from condition-rules.v1.
	m := latest.Metrics
	grade := func(signal string, metric *contracts.MetricV2, degradedAt, criticalAt float64) {
		if v, ok := knownValue(metric); ok {
			switch {
			case v >= criticalAt:
				addHit(signal, health.ConditionCritical)
			case v >= degradedAt:
				addHit(signal, health.ConditionDegraded)
			}
		}
	}
	grade("thermal_throttle", m.ThermalThrottlePercent, health.ThermalThrottleDegradedPercent, health.ThermalThrottleCriticalPercent)
	grade("disk_used_percent", m.DiskUsedPercent, health.DiskUsedDegradedPercent, health.DiskUsedCriticalPercent)
	grade("acpi_temperature_c", m.TemperatureC, health.SustainedACPITempDegradedC, health.SustainedACPITempCriticalC)
	grade("gpu_temperature_c", m.GPUTemperatureC, health.SustainedGPUTempDegradedC, health.SustainedGPUTempCriticalC)
	if v, ok := knownValue(m.GPUUtilization); ok && v >= 90 {
		addHit("gpu_utilization", health.ConditionDegraded)
	}

	for _, hit := range seen {
		s.ActiveSignals = append(s.ActiveSignals, hit)
	}
	sort.Slice(s.ActiveSignals, func(i, j int) bool {
		a, b := s.ActiveSignals[i], s.ActiveSignals[j]
		if pa, pb := signalPriority(a), signalPriority(b); pa != pb {
			return pa > pb
		}
		return a.Label < b.Label
	})
	if len(s.ActiveSignals) > 0 {
		top := s.ActiveSignals[0]
		s.TopSignal, s.TopSignalID, s.TopSignalTier = top.Label, top.Signal, top.Tier
	}
	s.Subsystems = subsystemStates(latest, &s)
	return s
}

// subsystemStates grades every SubsystemOrder key for one sample from the
// summary's active signals. A nil latest reports nothing.
func subsystemStates(latest *contracts.LatestSampleV1, s *ConditionSummary) []SubsystemState {
	rank := map[string]int{health.ConditionDegraded: 1, health.ConditionCritical: 2}
	flagged, top := map[string]string{}, map[string]string{}
	if s != nil {
		// ActiveSignals is ordered worst first, so the first hit per key is its top signal.
		for _, hit := range s.ActiveSignals {
			key := signalSubsystem(hit.Signal)
			if key == "" {
				continue
			}
			if top[key] == "" {
				top[key] = hit.Label
			}
			if rank[hit.Status] > rank[flagged[key]] {
				flagged[key] = hit.Status
			}
		}
	}
	out := make([]SubsystemState, 0, len(SubsystemOrder))
	for _, key := range SubsystemOrder {
		state := SubsystemState{Key: key, Status: health.ConditionUnknown, TopSignal: top[key]}
		if latest != nil {
			m, c := latest.Metrics, latest.Condition
			has := func(metric *contracts.MetricV2) bool { _, ok := knownValue(metric); return ok }
			switch key {
			case "battery":
				state.Reported = s.BatteryHealthVal != nil
			case "storage":
				state.Reported = c != nil && len(c.Storage) > 0
				state.Checked = s.StorageGraded
			case "disk":
				state.Reported = has(m.DiskUsedPercent)
			case "ram":
				state.Checked = s.MemoryErrors != nil && (s.MemoryErrors.Corrected != nil || s.MemoryErrors.Uncorrected != nil)
				state.Reported = has(m.MemoryPercent) || (c != nil && c.Memory != nil)
			case "cpu":
				state.Checked = has(m.ThermalThrottlePercent)
				state.Reported = has(m.CPUUtilization) || state.Checked
			case "thermal":
				state.Reported = has(m.TemperatureC)
			case "gpu":
				state.Reported = has(m.GPUUtilization) || has(m.GPUTemperatureC)
			}
			if key != "ram" && key != "cpu" && key != "storage" {
				state.Checked = state.Reported
			}
		}
		switch {
		case flagged[key] != "":
			state.Status = flagged[key]
		case state.Checked:
			state.Status = health.ConditionHealthy
		}
		out = append(out, state)
	}
	return out
}

func knownValue(m *contracts.MetricV2) (float64, bool) {
	if m == nil || m.Value == nil {
		return 0, false
	}
	return *m.Value, true
}

func knownCopy(m *contracts.MetricV2) *float64 {
	if v, ok := knownValue(m); ok {
		return &v
	}
	return nil
}

// DeviceCondition reads the latest sample and the CPU history windows and
// applies condition-rules.v1. It returns the error of a failed read for
// logging; the view then says so and shows no counters.
func DeviceCondition(ctx context.Context, reader DeviceReader, deviceID string, now time.Time) (*ConditionView, error) {
	view, _, _, err := deviceConditionDetailed(ctx, reader, deviceID, now)
	return view, err
}

func deviceConditionDetailed(ctx context.Context, reader DeviceReader, deviceID string, now time.Time) (*ConditionView, *contracts.LatestSampleV1, *health.ConditionAssessment, error) {
	view := &ConditionView{RulesVersion: health.ConditionRulesVersion}
	state, err := reader.DeviceState(ctx, deviceID)
	if err != nil {
		view.State = "error"
		return view, nil, nil, err
	}
	if state.Latest == nil {
		view.State = "no-sample"
		return view, nil, nil, nil
	}
	view.SampleAt, view.FixtureSource = utc(state.Latest.CollectedAt), state.Latest.Source != "endpoint"
	view.Stale = state.Latest.CollectedAt.After(now) || now.Sub(state.Latest.CollectedAt) >= health.MaxEvidenceAge
	short, _, _, _, err := operationalWindow(ctx, reader, deviceID, now, ConditionShortWindow)
	if err != nil {
		view.State = "error"
		return view, state.Latest, nil, err
	}
	long, longOp, longConditions, lastSeq, err := operationalWindow(ctx, reader, deviceID, now, ConditionLongWindow)
	if err != nil {
		view.State = "error"
		return view, state.Latest, nil, err
	}
	// Point-in-time fixed-volume capacity must always reflect the newest sample
	// even when a 24h ascending history read stops at conditionHistoryPages.
	if m := state.Latest.Metrics.DiskUsedPercent; m != nil {
		if longOp.DiskUsed.Observed == 0 {
			longOp.DiskUsed.Observed = 1
		}
		if m.Value != nil {
			v := *m.Value
			longOp.DiskUsed.Latest = &v
			longOp.DiskUsed.MissingReason = ""
			if longOp.DiskUsed.Samples == 0 {
				longOp.DiskUsed.Samples = 1
			}
		} else {
			longOp.DiskUsed.Latest = nil
			longOp.DiskUsed.MissingReason = m.MissingReason
		}
	}
	view.CPUShort, view.CPULong = short, long
	var a health.ConditionAssessment
	if condReader, ok := reader.(ConditionAssessmentReader); ok {
		a, err = condReader.DeviceConditionAssessment(ctx, deviceID, now)
		if err != nil {
			view.State = "error"
			return view, state.Latest, nil, err
		}
	} else {
		if state.Latest.Condition != nil && lastSeq != state.Latest.Sequence &&
			!state.Latest.CollectedAt.Before(now.Add(-ConditionLongWindow)) &&
			!state.Latest.CollectedAt.After(now.Add(time.Second)) {
			longConditions = append(longConditions, state.Latest.Condition)
		}
		deltas := health.StorageDeltasFrom(longConditions)
		a = health.AssessCondition(health.ConditionInput{
			Latest:       state.Latest.Condition,
			Operational:  &longOp,
			StorageDelta: deltas,
		})
	}
	view.Status, view.StatusLabel = a.HardwareStatus, conditionStatusLabels[a.HardwareStatus]
	view.OperationalStatus, view.OperationalStatusLabel = a.OperationalStatus, conditionStatusLabels[a.OperationalStatus]
	view.State = "ready"
	if state.Latest.Condition == nil {
		view.State = "not-reported"
	}
	view.Groups = conditionGroups(a.Findings, state.Latest.Condition)
	return view, state.Latest, &a, nil
}

func operationalWindow(ctx context.Context, reader DeviceReader, deviceID string, now time.Time, window time.Duration) (CPUWindow, health.OperationalSummary, []*contracts.ConditionV1, uint64, error) {
	from, to := now.Add(-window), now.Add(time.Second)
	var metrics []contracts.MetricsV2
	var conditions []*contracts.ConditionV1
	var lastSeq uint64
	after, partial := "", false
	for page := 0; ; page++ {
		if page == conditionHistoryPages {
			partial = true
			break
		}
		h, err := reader.TelemetryHistory(ctx, deviceID, from, to, after, contracts.TelemetryHistoryPageMaxV1)
		if err != nil {
			return CPUWindow{}, health.OperationalSummary{}, nil, 0, err
		}
		for _, s := range h.Samples {
			metrics = append(metrics, s.Metrics)
			if s.Condition != nil {
				conditions = append(conditions, s.Condition)
			}
			lastSeq = s.Sequence
		}
		if h.NextAfter == nil {
			break
		}
		after = *h.NextAfter
	}
	op := health.OperationalSummaryFrom(window, metrics)
	out := CPUWindow{Label: "Last " + humanWindowLabel(window), Samples: op.CPU.Samples, Partial: partial, Average: "Unknown", Peak: "Unknown"}
	if op.CPU.Average != nil {
		out.Known = true
		out.Average, out.Peak = compactNumber(*op.CPU.Average)+"%", compactNumber(*op.CPU.Peak)+"%"
	}
	return out, op, conditions, lastSeq, nil
}

func humanWindowLabel(d time.Duration) string {
	if d == time.Hour {
		return "hour"
	}
	return strconv.Itoa(int(d/time.Hour)) + " hours"
}

// humanHours names a memory error window: "24 hours", "7 days".
func humanHours(hours int) string {
	switch {
	case hours == 1:
		return "hour"
	case hours%24 == 0 && hours > 24:
		return strconv.Itoa(hours/24) + " days"
	}
	return strconv.Itoa(hours) + " hours"
}

var unitLabels = map[string]string{"percent": "%", "celsius": "°C", "hours": "h", "minutes": "min", "count": "", "flag": "", "bitmask": "", "milliwatt_hours": "mWh"}

var missingLabels = map[string]string{
	"sensor_unavailable": "Not available on this device",
	"not_applicable":     "Does not apply to this device",
	"permission_denied":  "Collection permission denied",
	"collection_error":   "Collection failed",
}

func conditionGroups(findings []health.ConditionFinding, condition *contracts.ConditionV1) []ConditionGroup {
	media := map[string]contracts.StorageConditionV1{}
	if condition != nil {
		for _, s := range condition.Storage {
			media[s.ID] = s
		}
	}
	var groups []ConditionGroup
	// Drive and battery subtitles use the inventory component ID
	// (storage:disk-N, battery:N), so the card matches the components list.
	// IDs are unique only within a (domain, kind) pair so operational thermal
	// findings on a drive never inflate its hardware-wear card status.
	index := map[[3]string]int{}
	rank := map[string]int{health.ConditionHealthy: 1, health.ConditionDegraded: 2, health.ConditionCritical: 3}
	for _, f := range findings {
		key := [3]string{f.Domain, f.Kind, f.Component}
		i, ok := index[key]
		if !ok {
			g := ConditionGroup{Kind: f.Kind, Domain: f.Domain, Status: health.ConditionUnknown}
			switch f.Kind {
			case "battery":
				g.Title, g.Subtitle = "Battery", contracts.ConditionComponentID(f.Component)
			case "storage":
				s := media[f.Component]
				if f.Domain == health.DomainOperationalPressure {
					g.Title, g.Subtitle = storageTitle(s)+" thermal", contracts.ConditionComponentID(f.Component)
				} else {
					g.Title, g.Subtitle = storageTitle(s), contracts.ConditionComponentID(f.Component)
				}
			case "cpu":
				g.Title, g.Subtitle = "Processor", "Workload and thermal throttling"
			case "memory":
				if f.Domain == health.DomainHardwareWear {
					g.Title, g.Subtitle = "Memory errors", "OS-reported"
					if condition != nil && condition.Memory != nil {
						g.Subtitle = fmt.Sprintf("OS-reported, last %s", humanHours(condition.Memory.WindowHours))
					}
				} else {
					g.Title, g.Subtitle = "Memory pressure", "Operational load"
				}
			case "disk":
				g.Title, g.Subtitle = "Volume space", "Operational capacity"
			case "thermal":
				g.Title, g.Subtitle = "System thermal", "Operational load"
			case "gpu":
				g.Title, g.Subtitle = "GPU thermal", "Operational load"
			default:
				g.Title, g.Subtitle = "Operational load", "Retained samples"
			}
			groups = append(groups, g)
			i = len(groups) - 1
			index[key] = i
		}
		row := ConditionRow{Label: f.Label, Status: f.Status, StatusLabel: conditionStatusLabels[f.Status], Rule: f.Rule, Value: "Unknown"}
		if f.Value != nil {
			row.Known, row.Value, row.Unit = true, compactNumber(*f.Value), unitLabels[f.Unit]
			if f.Signal == "failure_predicted" {
				row.Value, row.Unit = map[bool]string{true: "Predicted", false: "Not predicted"}[*f.Value >= 1], ""
			} else if f.Signal == "critical_warning_flags" {
				if uint8(*f.Value) == 0 {
					row.Value, row.Unit = "None", ""
				} else {
					row.Value, row.Unit = "0x"+strconv.FormatUint(uint64(*f.Value), 16), ""
				}
			}
		} else if f.MissingReason != "" {
			row.Missing = missingLabels[f.MissingReason]
		}
		groups[i].Rows = append(groups[i].Rows, row)
		if rank[f.Status] > rank[groups[i].Status] {
			groups[i].Status = f.Status
		}
	}
	for i := range groups {
		groups[i].StatusLabel = conditionStatusLabels[groups[i].Status]
	}
	return groups
}

func storageTitle(s contracts.StorageConditionV1) string {
	media := map[string]string{"ssd": "SSD", "hdd": "Hard disk", "unknown": "Drive"}[s.MediaType]
	if media == "" {
		media = "Drive"
	}
	bus := map[string]string{"nvme": "NVMe", "sata": "SATA", "sas": "SAS", "usb": "USB"}[s.BusType]
	if bus != "" && !(bus == "NVMe" && media == "SSD") {
		return media + " · " + bus
	}
	if bus == "NVMe" {
		return "NVMe SSD"
	}
	return media
}
