package webconsole

import (
	"context"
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
	health.ConditionHealthy: "Healthy", health.ConditionDegraded: "Degraded", health.ConditionCritical: "Critical",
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
	FixtureSource                             bool
	Groups                                    []ConditionGroup
	CPUShort, CPULong                         CPUWindow
}

// ConditionSummary is the workspace's one-line condition for a device.
type ConditionSummary struct {
	Reported            bool
	Status, StatusLabel string
	Chip                string // roster label for a degraded or critical device
	BatteryHealth       string // "78%" or empty
	BatteryHealthVal    *float64
	Wear                string // worst NVMe percentage used, or empty
	WearVal             *float64
	TopSignal           string // highest-severity active S/A/B-tier signal label
	TopSignalID         string // signal key (e.g. "failure_predicted")
	TopSignalTier       string // "S", "A", or "B"
	ActiveSignals       []ConditionSignalHit
}

// ConditionSignalHit records one active hardware or operational signal on a device.
type ConditionSignalHit struct {
	Signal string
	Label  string
	Tier   string // "S", "A", or "B"
	Status string // "critical" or "degraded"
}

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
	"media_errors":                 {"NVMe media errors", "A"},
	"uncorrectable_sectors":        {"Uncorrectable sectors", "A"},
	"critical_warning_flags":       {"NVMe critical warning", "A"},
	"warning_temperature_minutes":  {"Drive warning temp", "A"},
	"critical_temperature_minutes": {"Drive critical temp", "A"},
	"error_log_entries":            {"NVMe error log", "A"},
	"cpu_load":                     {"High CPU load", "A"},
	"disk_used_percent":            {"Disk almost full", "B"},
	"memory_pressure":              {"Memory pressure", "B"},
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

// SummarizeCondition grades a latest sample's condition block and checks
// operational thresholds on CPU, RAM, disk space, system temperature, and GPU.
func SummarizeCondition(latest *contracts.LatestSampleV1) ConditionSummary {
	if latest == nil {
		return ConditionSummary{Status: health.ConditionUnknown, StatusLabel: "Not reported"}
	}
	s := ConditionSummary{Status: health.ConditionUnknown, StatusLabel: "Not reported"}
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
	}

	// Operational thresholds on CPU, RAM, disk space, thermal, and GPU (when reported).
	m := latest.Metrics
	if m.CPUUtilization != nil && m.CPUUtilization.Value != nil && *m.CPUUtilization.Value >= 85 {
		addHit("cpu_load", health.ConditionDegraded)
	}
	if m.MemoryPercent != nil && m.MemoryPercent.Value != nil && *m.MemoryPercent.Value >= 90 {
		addHit("memory_pressure", health.ConditionDegraded)
	}
	if m.DiskUsedPercent != nil && m.DiskUsedPercent.Value != nil && *m.DiskUsedPercent.Value >= 85 {
		status := health.ConditionDegraded
		if *m.DiskUsedPercent.Value >= 95 {
			status = health.ConditionCritical
		}
		addHit("disk_used_percent", status)
	}
	if m.TemperatureC != nil && m.TemperatureC.Value != nil && *m.TemperatureC.Value >= 85 {
		status := health.ConditionDegraded
		if *m.TemperatureC.Value >= 95 {
			status = health.ConditionCritical
		}
		addHit("acpi_temperature_c", status)
	}
	if m.GPUTemperatureC != nil && m.GPUTemperatureC.Value != nil && *m.GPUTemperatureC.Value >= 85 {
		status := health.ConditionDegraded
		if *m.GPUTemperatureC.Value >= 95 {
			status = health.ConditionCritical
		}
		addHit("gpu_temperature_c", status)
	}
	if m.GPUUtilization != nil && m.GPUUtilization.Value != nil && *m.GPUUtilization.Value >= 90 {
		addHit("gpu_utilization", health.ConditionDegraded)
	}

	bestPrio := -1
	for _, hit := range seen {
		s.ActiveSignals = append(s.ActiveSignals, hit)
		if p := signalPriority(hit); p > bestPrio || (p == bestPrio && hit.Label < s.TopSignal) {
			bestPrio = p
			s.TopSignal = hit.Label
			s.TopSignalID = hit.Signal
			s.TopSignalTier = hit.Tier
		}
	}
	return s
}

// DeviceCondition reads the latest sample and the CPU history windows and
// applies condition-rules.v1. It returns the error of a failed read for
// logging; the view then says so and shows no counters.
func DeviceCondition(ctx context.Context, reader DeviceReader, deviceID string, now time.Time) (*ConditionView, error) {
	view := &ConditionView{RulesVersion: health.ConditionRulesVersion}
	state, err := reader.DeviceState(ctx, deviceID)
	if err != nil {
		view.State = "error"
		return view, err
	}
	if state.Latest == nil {
		view.State = "no-sample"
		return view, nil
	}
	view.SampleAt, view.FixtureSource = utc(state.Latest.CollectedAt), state.Latest.Source != "endpoint"
	short, _, err := operationalWindow(ctx, reader, deviceID, now, ConditionShortWindow)
	if err != nil {
		view.State = "error"
		return view, err
	}
	long, longOp, err := operationalWindow(ctx, reader, deviceID, now, ConditionLongWindow)
	if err != nil {
		view.State = "error"
		return view, err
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
	a := health.AssessCondition(health.ConditionInput{Latest: state.Latest.Condition, Operational: &longOp})
	view.Status, view.StatusLabel = a.HardwareStatus, conditionStatusLabels[a.HardwareStatus]
	view.OperationalStatus, view.OperationalStatusLabel = a.OperationalStatus, conditionStatusLabels[a.OperationalStatus]
	view.State = "ready"
	if state.Latest.Condition == nil {
		view.State = "not-reported"
	}
	view.Groups = conditionGroups(a.Findings, state.Latest.Condition)
	return view, nil
}

func operationalWindow(ctx context.Context, reader DeviceReader, deviceID string, now time.Time, window time.Duration) (CPUWindow, health.OperationalSummary, error) {
	from, to := now.Add(-window), now.Add(time.Second)
	var metrics []contracts.MetricsV2
	after, partial := "", false
	for page := 0; ; page++ {
		if page == conditionHistoryPages {
			partial = true
			break
		}
		h, err := reader.TelemetryHistory(ctx, deviceID, from, to, after, contracts.TelemetryHistoryPageMaxV1)
		if err != nil {
			return CPUWindow{}, health.OperationalSummary{}, err
		}
		for _, s := range h.Samples {
			metrics = append(metrics, s.Metrics)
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
	return out, op, nil
}

func humanWindowLabel(d time.Duration) string {
	if d == time.Hour {
		return "hour"
	}
	return strconv.Itoa(int(d/time.Hour)) + " hours"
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
				g.Title, g.Subtitle = "Battery", f.Component
			case "storage":
				s := media[f.Component]
				if f.Domain == health.DomainOperationalPressure {
					g.Title, g.Subtitle = storageTitle(s)+" thermal", f.Component
				} else {
					g.Title, g.Subtitle = storageTitle(s), f.Component
				}
			case "cpu":
				g.Title, g.Subtitle = "Processor load", "Operational workload"
			case "memory":
				g.Title, g.Subtitle = "Memory pressure", "Operational load"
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
