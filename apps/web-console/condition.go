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

// ConditionGroup is one component: a battery, a drive or the CPU.
type ConditionGroup struct {
	Kind, Title, Subtitle string
	Status, StatusLabel   string
	Rows                  []ConditionRow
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
	State, RulesVersion string
	Status, StatusLabel string
	SampleAt            string
	FixtureSource       bool
	Groups              []ConditionGroup
	CPUShort, CPULong   CPUWindow
}

// ConditionSummary is the workspace's one-line condition for a device.
type ConditionSummary struct {
	Reported            bool
	Status, StatusLabel string
	Chip                string // roster label for a degraded or critical device
	BatteryHealth       string // "78%" or empty
	Wear                string // worst NVMe percentage used, or empty
}

// SummarizeCondition grades a latest sample's condition block without CPU history.
func SummarizeCondition(latest *contracts.LatestSampleV1) ConditionSummary {
	if latest == nil || latest.Condition == nil {
		return ConditionSummary{Status: health.ConditionUnknown, StatusLabel: "Not reported"}
	}
	a := health.AssessCondition(latest.Condition, nil)
	s := ConditionSummary{Reported: true, Status: a.Status, StatusLabel: conditionStatusLabels[a.Status]}
	switch a.Status {
	case health.ConditionCritical:
		s.Chip = "Condition critical"
	case health.ConditionDegraded:
		s.Chip = "Condition degraded"
	}
	worstWear := -1.0
	for _, f := range a.Findings {
		if f.Value == nil {
			continue
		}
		switch f.Signal {
		case "battery_health":
			if s.BatteryHealth == "" {
				s.BatteryHealth = compactNumber(*f.Value) + "%"
			}
		case "percentage_used":
			worstWear = max(worstWear, *f.Value)
		}
	}
	if worstWear >= 0 {
		s.Wear = compactNumber(worstWear) + "%"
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
	short, _, err := cpuWindow(ctx, reader, deviceID, now, ConditionShortWindow)
	if err != nil {
		view.State = "error"
		return view, err
	}
	long, longLoad, err := cpuWindow(ctx, reader, deviceID, now, ConditionLongWindow)
	if err != nil {
		view.State = "error"
		return view, err
	}
	view.CPUShort, view.CPULong = short, long
	a := health.AssessCondition(state.Latest.Condition, &longLoad)
	view.Status, view.StatusLabel = a.Status, conditionStatusLabels[a.Status]
	view.State = "ready"
	if state.Latest.Condition == nil {
		view.State = "not-reported"
	}
	view.Groups = conditionGroups(a.Findings, state.Latest.Condition)
	return view, nil
}

func cpuWindow(ctx context.Context, reader DeviceReader, deviceID string, now time.Time, window time.Duration) (CPUWindow, health.CPULoad, error) {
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
			return CPUWindow{}, health.CPULoad{}, err
		}
		for _, s := range h.Samples {
			metrics = append(metrics, s.Metrics)
		}
		if h.NextAfter == nil {
			break
		}
		after = *h.NextAfter
	}
	load := health.CPULoadFrom(window, metrics)
	out := CPUWindow{Label: "Last " + humanWindowLabel(window), Samples: load.Samples, Partial: partial, Average: "Unknown", Peak: "Unknown"}
	if load.Average != nil {
		out.Known = true
		out.Average, out.Peak = compactNumber(*load.Average)+"%", compactNumber(*load.Peak)+"%"
	}
	return out, load, nil
}

func humanWindowLabel(d time.Duration) string {
	if d == time.Hour {
		return "hour"
	}
	return strconv.Itoa(int(d/time.Hour)) + " hours"
}

var unitLabels = map[string]string{"percent": "%", "celsius": "°C", "hours": "h", "count": "", "flag": "", "milliwatt_hours": "mWh"}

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
	// IDs are unique only within a kind, so a battery and a drive may share one.
	index := map[[2]string]int{}
	rank := map[string]int{health.ConditionHealthy: 1, health.ConditionDegraded: 2, health.ConditionCritical: 3}
	for _, f := range findings {
		key := [2]string{f.Kind, f.Component}
		i, ok := index[key]
		if !ok {
			g := ConditionGroup{Kind: f.Kind, Status: health.ConditionUnknown}
			switch f.Kind {
			case "battery":
				g.Title, g.Subtitle = "Battery", f.Component
			case "storage":
				s := media[f.Component]
				g.Title, g.Subtitle = storageTitle(s), f.Component
			default:
				g.Title, g.Subtitle = "Processor load", "Retained samples"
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
