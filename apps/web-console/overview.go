package webconsole

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// OverviewPageLimit bounds how many inventory pages the workspace reads to
// count the fleet. Beyond it the counts are reported as partial.
const OverviewPageLimit = 20

// OverviewRosterLimit is how many devices needing action the workspace lists,
// worst first. MoreRows counts the rest.
const OverviewRosterLimit = 20

// needsAttention reports whether a device belongs in the landing action
// queue: it stopped reporting, never reported, or its hardware, disk space,
// memory or temperature is flagged. A revoked device needs no action.
// AttentionCount counts the same set.
func needsAttention(row OverviewRow) bool {
	switch row.Freshness {
	case FreshnessRevoked:
		return false
	case FreshnessOffline, FreshnessStale, FreshnessNoSample:
		return true
	}
	severity := conditionSeverity(row.Condition)
	return severity == "critical" || severity == "degraded"
}

// conditionSeverity is the worse of the hardware grade and the active
// operational signals, such as a full disk or a hot CPU. High utilization
// alone is load, not a fault, so it does not raise the severity.
func conditionSeverity(c ConditionSummary) string {
	severity := ""
	if c.Reported {
		severity = c.Status
	}
	for _, hit := range c.ActiveSignals {
		switch {
		case hit.Signal == "cpu_load" || hit.Signal == "gpu_utilization":
		case hit.Status == "critical":
			severity = "critical"
		case hit.Status == "degraded" && severity != "critical":
			severity = "degraded"
		}
	}
	return severity
}

// FreshnessRevoked is a workspace-only category: a revoked device is counted
// apart from the freshness of its last sample.
const FreshnessRevoked Freshness = "revoked"

// The age ruler maps a sample age onto a piecewise scale so the current band
// stays readable next to the much longer stale and offline bands.
const (
	rulerStalePercent   = 40.0
	rulerOfflinePercent = 78.0
	rulerHorizon        = time.Hour
	rulerEndPercent     = 97.0
)

// RulerPercent is the horizontal position of a sample age on the age ruler.
// console.js repeats this mapping to move markers as time passes.
func RulerPercent(age time.Duration) float64 {
	switch {
	case age <= 0:
		return 0
	case age < StaleAfter:
		return rulerStalePercent * float64(age) / float64(StaleAfter)
	case age < OfflineAfter:
		return rulerStalePercent + (rulerOfflinePercent-rulerStalePercent)*float64(age-StaleAfter)/float64(OfflineAfter-StaleAfter)
	case age < rulerHorizon:
		return rulerOfflinePercent + (rulerEndPercent-rulerOfflinePercent)*float64(age-OfflineAfter)/float64(rulerHorizon-OfflineAfter)
	default:
		return rulerEndPercent
	}
}

// OverviewCount is one fleet category with its share of the counted devices.
type OverviewCount struct {
	State          Freshness
	Label          string
	Count          int
	Offset, Width  string // SVG percentages for the ledger bar
	HasDevices     bool
	ListedInLegend bool
}

// OverviewReading is one compact metric on a roster row.
type OverviewReading struct {
	Name, Short, Value, Unit string
	Known, Percent           bool
	Fill                     string // SVG width for percent meters
}

// OverviewRow is one device on the workspace roster.
type OverviewRow struct {
	ID, Name, URL  string
	Freshness      Freshness
	FreshnessLabel string
	Revoked        bool
	FixtureSource  bool
	HasSample      bool
	AgeLabel       string
	AgeSeconds     int64
	Marker         string // SVG x percentage on the age ruler
	ClockAhead     bool
	Sequence       uint64
	Readings       []OverviewReading
	Condition      ConditionSummary
}

// OverviewAverage is the fleet-wide mean for one percentage reading across all
// scanned devices before roster truncation.
type OverviewAverage struct {
	Short string
	Avg   int
	Count int
}

// OverviewSignal summarizes one active hardware or operational failure signal across the fleet.
type OverviewSignal struct {
	Signal   string
	Label    string
	Tier     string
	Critical int
	Degraded int
	Devices  int
}

// OverviewSubsystem summarizes fleet-wide coverage, average value, and flagged
// device count for one subsystem (battery, storage, disk, ram, cpu, thermal,
// gpu). Reporting counts devices with any reading for the subsystem; Checked
// counts devices whose sample carries the reading its signals are graded from
// (see SubsystemState). Flagged = Critical + Degraded.
type OverviewSubsystem struct {
	Key       string
	Label     string
	Reporting int
	Checked   int
	Flagged   int
	Critical  int
	Degraded  int
	Average   string
}

// OverviewFilter optionally restricts the returned roster rows across the full
// scanned fleet without changing fleet-wide totals, counts, averages, signals,
// or subsystem summaries.
type OverviewFilter struct {
	Signal    string
	Subsystem string
	Freshness Freshness
	Search    string
}

func (f OverviewFilter) active() bool {
	return f.Signal != "" || f.Subsystem != "" || f.Freshness != "" || strings.TrimSpace(f.Search) != ""
}

// ValidOverviewSearch reports whether q is a bounded single-line device name or ID search query.
func ValidOverviewSearch(q string) bool {
	trimmed := strings.TrimSpace(q)
	if trimmed == "" || len(trimmed) > 128 {
		return false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ValidOverviewSignal reports whether signal names a known overview signal key.
func ValidOverviewSignal(signal string) bool {
	_, ok := hardwareSignalMeta[signal]
	return ok
}

// ValidOverviewSubsystem reports whether key names a known overview subsystem.
func ValidOverviewSubsystem(key string) bool {
	switch key {
	case "battery", "storage", "disk", "ram", "cpu", "thermal", "gpu":
		return true
	}
	return false
}

// ValidOverviewFreshness reports whether state names a known overview freshness bucket.
func ValidOverviewFreshness(state string) bool {
	switch Freshness(state) {
	case FreshnessCurrent, FreshnessStale, FreshnessOffline, FreshnessNoSample, FreshnessRevoked:
		return true
	}
	return false
}

// OverviewView is the workspace dashboard. State is one of ready, empty,
// not-configured or error.
type OverviewView struct {
	State                      string
	EvaluatedAt, EvaluatedTime string
	EvaluatedUnixMS            int64
	StaleAfter, OfflineAfter   string
	StaleSeconds               int64
	OfflineSeconds             int64
	StaleMarker, OfflineMarker string
	Total                      int
	Partial                    bool
	Counts                     []OverviewCount
	Reporting                  int
	FixtureCount               int
	LatestSampleAt             string
	LatestSampleAgeSeconds     *int64
	LatestSampleClockAhead     bool
	ActiveDeviceIDs            []string
	LiveActiveDeviceIDs        []string
	AttentionCount             int
	// OperationalCount is the reporting devices in the action queue only for
	// disk space, memory or temperature: their hardware grade is not flagged.
	OperationalCount int
	Averages         []OverviewAverage
	Signals          []OverviewSignal
	Subsystems       []OverviewSubsystem
	Headline         string
	Rows             []OverviewRow
	MoreRows         int
	Filter           OverviewFilter
	Condition        OverviewConditionCounts
	CanAdmin         bool
}

// OverviewConditionCounts counts devices by their latest condition-rules.v1
// grade. NotReported devices sent no condition block.
type OverviewConditionCounts struct {
	Critical, Degraded, Healthy, Unknown, NotReported int
	Reported, UnknownTotal                            int
}

var overviewOrder = []Freshness{FreshnessOffline, FreshnessStale, FreshnessNoSample, FreshnessRevoked, FreshnessCurrent}

var overviewLabels = map[Freshness]string{
	FreshnessCurrent: "Current", FreshnessStale: "Stale", FreshnessOffline: "Offline",
	FreshnessNoSample: "No sample", FreshnessRevoked: "Revoked",
}

// Overview reads the enrolled inventory and summarizes it for the workspace.
// A nil reader means no deployment is configured. A read failure returns the
// error for logging and a view with no counts; nothing is guessed.
func Overview(ctx context.Context, reader DeviceReader, admin bool, now time.Time) (*OverviewView, error) {
	return OverviewFiltered(ctx, reader, admin, now, OverviewFilter{})
}

// OverviewFiltered reads the enrolled inventory, computes fleet-wide summaries,
// ranks failing devices before freshness, and optionally filters the returned
// roster rows against the full scanned fleet rather than only the default
// OverviewRosterLimit slice.
func OverviewFiltered(ctx context.Context, reader DeviceReader, admin bool, now time.Time, filter OverviewFilter) (*OverviewView, error) {
	filter.Search = strings.TrimSpace(filter.Search)
	view := &OverviewView{EvaluatedAt: utc(now), EvaluatedTime: now.UTC().Format("15:04:05"),
		EvaluatedUnixMS: now.UnixMilli(), CanAdmin: admin, Filter: filter,
		StaleAfter: humanAge(StaleAfter), OfflineAfter: humanAge(OfflineAfter),
		StaleSeconds: int64(StaleAfter / time.Second), OfflineSeconds: int64(OfflineAfter / time.Second),
		StaleMarker: percent(rulerStalePercent), OfflineMarker: percent(rulerOfflinePercent)}
	if reader == nil {
		view.State = "not-configured"
		return view, nil
	}
	var states []contracts.DeviceStateV1
	after := ""
	for range OverviewPageLimit {
		page, err := reader.DeviceStates(ctx, after, contracts.DeviceStatePageMaxV1)
		if err != nil {
			view.State = "error"
			return view, err
		}
		states = append(states, page.Devices...)
		if page.NextAfter == nil {
			after = ""
			break
		}
		after = *page.NextAfter
	}
	view.Partial = after != ""
	if len(states) == 0 {
		view.State = "empty"
		return view, nil
	}
	view.State, view.Total = "ready", len(states)

	counts := map[Freshness]int{}
	type readingAcc struct {
		sum   float64
		count int
	}
	avgOrder := []string{"CPU", "Mem", "Disk"}
	avgTotals := map[string]*readingAcc{
		"CPU":  {},
		"Mem":  {},
		"Disk": {},
	}
	type subAcc struct {
		label              string
		unit               string
		reporting, checked int
		critical, degraded int
		sum                float64
		avgCount           int
	}
	subs := map[string]*subAcc{
		"battery": {label: "Battery", unit: "%"},
		"storage": {label: "Storage", unit: "% wear"},
		"disk":    {label: "Disk space", unit: "%"},
		"ram":     {label: "RAM", unit: "%"},
		"cpu":     {label: "CPU", unit: "%"},
		"thermal": {label: "Thermal", unit: "°C"},
		"gpu":     {label: "GPU", unit: "%"},
	}
	addAverage := func(key string, value *float64) {
		if value != nil {
			subs[key].sum += *value
			subs[key].avgCount++
		}
	}
	// GPU averages utilization. Only a fleet with no GPU utilization reading
	// averages GPU temperature instead; the two are never mixed.
	var gpuTemperature readingAcc

	type scannedRow struct {
		row       OverviewRow
		subFlag   map[string]string
		subReport map[string]bool
	}
	signalTotals := map[string]*OverviewSignal{}
	scanned := make([]scannedRow, 0, len(states))
	var latestSample time.Time
	hasLatestSample := false
	for _, state := range states {
		row := overviewRow(state, now)
		counts[row.Freshness]++
		if row.FixtureSource {
			view.FixtureCount++
		}
		// A revoked device's last sample is history, not fleet condition: it
		// stays searchable but is left out of every condition total.
		if row.Revoked {
			scanned = append(scanned, scannedRow{row: row})
			continue
		}
		view.ActiveDeviceIDs = append(view.ActiveDeviceIDs, state.DeviceID)
		if !row.FixtureSource {
			view.LiveActiveDeviceIDs = append(view.LiveActiveDeviceIDs, state.DeviceID)
		}
		if state.Latest != nil && (!hasLatestSample || state.Latest.CollectedAt.After(latestSample)) {
			latestSample = state.Latest.CollectedAt
			hasLatestSample = true
			age := row.AgeSeconds
			view.LatestSampleAt = utc(latestSample)
			view.LatestSampleAgeSeconds = &age
			view.LatestSampleClockAhead = row.ClockAhead
		}
		for _, hit := range row.Condition.ActiveSignals {
			agg, ok := signalTotals[hit.Signal]
			if !ok {
				agg = &OverviewSignal{Signal: hit.Signal, Label: hit.Label, Tier: hit.Tier}
				signalTotals[hit.Signal] = agg
			}
			agg.Devices++
			if hit.Status == "critical" {
				agg.Critical++
			} else {
				agg.Degraded++
			}
		}
		devSubFlag := map[string]string{}
		devSubReport := map[string]bool{}
		for _, sub := range row.Condition.Subsystems {
			acc := subs[sub.Key]
			devSubReport[sub.Key] = sub.Reported
			if sub.Status == "critical" || sub.Status == "degraded" {
				devSubFlag[sub.Key] = sub.Status
			}
			if sub.Reported {
				acc.reporting++
			}
			if sub.Checked {
				acc.checked++
			}
			switch sub.Status {
			case "critical":
				acc.critical++
			case "degraded":
				acc.degraded++
			}
		}
		addAverage("battery", row.Condition.BatteryHealthVal)
		addAverage("storage", row.Condition.WearVal)
		if state.Latest != nil {
			m := state.Latest.Metrics
			addAverage("disk", knownCopy(m.DiskUsedPercent))
			addAverage("ram", knownCopy(m.MemoryPercent))
			addAverage("cpu", knownCopy(m.CPUUtilization))
			addAverage("thermal", knownCopy(m.TemperatureC))
			addAverage("gpu", knownCopy(m.GPUUtilization))
			if v, ok := knownValue(m.GPUTemperatureC); ok {
				gpuTemperature.sum += v
				gpuTemperature.count++
			}
		}
		switch c := &view.Condition; {
		case !row.Condition.Reported:
			c.NotReported++
		case row.Condition.Status == "critical":
			c.Critical++
		case row.Condition.Status == "degraded":
			c.Degraded++
		case row.Condition.Status == "healthy":
			c.Healthy++
		default:
			c.Unknown++
		}
		if needsAttention(row) {
			view.AttentionCount++
			if row.Freshness == FreshnessCurrent && row.Condition.Status != "critical" && row.Condition.Status != "degraded" {
				view.OperationalCount++
			}
		}
		if state.Latest != nil {
			for _, item := range []struct {
				short  string
				metric *contracts.MetricV2
			}{
				{"CPU", state.Latest.Metrics.CPUUtilization},
				{"Mem", state.Latest.Metrics.MemoryPercent},
				{"Disk", state.Latest.Metrics.DiskUsedPercent},
			} {
				if item.metric != nil && item.metric.Value != nil {
					acc := avgTotals[item.short]
					acc.sum += *item.metric.Value
					acc.count++
				}
			}
		}
		scanned = append(scanned, scannedRow{row: row, subFlag: devSubFlag, subReport: devSubReport})
	}
	for _, short := range avgOrder {
		if acc := avgTotals[short]; acc.count > 0 {
			view.Averages = append(view.Averages, OverviewAverage{
				Short: short,
				Avg:   int(math.Round(acc.sum / float64(acc.count))),
				Count: acc.count,
			})
		}
	}
	for _, key := range SubsystemOrder {
		acc := subs[key]
		if acc.reporting == 0 {
			continue
		}
		avgText := ""
		if key == "gpu" {
			var parts []string
			if acc.avgCount > 0 {
				parts = append(parts, fmt.Sprintf("%d%%", int(math.Round(acc.sum/float64(acc.avgCount)))))
			}
			if gpuTemperature.count > 0 {
				parts = append(parts, fmt.Sprintf("%d°C", int(math.Round(gpuTemperature.sum/float64(gpuTemperature.count)))))
			}
			avgText = strings.Join(parts, " · ")
		} else if acc.avgCount > 0 {
			avgText = fmt.Sprintf("%d%s", int(math.Round(acc.sum/float64(acc.avgCount))), acc.unit)
		}
		view.Subsystems = append(view.Subsystems, OverviewSubsystem{
			Key:       key,
			Label:     acc.label,
			Reporting: acc.reporting,
			Checked:   acc.checked,
			Flagged:   acc.critical + acc.degraded,
			Critical:  acc.critical,
			Degraded:  acc.degraded,
			Average:   avgText,
		})
	}
	for _, agg := range signalTotals {
		view.Signals = append(view.Signals, *agg)
	}
	tierRank := func(tier string) int {
		switch tier {
		case "S":
			return 0
		case "A":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(view.Signals, func(i, j int) bool {
		if view.Signals[i].Critical != view.Signals[j].Critical {
			return view.Signals[i].Critical > view.Signals[j].Critical
		}
		if tierRank(view.Signals[i].Tier) != tierRank(view.Signals[j].Tier) {
			return tierRank(view.Signals[i].Tier) < tierRank(view.Signals[j].Tier)
		}
		if view.Signals[i].Devices != view.Signals[j].Devices {
			return view.Signals[i].Devices > view.Signals[j].Devices
		}
		return view.Signals[i].Label < view.Signals[j].Label
	})
	rank := map[Freshness]int{}
	for i, state := range overviewOrder {
		rank[state] = i
	}
	severityRank := func(row OverviewRow) int {
		if row.Revoked {
			return 2
		}
		switch conditionSeverity(row.Condition) {
		case "critical":
			return 0
		case "degraded":
			return 1
		default:
			return 2
		}
	}
	conditionRank := func(c ConditionSummary) int {
		if !c.Reported {
			return 3
		}
		switch c.Status {
		case "critical":
			return 0
		case "degraded":
			return 1
		case "unknown":
			return 2
		case "healthy":
			return 4
		default:
			return 3
		}
	}
	sort.SliceStable(scanned, func(i, j int) bool {
		ri, rj := scanned[i].row, scanned[j].row
		if si, sj := severityRank(ri), severityRank(rj); si != sj {
			return si < sj
		}
		if rank[ri.Freshness] != rank[rj.Freshness] {
			return rank[ri.Freshness] < rank[rj.Freshness]
		}
		if ci, cj := conditionRank(ri.Condition), conditionRank(rj.Condition); ci != cj {
			return ci < cj
		}
		if ri.AgeSeconds != rj.AgeSeconds {
			return ri.AgeSeconds > rj.AgeSeconds
		}
		return ri.ID < rj.ID
	})
	rows := make([]OverviewRow, 0, len(scanned))
	if filter.active() {
		subOnlyFlagged := false
		if filter.Subsystem != "" {
			if acc, ok := subs[filter.Subsystem]; ok && acc.critical+acc.degraded > 0 {
				subOnlyFlagged = true
			}
		}
		searchNeedle := strings.ToLower(filter.Search)
		for _, item := range scanned {
			if filter.Freshness != "" && item.row.Freshness != filter.Freshness {
				continue
			}
			if filter.Signal != "" && (item.row.Revoked || !hasActiveSignal(item.row.Condition.ActiveSignals, filter.Signal)) {
				continue
			}
			if filter.Subsystem != "" {
				if subOnlyFlagged {
					if item.subFlag[filter.Subsystem] == "" {
						continue
					}
				} else if !item.subReport[filter.Subsystem] && item.subFlag[filter.Subsystem] == "" {
					continue
				}
			}
			if searchNeedle != "" && !strings.Contains(strings.ToLower(item.row.ID), searchNeedle) &&
				!strings.Contains(item.row.Name, searchNeedle) {
				continue
			}
			rows = append(rows, item.row)
		}
	} else {
		// Without a query the roster is the action queue: healthy devices are
		// one search or view away, not padding.
		for _, item := range scanned {
			if needsAttention(item.row) {
				rows = append(rows, item.row)
			}
		}
		if len(rows) > OverviewRosterLimit {
			view.MoreRows = len(rows) - OverviewRosterLimit
			rows = rows[:OverviewRosterLimit]
		}
	}
	view.Rows = rows
	view.Condition.Reported = view.Total - counts[FreshnessRevoked] - view.Condition.NotReported
	view.Condition.UnknownTotal = view.Condition.Unknown + view.Condition.NotReported

	offset := 0.0
	for _, state := range []Freshness{FreshnessCurrent, FreshnessStale, FreshnessOffline, FreshnessNoSample, FreshnessRevoked} {
		share := 100 * float64(counts[state]) / float64(view.Total)
		view.Counts = append(view.Counts, OverviewCount{State: state, Label: overviewLabels[state], Count: counts[state],
			Offset: percent(offset), Width: percent(share), HasDevices: counts[state] > 0,
			ListedInLegend: counts[state] > 0 || state != FreshnessRevoked})
		offset += share
	}
	view.Reporting = counts[FreshnessCurrent]
	view.Headline = headline(view.Reporting, view.Total, view.Partial)
	return view, nil
}

func hasActiveSignal(hits []ConditionSignalHit, signal string) bool {
	for _, h := range hits {
		if h.Signal == signal {
			return true
		}
	}
	return false
}

func headline(reporting, total int, partial bool) string {
	scope := strconv.Itoa(total)
	if partial {
		scope = "the first " + scope
	}
	noun := "devices"
	if total == 1 {
		noun = "device"
	}
	switch {
	case reporting == total:
		return fmt.Sprintf("All %s enrolled %s reported in the last %s.", scope, noun, humanAge(StaleAfter))
	case reporting == 0:
		return fmt.Sprintf("None of %s enrolled %s reported in the last %s.", scope, noun, humanAge(StaleAfter))
	default:
		return fmt.Sprintf("%d of %s enrolled %s reported in the last %s.", reporting, scope, noun, humanAge(StaleAfter))
	}
}

func overviewRow(state contracts.DeviceStateV1, now time.Time) OverviewRow {
	freshness := ClassifyFreshness(state.Latest, now)
	row := OverviewRow{ID: state.DeviceID, Name: state.Name, URL: "/console/devices/" + url.PathEscape(state.DeviceID), Freshness: freshness}
	if state.RevokedAt != nil {
		row.Revoked, row.Freshness = true, FreshnessRevoked
	}
	row.FreshnessLabel = overviewLabels[row.Freshness]
	row.Condition = SummarizeCondition(state.Latest)
	var metrics contracts.MetricsV2
	if latest := state.Latest; latest != nil {
		metrics = latest.Metrics
		row.HasSample, row.Sequence = true, latest.Sequence
		row.FixtureSource = latest.Source != "endpoint"
		age := now.Sub(latest.CollectedAt)
		if age < 0 {
			row.ClockAhead, row.AgeLabel = true, "ahead of clock"
			age = 0
		} else {
			row.AgeLabel = humanAge(age) + " ago"
		}
		row.AgeSeconds = int64(age / time.Second)
		row.Marker = percent(RulerPercent(age))
	}
	for _, item := range []struct {
		name, short string
		percent     bool
		metric      *contracts.MetricV2
	}{
		{"CPU utilization", "CPU", true, metrics.CPUUtilization},
		{"Memory utilization", "Mem", true, metrics.MemoryPercent},
		{"Disk space used", "Disk", true, metrics.DiskUsedPercent},
		{"Temperature", "Temp", false, metrics.TemperatureC},
		{"GPU utilization", "GPU", true, metrics.GPUUtilization},
		{"GPU temperature", "GPUTemp", false, metrics.GPUTemperatureC},
	} {
		reading := OverviewReading{Name: item.name, Short: item.short, Value: "—", Percent: item.percent}
		if item.metric != nil {
			reading.Unit = unitSymbol(item.metric.Unit)
		}
		if item.metric != nil && item.metric.Value != nil {
			v := *item.metric.Value
			reading.Known, reading.Value = true, compactNumber(v)
			if item.percent {
				reading.Fill = percent(min(max(v, 0), 100))
			}
		}
		row.Readings = append(row.Readings, reading)
	}
	return row
}

func compactNumber(v float64) string {
	s := strconv.FormatFloat(v, 'f', 1, 64)
	return strings.TrimSuffix(s, ".0")
}

func unitSymbol(unit string) string {
	switch unit {
	case "percent":
		return "%"
	case "celsius":
		return "°C"
	case "milliseconds":
		return "ms"
	}
	return " " + unit
}

func percent(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) + "%" }

// humanAge renders an age at the precision an operator reads at a glance.
func humanAge(d time.Duration) string {
	d = d.Truncate(time.Second)
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d/time.Second)) + "s"
	case d < time.Hour:
		m, s := int(d/time.Minute), int(d%time.Minute/time.Second)
		if s == 0 {
			return strconv.Itoa(m) + "m"
		}
		return fmt.Sprintf("%dm %02ds", m, s)
	case d < 48*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		return fmt.Sprintf("%dh %02dm", h, m)
	default:
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	}
}
