package webconsole

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type overviewReader struct {
	pages [][]contracts.DeviceStateV1
	err   error
}

func (r overviewReader) DeviceStates(_ context.Context, after string, _ int) (contracts.DeviceStatePageV1, error) {
	if r.err != nil {
		return contracts.DeviceStatePageV1{}, r.err
	}
	index := 0
	if after != "" {
		index = int(after[0] - '0')
	}
	page := contracts.DeviceStatePageV1{Devices: r.pages[index]}
	if index+1 < len(r.pages) {
		next := string(rune('0' + index + 1))
		page.NextAfter = &next
	}
	return page, nil
}

func (overviewReader) DeviceState(context.Context, string) (contracts.DeviceStateV1, error) {
	return contracts.DeviceStateV1{}, ErrDeviceNotFound
}

func (overviewReader) TelemetryHistory(context.Context, string, time.Time, time.Time, string, int) (contracts.TelemetryHistoryV1, error) {
	return contracts.TelemetryHistoryV1{}, nil
}

func overviewState(id string, age time.Duration, now time.Time, source string) contracts.DeviceStateV1 {
	cpu := 42.25
	return contracts.DeviceStateV1{DeviceID: id, Latest: &contracts.LatestSampleV1{Sequence: 3, Source: source,
		CollectedAt: now.Add(-age), Metrics: contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"}}}}
}

func TestOverviewCountsAndOrdersWorstFirst(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	revokedAt := now.Add(-time.Hour)
	revoked := overviewState("d-revoked", 10*time.Second, now, "endpoint")
	revoked.RevokedAt = &revokedAt
	reader := overviewReader{pages: [][]contracts.DeviceStateV1{
		{overviewState("d-current", 20*time.Second, now, "endpoint"), overviewState("d-stale", 4*time.Minute, now, "fixture")},
		{overviewState("d-offline", 20*time.Minute, now, "endpoint"), {DeviceID: "d-none"}, revoked},
	}}
	view, err := Overview(context.Background(), reader, false, now)
	if err != nil || view.State != "ready" || view.Total != 5 || view.Partial {
		t.Fatalf("view = %+v, err = %v", view, err)
	}
	var order []string
	for _, row := range view.Rows {
		order = append(order, row.ID)
	}
	want := []string{"d-offline", "d-stale", "d-none", "d-revoked", "d-current"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	counts := map[Freshness]int{}
	for _, c := range view.Counts {
		counts[c.State] = c.Count
	}
	if counts[FreshnessCurrent] != 1 || counts[FreshnessStale] != 1 || counts[FreshnessOffline] != 1 || counts[FreshnessNoSample] != 1 || counts[FreshnessRevoked] != 1 {
		t.Fatalf("counts = %v", counts)
	}
	if view.FixtureCount != 1 || view.Headline != "1 of 5 enrolled devices reported in the last 3m." {
		t.Fatalf("fixture = %d, headline = %q", view.FixtureCount, view.Headline)
	}
	none := view.Rows[2]
	if none.HasSample || none.Readings[0].Known || none.Readings[0].Value != "—" {
		t.Fatalf("no-sample row must stay unknown: %+v", none)
	}
	if got := view.Rows[4].Readings[0]; !got.Known || got.Value != "42.2" || got.Fill != "42.25%" {
		t.Fatalf("cpu reading = %+v", got)
	}
}

func TestOverviewStates(t *testing.T) {
	now := time.Now()
	if view, _ := Overview(context.Background(), nil, false, now); view.State != "not-configured" {
		t.Fatalf("nil reader state = %s", view.State)
	}
	if view, _ := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{{}}}, false, now); view.State != "empty" {
		t.Fatalf("empty state = %s", view.State)
	}
	view, err := Overview(context.Background(), overviewReader{err: errors.New("down")}, false, now)
	if err == nil || view.State != "error" || view.Total != 0 || len(view.Rows) != 0 {
		t.Fatalf("error view = %+v", view)
	}
}

func TestRulerPercentIsMonotonicAndAnchored(t *testing.T) {
	if RulerPercent(StaleAfter) != rulerStalePercent || RulerPercent(OfflineAfter) != rulerOfflinePercent || RulerPercent(48*time.Hour) != rulerEndPercent {
		t.Fatal("ruler anchors moved")
	}
	prev := -1.0
	for age := time.Duration(0); age <= 2*time.Hour; age += 7 * time.Second {
		if p := RulerPercent(age); p < prev {
			t.Fatalf("ruler decreased at %s", age)
		} else {
			prev = p
		}
	}
}

func TestOverviewAttentionAndAveragesBeforeTruncation(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	devices := make([]contracts.DeviceStateV1, 0, 17)
	// 12 no-sample devices fill the entire 12-row roster.
	for i := range OverviewRosterLimit {
		devices = append(devices, contracts.DeviceStateV1{DeviceID: "d-nosample-" + string(rune('a'+i))})
	}
	// 5 current critical devices are truncated from the roster, yet must still
	// contribute to AttentionCount and fleet-wide CPU averages.
	for i := range 5 {
		cpu := 80.0
		reallocated := 50.0
		devices = append(devices, contracts.DeviceStateV1{
			DeviceID: "d-crit-" + string(rune('a'+i)),
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-10 * time.Second),
				Metrics: contracts.MetricsV2{
					CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
				},
				Condition: &contracts.ConditionV1{
					SchemaVersion: contracts.ConditionV1Version,
					Batteries:     []contracts.BatteryConditionV1{},
					Storage: []contracts.StorageConditionV1{{
						ID:                 "disk0",
						MediaType:          "hdd",
						BusType:            "sata",
						ReallocatedSectors: &contracts.MetricV2{Value: &reallocated, Unit: "count"},
					}},
				},
			},
		})
	}

	view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
	if err != nil {
		t.Fatalf("Overview error: %v", err)
	}
	if len(view.Rows) != OverviewRosterLimit || view.MoreRows != 5 {
		t.Fatalf("rows = %d, more = %d, want %d / 5", len(view.Rows), view.MoreRows, OverviewRosterLimit)
	}
	if view.AttentionCount != 5 {
		t.Fatalf("AttentionCount = %d, want 5", view.AttentionCount)
	}
	if len(view.Averages) != 1 || view.Averages[0].Short != "CPU" || view.Averages[0].Avg != 80 || view.Averages[0].Count != 5 {
		t.Fatalf("Averages = %+v, want CPU avg=80 count=5", view.Averages)
	}
	snap := view.DashboardSnapshot()
	if snap.AttentionCount != 5 || len(snap.Averages) != 1 || snap.Averages[0].Avg != 80 {
		t.Fatalf("snapshot = %+v", snap)
	}
}

// Subsystem counts come from server signals over every scanned device, and
// each roster row carries the signals and subsystems the server graded.
func TestOverviewSubsystemsFromServerSignalsBeforeTruncation(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	metric := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	build := func(age time.Duration) *OverviewView {
		sample := func(id string, metrics contracts.MetricsV2, memory *contracts.MemoryConditionV1) contracts.DeviceStateV1 {
			latest := &contracts.LatestSampleV1{Sequence: 1, Source: "endpoint", CollectedAt: now.Add(-age), Metrics: metrics}
			if memory != nil {
				latest.Condition = &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
					Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{}, Memory: memory}
			}
			return contracts.DeviceStateV1{DeviceID: id, Latest: latest}
		}
		devices := make([]contracts.DeviceStateV1, 0, OverviewRosterLimit+4)
		for i := range OverviewRosterLimit {
			devices = append(devices, contracts.DeviceStateV1{DeviceID: "d-none-" + string(rune('a'+i))})
		}
		// Busy but unthrottled and without memory counters: reported, never flagged.
		devices = append(devices, sample("d-busy", contracts.MetricsV2{CPUUtilization: metric(99, "percent"), MemoryPercent: metric(99, "percent")}, nil))
		devices = append(devices, sample("d-cool", contracts.MetricsV2{CPUUtilization: metric(20, "percent"), ThermalThrottlePercent: metric(0, "percent")},
			&contracts.MemoryConditionV1{WindowHours: 720, CorrectedErrors: metric(0, "count"), UncorrectedErrors: metric(0, "count")}))
		devices = append(devices, sample("d-throttled", contracts.MetricsV2{CPUUtilization: metric(40, "percent"), ThermalThrottlePercent: metric(30, "percent")}, nil))
		devices = append(devices, sample("d-ecc", contracts.MetricsV2{MemoryPercent: metric(30, "percent")},
			&contracts.MemoryConditionV1{WindowHours: 720, CorrectedErrors: metric(4, "count")}))
		view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
		if err != nil {
			t.Fatal(err)
		}
		if view.MoreRows != 4 {
			t.Fatalf("more rows = %d, want 4", view.MoreRows)
		}
		return view
	}
	// Current rows sort after the 12 no-sample rows and are truncated, yet
	// still count; offline rows sort first and stay on the roster.
	for _, age := range []time.Duration{10 * time.Second, 20 * time.Minute} {
		view := build(age)
		subs := map[string]OverviewSubsystem{}
		for _, sub := range view.Subsystems {
			subs[sub.Key] = sub
		}
		if cpu := subs["cpu"]; cpu.Reporting != 3 || cpu.Checked != 2 || cpu.Flagged != 1 || cpu.Critical != 1 || cpu.Average != "53%" {
			t.Fatalf("age %s: cpu = %+v", age, cpu)
		}
		if ram := subs["ram"]; ram.Reporting != 3 || ram.Checked != 2 || ram.Flagged != 1 || ram.Degraded != 1 {
			t.Fatalf("age %s: ram = %+v", age, ram)
		}
		if _, ok := subs["battery"]; ok {
			t.Fatalf("battery reported by nobody must be omitted: %+v", view.Subsystems)
		}
	}
	view := build(20 * time.Minute)
	rows := map[string]dashboardRow{}
	for _, row := range view.DashboardSnapshot().Rows {
		rows[row.ID] = row
	}
	if len(rows) != OverviewRosterLimit {
		t.Fatalf("roster = %d rows", len(rows))
	}
	busy := rows["d-busy"]
	if len(busy.ActiveSignals) != 0 || len(busy.FlaggedSubsystems) != 0 || strings.Join(busy.ReportingSubsystems, ",") != "ram,cpu" {
		t.Fatalf("busy row = %+v", busy)
	}
	if row := rows["d-throttled"]; strings.Join(row.ActiveSignals, ",") != "thermal_throttle" || strings.Join(row.FlaggedSubsystems, ",") != "cpu" {
		t.Fatalf("throttled row = %+v", row)
	}
	if row := rows["d-ecc"]; strings.Join(row.ActiveSignals, ",") != "corrected_memory_errors" || strings.Join(row.FlaggedSubsystems, ",") != "ram" {
		t.Fatalf("ecc row = %+v", row)
	}
}
