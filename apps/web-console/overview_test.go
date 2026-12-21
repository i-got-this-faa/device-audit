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
	// The landing roster is the action queue: the current device and the
	// revoked one need nothing and are left out.
	want := []string{"d-offline", "d-stale", "d-none"}
	if strings.Join(order, ",") != strings.Join(want, ",") || view.MoreRows != 0 || view.AttentionCount != 3 {
		t.Fatalf("order = %v, more = %d, attention = %d, want %v / 0 / 3", order, view.MoreRows, view.AttentionCount, want)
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
	if got := view.Rows[0].Readings[0]; !got.Known || got.Value != "42.2" || got.Fill != "42.25%" {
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
	// No-sample devices fill the entire roster.
	for i := range OverviewRosterLimit {
		devices = append(devices, contracts.DeviceStateV1{DeviceID: "d-nosample-" + string(rune('a'+i))})
	}
	// 5 current degraded devices must appear at the top of the roster (before
	// no-sample devices) and still contribute to AttentionCount and averages.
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
	for i := range 5 {
		wantID := "d-crit-" + string(rune('a'+i))
		if view.Rows[i].ID != wantID {
			t.Fatalf("row[%d] = %q, want failing online device %q ahead of no-sample devices", i, view.Rows[i].ID, wantID)
		}
	}
	// Devices that never reported need action too: 20 + 5.
	if view.AttentionCount != 25 {
		t.Fatalf("AttentionCount = %d, want 25", view.AttentionCount)
	}
	if len(view.Averages) != 1 || view.Averages[0].Short != "CPU" || view.Averages[0].Avg != 80 || view.Averages[0].Count != 5 {
		t.Fatalf("Averages = %+v, want CPU avg=80 count=5", view.Averages)
	}
	snap := view.DashboardSnapshot()
	if snap.AttentionCount != 25 || len(snap.Averages) != 1 || snap.Averages[0].Avg != 80 {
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
		wantMore := 2 // Only throttling and memory errors require attention while current.
		if age == 20*time.Minute {
			wantMore = 4
		}
		if view.MoreRows != wantMore {
			t.Fatalf("more rows = %d, want %d", view.MoreRows, wantMore)
		}
		return view
	}
	// Current rows with no actionable issue stay outside the queue, yet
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

func TestOverviewRanksConditionSeverityBeforeFreshness(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	metric := func(v float64, unit string) *contracts.MetricV2 {
		val := v
		return &contracts.MetricV2{Value: &val, Unit: unit}
	}
	withStorage := func(id string, age time.Duration, wear float64) contracts.DeviceStateV1 {
		return contracts.DeviceStateV1{
			DeviceID: id,
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-age),
				Condition: &contracts.ConditionV1{
					SchemaVersion: contracts.ConditionV1Version,
					Storage: []contracts.StorageConditionV1{{
						ID:             "disk-0",
						MediaType:      "ssd",
						BusType:        "nvme",
						PercentageUsed: metric(wear, "percent"),
					}},
				},
			},
		}
	}
	revokedAt := now.Add(-time.Hour)
	revokedCrit := withStorage("d-revoked-crit", 10*time.Second, 100)
	revokedCrit.RevokedAt = &revokedAt

	devices := []contracts.DeviceStateV1{
		withStorage("d-online-healthy", 10*time.Second, 5),
		withStorage("d-offline-healthy", 20*time.Minute, 5),
		overviewState("d-stale-none", 4*time.Minute, now, "endpoint"),
		{DeviceID: "d-nosample"},
		revokedCrit,
		withStorage("d-online-deg", 10*time.Second, 85),
		withStorage("d-online-crit", 10*time.Second, 100),
	}

	view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
	if err != nil {
		t.Fatalf("Overview error: %v", err)
	}
	got := make([]string, len(view.Rows))
	for i, r := range view.Rows {
		got[i] = r.ID
	}
	want := []string{
		"d-online-crit",
		"d-online-deg",
		"d-offline-healthy",
		"d-stale-none",
		"d-nosample",
	}
	// A revoked device and a healthy current one need no action.
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

func TestOverviewFiltersAcrossFullScannedFleet(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	metric := func(v float64, unit string) *contracts.MetricV2 {
		val := v
		return &contracts.MetricV2{Value: &val, Unit: unit}
	}
	// Critical storage devices overfill the default roster; 3 battery and 3
	// offline devices sort after them.
	storage := OverviewRosterLimit + 2
	total := storage + 6
	devices := make([]contracts.DeviceStateV1, 0, total)
	for i := range storage {
		devices = append(devices, contracts.DeviceStateV1{
			DeviceID: "d-stor-" + string(rune('a'+i)),
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-10 * time.Second),
				Metrics:     contracts.MetricsV2{MemoryPercent: metric(40, "percent")},
				Condition: &contracts.ConditionV1{
					SchemaVersion: contracts.ConditionV1Version,
					Storage: []contracts.StorageConditionV1{{
						ID:             "disk-0",
						MediaType:      "ssd",
						BusType:        "nvme",
						PercentageUsed: metric(100, "percent"),
					}},
				},
			},
		})
	}
	// 3 degraded battery devices beyond the roster.
	for i := range 3 {
		devices = append(devices, contracts.DeviceStateV1{
			DeviceID: "d-batt-" + string(rune('a'+i)),
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-10 * time.Second),
				Metrics:     contracts.MetricsV2{MemoryPercent: metric(50, "percent")},
				Condition: &contracts.ConditionV1{
					SchemaVersion: contracts.ConditionV1Version,
					Batteries: []contracts.BatteryConditionV1{{
						ID:                 "battery-0",
						DesignCapacity:     metric(50000, "milliwatt_hours"),
						FullChargeCapacity: metric(35000, "milliwatt_hours"),
					}},
				},
			},
		})
	}
	// 3 offline devices beyond the roster.
	for i := range 3 {
		devices = append(devices, overviewState("d-off-"+string(rune('a'+i)), 20*time.Minute, now, "endpoint"))
	}

	reader := overviewReader{pages: [][]contracts.DeviceStateV1{devices}}

	// Default view stays capped at OverviewRosterLimit.
	defView, err := Overview(context.Background(), reader, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(defView.Rows) != OverviewRosterLimit || defView.MoreRows != 8 || defView.Total != total {
		t.Fatalf("default view rows=%d more=%d total=%d", len(defView.Rows), defView.MoreRows, defView.Total)
	}

	// Signal filter reaches past the roster while preserving full fleet totals.
	sigView, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Signal: "battery_health"})
	if err != nil {
		t.Fatal(err)
	}
	if sigView.Total != total || len(sigView.Rows) != 3 || sigView.MoreRows != 0 {
		t.Fatalf("signal view total=%d rows=%d more=%d", sigView.Total, len(sigView.Rows), sigView.MoreRows)
	}
	for i, wantID := range []string{"d-batt-a", "d-batt-b", "d-batt-c"} {
		if sigView.Rows[i].ID != wantID {
			t.Fatalf("signal row[%d] = %q, want %q", i, sigView.Rows[i].ID, wantID)
		}
	}

	// Subsystem filter (flagged subsystem) returns every flagged storage device, not capped to the roster.
	subFlagged, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Subsystem: "storage"})
	if err != nil {
		t.Fatal(err)
	}
	if subFlagged.Total != total || len(subFlagged.Rows) != storage {
		t.Fatalf("storage subsystem view total=%d rows=%d, want %d/%d", subFlagged.Total, len(subFlagged.Rows), total, storage)
	}

	// Subsystem filter (healthy/unflagged subsystem) returns all reporting RAM
	// devices: the storage and battery ones.
	subHealthy, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Subsystem: "ram"})
	if err != nil {
		t.Fatal(err)
	}
	if len(subHealthy.Rows) != storage+3 {
		t.Fatalf("ram subsystem view rows=%d, want %d reporting devices", len(subHealthy.Rows), storage+3)
	}

	// Freshness filter returns all 3 offline devices hidden beyond the roster.
	offView, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Freshness: FreshnessOffline})
	if err != nil {
		t.Fatal(err)
	}
	if len(offView.Rows) != 3 {
		t.Fatalf("offline freshness view rows=%d, want 3", len(offView.Rows))
	}
	snap := sigView.DashboardSnapshot()
	if snap.Filter == nil || snap.Filter.Signal != "battery_health" {
		t.Fatalf("snapshot filter = %+v", snap.Filter)
	}

	// Name and ID search both reach devices past the default roster.
	devices[len(devices)-2].Name = "lab-a-002"
	named, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Search: "LAB-A"})
	if err != nil {
		t.Fatal(err)
	}
	if rows := named.DashboardSnapshot().Rows; len(rows) != 1 || rows[0].Name != "lab-a-002" || rows[0].ID != "d-off-b" || rows[0].URL != "/console/devices/d-off-b" {
		t.Fatalf("name search = %+v", rows)
	}
	searchView, err := OverviewFiltered(context.Background(), reader, false, now, OverviewFilter{Search: "D-OFF-B"})
	if err != nil {
		t.Fatal(err)
	}
	if searchView.Total != total || len(searchView.Rows) != 1 || searchView.Rows[0].ID != "d-off-b" || searchView.MoreRows != 0 {
		t.Fatalf("search view total=%d rows=%+v more=%d", searchView.Total, searchView.Rows, searchView.MoreRows)
	}
	searchSnap := searchView.DashboardSnapshot()
	if searchSnap.Filter == nil || searchSnap.Filter.Search != "D-OFF-B" {
		t.Fatalf("search snapshot filter = %+v", searchSnap.Filter)
	}
}

func TestOverviewSeparatesGPUUnitsAndTracksGradedStorageEvidence(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	metric := func(v float64, unit string) *contracts.MetricV2 {
		val := v
		return &contracts.MetricV2{Value: &val, Unit: unit}
	}
	devices := []contracts.DeviceStateV1{
		{
			DeviceID: "d-gpu-util-info-stor",
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-10 * time.Second),
				Metrics: contracts.MetricsV2{
					GPUUtilization: metric(20, "percent"),
				},
				Condition: &contracts.ConditionV1{
					SchemaVersion: contracts.ConditionV1Version,
					Storage: []contracts.StorageConditionV1{{
						ID:           "disk-0",
						MediaType:    "ssd",
						BusType:      "nvme",
						PowerOnHours: metric(120, "hours"),
					}},
				},
			},
		},
		{
			DeviceID: "d-gpu-temp-only",
			Latest: &contracts.LatestSampleV1{
				Sequence:    1,
				Source:      "endpoint",
				CollectedAt: now.Add(-10 * time.Second),
				Metrics: contracts.MetricsV2{
					GPUTemperatureC: metric(80, "celsius"),
				},
			},
		},
	}

	view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]OverviewSubsystem{}
	for _, sub := range view.Subsystems {
		byKey[sub.Key] = sub
	}
	gpu := byKey["gpu"]
	if gpu.Reporting != 2 || gpu.Average != "20% · 80°C" {
		t.Fatalf("GPU subsystem mixed units or miscounted reporting: %+v", gpu)
	}
	stor := byKey["storage"]
	if stor.Reporting != 1 || stor.Checked != 0 || stor.Flagged != 0 {
		t.Fatalf("info-only storage must have Reporting=1 Checked=0 Flagged=0, got %+v", stor)
	}
}

// A full disk needs action even when SMART and battery are healthy, high load
// alone does not, and a revoked device's last sample is not fleet condition.
func TestOverviewQueuesOperationalFaultsAndIgnoresRevokedHistory(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	metric := func(v float64) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: "percent"} }
	sample := func(id string, metrics contracts.MetricsV2, condition *contracts.ConditionV1) contracts.DeviceStateV1 {
		return contracts.DeviceStateV1{DeviceID: id, Latest: &contracts.LatestSampleV1{Sequence: 1, Source: "endpoint",
			CollectedAt: now.Add(-10 * time.Second), Metrics: metrics, Condition: condition}}
	}
	storage := func(wear float64) *contracts.ConditionV1 {
		return &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{{
			ID: "disk-0", MediaType: "ssd", BusType: "nvme", PercentageUsed: metric(wear)}}}
	}
	revokedAt := now.Add(-time.Hour)
	revoked := sample("d-revoked", contracts.MetricsV2{}, storage(100))
	revoked.RevokedAt = &revokedAt
	devices := []contracts.DeviceStateV1{
		sample("d-healthy", contracts.MetricsV2{}, storage(5)),
		sample("d-disk-full", contracts.MetricsV2{DiskUsedPercent: metric(98)}, storage(5)),
		sample("d-busy", contracts.MetricsV2{CPUUtilization: metric(99)}, storage(5)),
		revoked,
	}
	view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Rows) != 1 || view.Rows[0].ID != "d-disk-full" || view.AttentionCount != 1 || view.OperationalCount != 1 {
		t.Fatalf("queue = %+v, attention = %d", view.Rows, view.AttentionCount)
	}
	if view.Condition.Critical != 0 || view.Condition.Healthy != 3 || view.Condition.Reported != 3 {
		t.Fatalf("revoked history counted in condition: %+v", view.Condition)
	}
	for _, signal := range view.Signals {
		if signal.Signal == "percentage_used" {
			t.Fatalf("revoked device's wear counted as a fleet signal: %+v", view.Signals)
		}
	}
	filtered, err := OverviewFiltered(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now, OverviewFilter{Search: "d-revoked"})
	if err != nil || len(filtered.Rows) != 1 {
		t.Fatalf("a revoked device must stay searchable: %+v %v", filtered.Rows, err)
	}
}

func TestOverviewReportingAndLatestSampleFreshness(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	revokedAt := now.Add(-time.Hour)
	revokedNewest := overviewState("d-revoked", 2*time.Second, now, "endpoint")
	revokedNewest.RevokedAt = &revokedAt
	devices := []contracts.DeviceStateV1{
		overviewState("d-live-newer", 15*time.Second, now, "endpoint"),
		overviewState("d-live-older", 95*time.Second, now, "endpoint"),
		overviewState("d-fixture", 40*time.Second, now, "fixture"),
		{DeviceID: "d-none"},
		revokedNewest,
	}
	view, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{devices}}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	snap := view.DashboardSnapshot()
	if snap.Reporting != 3 || snap.Total != 5 {
		t.Fatalf("reporting/total = %d/%d, want 3/5", snap.Reporting, snap.Total)
	}
	if snap.LatestSampleAgeSeconds == nil || *snap.LatestSampleAgeSeconds != 15 || snap.LatestSampleClockAhead || snap.LatestSampleAt != utc(now.Add(-15*time.Second)) {
		t.Fatalf("latest sample = at=%q age=%v ahead=%v, want 15s (ignoring revoked)", snap.LatestSampleAt, snap.LatestSampleAgeSeconds, snap.LatestSampleClockAhead)
	}
	if got := strings.Join(view.LiveActiveDeviceIDs, ","); got != "d-live-newer,d-live-older,d-none" {
		t.Fatalf("LiveActiveDeviceIDs = %q, want non-revoked non-fixture devices", got)
	}

	// When no active device has reported a sample, LatestSampleAgeSeconds must stay nil, not 0.
	noSamples, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{
		{{DeviceID: "d-none"}, revokedNewest},
	}}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	noSampleSnap := noSamples.DashboardSnapshot()
	if noSampleSnap.LatestSampleAgeSeconds != nil || noSampleSnap.LatestSampleAt != "" || noSampleSnap.Reporting != 0 {
		t.Fatalf("no-sample fleet must leave freshness nil: %+v", noSampleSnap)
	}

	// Clock-ahead samples report age 0 and set LatestSampleClockAhead.
	ahead, err := Overview(context.Background(), overviewReader{pages: [][]contracts.DeviceStateV1{
		{overviewState("d-ahead", -30*time.Second, now, "endpoint")},
	}}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	aheadSnap := ahead.DashboardSnapshot()
	if aheadSnap.LatestSampleAgeSeconds == nil || *aheadSnap.LatestSampleAgeSeconds != 0 || !aheadSnap.LatestSampleClockAhead {
		t.Fatalf("clock-ahead freshness = %+v", aheadSnap)
	}
}
