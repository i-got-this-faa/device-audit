package telemetry

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestThermalZoneReadingsPairsThrottleWithTemperature(t *testing.T) {
	temps := []CounterItem{{Name: `\_TZ.GFXZ`, Value: 320}, {Name: `\_TZ.CPUZ`, Value: 361}, {Name: `\_TZ.BATZ`, Value: 305}}
	limits := []CounterItem{
		{Name: `\_TZ.CPUZ`, Value: 70},  // 30 % withheld
		{Name: `\_TZ.GFXZ`, Value: 100}, // unconstrained
		{Name: `\_TZ.EXTZ`, Value: 120}, // no temperature instance; clamps to 0
	}
	readings, err := ThermalZoneReadings(temps, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		metric, instance string
		value            float64
		known            bool
		reason           string
	}
	var got []row
	for _, r := range readings {
		x := row{metric: r.Metric, instance: r.Instance, reason: r.MissingReason}
		if r.Value != nil {
			x.value, x.known = *r.Value, true
		}
		got = append(got, x)
	}
	// Zones are indexed by sorted temperature instance name: BATZ, CPUZ, GFXZ.
	want := []row{
		{MetricACPIZoneTemperature, "zone-0", 305 - 273.15, true, ""},
		{MetricACPIZoneThrottle, "zone-0", 0, false, ReasonSensorUnavailable},
		{MetricACPIZoneTemperature, "zone-1", 361 - 273.15, true, ""},
		{MetricACPIZoneThrottle, "zone-1", 30, true, ""},
		{MetricACPIZoneTemperature, "zone-2", 320 - 273.15, true, ""},
		{MetricACPIZoneThrottle, "zone-2", 0, true, ""},
		{MetricACPIZoneThrottle, "zone-3", 0, true, ""},
	}
	if len(got) != len(want) {
		t.Fatalf("readings = %+v", got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.metric != w.metric || g.instance != w.instance || g.known != w.known || g.reason != w.reason || (w.known && math.Abs(g.value-w.value) > 1e-9) {
			t.Fatalf("reading %d = %+v, want %+v", i, g, w)
		}
	}

	// A failed passive-limit read keeps the temperatures and nulls every throttle.
	readings, err = ThermalZoneReadings(temps, nil, PDHFailure(PDHAccessDenied))
	if err != nil || len(readings) != 6 {
		t.Fatalf("readings = %+v err=%v", readings, err)
	}
	for _, r := range readings {
		switch r.Metric {
		case MetricACPIZoneTemperature:
			if r.Value == nil {
				t.Fatalf("temperature lost: %+v", r)
			}
		case MetricACPIZoneThrottle:
			if r.Value != nil || r.MissingReason != ReasonPermissionDenied || r.Detail != "pdh_access_denied" {
				t.Fatalf("throttle = %+v", r)
			}
		}
	}
	// A negative limit clamps to a full throttle; an invalid counter is null.
	readings, _ = ThermalZoneReadings([]CounterItem{{Name: "a", Value: 330}, {Name: "b", Value: 330}},
		[]CounterItem{{Name: "a", Value: -5}, {Name: "b", Status: 0xC0000BC6}}, nil)
	if *readings[1].Value != 100 || readings[3].Value != nil || readings[3].MissingReason != ReasonCollectionError {
		t.Fatalf("clamped/invalid = %+v %+v", readings[1], readings[3])
	}
	if _, err := ThermalZoneReadings(nil, limits, nil); err == nil {
		t.Fatal("no temperature zones did not fail the source")
	}
}

func TestMetricsV2ThrottleAndNetworkRates(t *testing.T) {
	sample := SensorSample{Sources: []SourceResult{
		{Source: SensorThermal, Readings: []SensorReading{
			{Metric: MetricACPIZoneTemperature, Value: f64(80)},
			{Metric: MetricACPIZoneThrottle, Value: f64(0)},
			{Metric: MetricACPIZoneThrottle, Value: f64(42)},
			{Metric: MetricACPIZoneThrottle, MissingReason: ReasonSensorUnavailable},
		}},
		{Source: SensorNetwork, Readings: []SensorReading{
			{Metric: MetricNetworkReceivedRate, Instance: "interface-0", Value: f64(1500)},
			{Metric: MetricNetworkSentRate, Instance: "interface-0", Value: f64(250)},
			{Metric: MetricNetworkReceivedRate, Instance: "interface-1", Value: f64(500.5)},
			{Metric: MetricNetworkSentRate, Instance: "interface-1", MissingReason: ReasonSensorUnavailable, Detail: "interface_down"},
		}},
	}}
	m := sample.MetricsV2()
	if m.ThermalThrottlePercent == nil || *m.ThermalThrottlePercent.Value != 42 || m.ThermalThrottlePercent.Unit != UnitPercent {
		t.Fatalf("throttle = %+v", m.ThermalThrottlePercent)
	}
	if m.NetworkReceivedBPS == nil || *m.NetworkReceivedBPS.Value != 2000.5 || m.NetworkReceivedBPS.Unit != "bytes_per_second" {
		t.Fatalf("received = %+v", m.NetworkReceivedBPS)
	}
	if m.NetworkSentBPS == nil || *m.NetworkSentBPS.Value != 250 {
		t.Fatalf("sent = %+v", m.NetworkSentBPS)
	}
	payload := contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: "device-1", CollectedAt: time.Now(),
		Source: "endpoint", Metrics: m, Inventory: contracts.InventoryV2{Components: []contracts.ComponentV2{}}, LogReferences: []contracts.LogReferenceV2{}}
	if err := payload.Validate(); err != nil {
		t.Fatalf("mapped metrics do not validate: %v", err)
	}

	allDown := SensorSample{Sources: []SourceResult{{Source: SensorNetwork, Readings: []SensorReading{
		{Metric: MetricNetworkReceivedRate, MissingReason: ReasonSensorUnavailable},
		{Metric: MetricNetworkReceivedRate, MissingReason: ReasonPermissionDenied},
	}}}}.MetricsV2()
	if allDown.NetworkReceivedBPS == nil || allDown.NetworkReceivedBPS.Value != nil || allDown.NetworkReceivedBPS.MissingReason != ReasonPermissionDenied {
		t.Fatalf("all-null received = %+v", allDown.NetworkReceivedBPS)
	}
	if allDown.NetworkSentBPS != nil || allDown.ThermalThrottlePercent != nil {
		t.Fatalf("unconfigured metrics were filled: %+v", allDown)
	}
}

func TestMemoryConditionCountsAndReasons(t *testing.T) {
	m := MemoryCondition(MemoryErrorProbe{WindowHours: MemoryErrorWindowHours,
		Corrected:   MemoryErrorCount{Count: 3},
		Uncorrected: MemoryErrorCount{Err: sensorErr(ErrPermissionDenied, "event_log_access_denied")},
	})
	if m.WindowHours != 720 || *m.CorrectedErrors.Value != 3 || m.CorrectedErrors.Unit != "count" {
		t.Fatalf("memory = %+v", m)
	}
	if m.UncorrectedErrors.Value != nil || m.UncorrectedErrors.MissingReason != ReasonPermissionDenied {
		t.Fatalf("denied count = %+v", m.UncorrectedErrors)
	}
	unavailable := MemoryCondition(MemoryErrorProbe{WindowHours: 720,
		Corrected: MemoryErrorCount{Err: sensorErr(ErrSensorUnavailable, "event_channel_absent")}})
	if unavailable.CorrectedErrors.MissingReason != ReasonSensorUnavailable || *unavailable.UncorrectedErrors.Value != 0 {
		t.Fatalf("unavailable = %+v", unavailable)
	}

	q := MemoryErrorQuery(WHEACorrectedMemoryErrorEvent, MemoryErrorWindowHours)
	for _, part := range []string{"@Name='Microsoft-Windows-WHEA-Logger'", "EventID=47", "timediff(@SystemTime) <= 2592000000"} {
		if !strings.Contains(q, part) {
			t.Fatalf("query %q lacks %q", q, part)
		}
	}
}

func TestConditionFromProbesAttachesMemoryWithoutRisk(t *testing.T) {
	probe := MemoryErrorProbe{WindowHours: 720, Corrected: MemoryErrorCount{Count: 1}, Uncorrected: MemoryErrorCount{Count: 0}}
	c, err := ConditionFromProbes(nil, nil, &probe)
	if err != nil || c.Memory == nil || *c.Memory.CorrectedErrors.Value != 1 {
		t.Fatalf("condition = %+v err=%v", c, err)
	}
	// A memory block that does not validate is dropped; the rest is kept.
	bad := MemoryErrorProbe{WindowHours: 0, Corrected: MemoryErrorCount{Count: 1}}
	c, err = ConditionFromProbes(nil, nil, &bad)
	if err != nil || c == nil || c.Memory != nil {
		t.Fatalf("invalid memory kept: %+v err=%v", c, err)
	}
	if c, err := ConditionFromProbes(nil, nil, nil); err != nil || c.Memory != nil {
		t.Fatalf("nil memory = %+v err=%v", c, err)
	}
}

func TestMemoryQueryDeadlines(t *testing.T) {
	if wait, err := waitMilliseconds(context.Background(), 1234); err != nil || wait != 1234 {
		t.Fatalf("no deadline wait=%d err=%v", wait, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if wait, err := waitMilliseconds(ctx, 1); err != nil || wait == 0 || wait > 2000 {
		t.Fatalf("deadline wait=%d err=%v", wait, err)
	}
	past, cancelPast := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelPast()
	if _, err := waitMilliseconds(past, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("passed deadline err=%v", err)
	}
	memCtx, cancelMem := memoryQueryContext(ctx)
	defer cancelMem()
	parent, _ := ctx.Deadline()
	child, ok := memCtx.Deadline()
	if !ok || parent.Sub(child) != memoryQueryReserve {
		t.Fatalf("memory deadline %v is not %v before %v", child, memoryQueryReserve, parent)
	}
}
