package main

import (
	"math"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

const historySamples = 8

func (n node) hasTelemetry() bool { return n.Freshness != "no-sample" }

// lastAge is how old the newest fixture sample is. Freshness uses collected_at,
// so a sample delivered now can still read as stale or offline.
func (n node) lastAge() time.Duration {
	switch n.Freshness {
	case "stale":
		return 8 * time.Minute
	case "offline":
		return 45 * time.Minute
	case "current":
		return 20 * time.Second
	default:
		return 0
	}
}

// sampleTimes returns historySamples instants inside the console's default
// 24-hour history window, oldest first, ending at the node's freshness age.
func (n node) sampleTimes(now time.Time) []time.Time {
	end := now.Add(-n.lastAge()).UTC().Truncate(time.Second)
	start := now.Add(-23 * time.Hour).UTC().Truncate(time.Second)
	if !start.Before(end) {
		start = end.Add(-time.Hour)
	}
	out := make([]time.Time, historySamples)
	span := end.Sub(start)
	for i := range out {
		out[i] = start.Add(span * time.Duration(i) / time.Duration(historySamples-1))
	}
	out[len(out)-1] = end
	return out
}

func (n node) sample(at time.Time, index int) (contracts.TelemetryV2, error) {
	vary := func(base, lo, hi float64) float64 {
		delta := []float64{-6, -2, 4, -3, 7, 1, -1, 0}[index%8]
		v := math.Min(hi, math.Max(lo, base+delta))
		return math.Round(v*10) / 10
	}
	metric := func(v float64, unit string) *contracts.MetricV2 {
		v = math.Round(v*10) / 10
		return &contracts.MetricV2{Value: &v, Unit: unit}
	}
	sample := contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version,
		DeviceID:      n.DeviceID,
		CollectedAt:   at.UTC().Truncate(time.Second),
		Source:        "fixture",
		Metrics: contracts.MetricsV2{
			CPUUtilization:   metric(vary(n.CPUPercent, 2, 98), "percent"),
			MemoryPercent:    metric(vary(n.MemoryPercent, 8, 97), "percent"),
			DiskUsedPercent:  metric(math.Min(100, n.DiskPercent+float64(index)*0.1), "percent"),
			TemperatureC:     metric(vary(n.TemperatureC, 28, 90), "celsius"),
			NetworkLatencyMS: metric(math.Max(0.5, n.LatencyMS+float64(index%3)-1), "milliseconds"),
		},
		Inventory:     n.inventory(),
		LogReferences: []contracts.LogReferenceV2{},
		Condition:     n.condition(),
	}
	if n.BatteryPercent != nil {
		sample.Metrics.BatteryPercent = metric(vary(*n.BatteryPercent, 5, 100), "percent")
	} else if n.Role != "laptop" && n.Role != "field" {
		sample.Metrics.BatteryPercent = &contracts.MetricV2{Unit: "percent", MissingReason: "not_applicable"}
	}
	if err := sample.Validate(); err != nil {
		return contracts.TelemetryV2{}, err
	}
	return sample, nil
}

func (n node) inventory() contracts.InventoryV2 {
	components := []contracts.ComponentV2{
		{ID: "host", Type: "hostname", Model: n.Hostname},
		{ID: "machine", Type: "machine-id", Model: n.MachineID},
		{ID: "os", Type: "operating-system", Model: n.OS},
		{ID: "cpu-0", Type: "cpu", Model: n.CPUModel},
		{ID: "memory:dimm-0", Type: "memory", Model: n.Memory},
		{ID: "storage:disk-0", Type: "storage", Model: n.StorageModel},
		{ID: "demo-flag", Type: "demo", Model: "simulated fixture telemetry; not a physical device"},
	}
	return contracts.InventoryV2{GroupID: n.GroupID, NetworkSegmentID: n.NetworkSegmentID, Components: components}
}

func (n node) condition() *contracts.ConditionV1 {
	if !n.hasTelemetry() || n.FailureMode == "omitted" {
		return nil
	}
	denied := func(unit string) *contracts.MetricV2 {
		return &contracts.MetricV2{Unit: unit, MissingReason: "permission_denied"}
	}
	c := &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries:     []contracts.BatteryConditionV1{},
		Storage:       []contracts.StorageConditionV1{},
	}
	if n.FailureMode == "unreadable" {
		c.Storage = append(c.Storage, contracts.StorageConditionV1{
			ID: "disk-0", MediaType: "unknown", BusType: "unknown",
			FailurePredicted: denied("flag"), PowerOnHours: denied("hours"),
			ReallocatedSectors: denied("count"),
		})
		return c
	}
	count := func(v float64, unit string) *contracts.MetricV2 {
		v = math.Round(v)
		return &contracts.MetricV2{Value: &v, Unit: unit}
	}
	design, full, cycles := 56000.0, 51500.0, 180.0
	wear, realloc, pending, uncorrectable := 18.0, 0.0, 0.0, 0.0
	media, predicted, spare, threshold := 0.0, 0.0, 96.0, 10.0
	hours := 2400.0 + float64(len(n.DeviceID)*137)
	mediaType, bus := "ssd", "nvme"
	switch n.FailureMode {
	case "battery":
		cycles = 960
		if n.Condition == "critical" {
			full = 27000 // 48.2% of design: critical below 60%
		} else {
			full = 40000 // 71.4% of design: degraded below 80%
		}
	case "wear":
		if n.Condition == "critical" {
			wear, spare = 112, 22
		} else {
			wear, spare = 86, 40
		}
	case "reallocated":
		mediaType, bus, realloc = "hdd", "sata", 14
	case "media":
		media = 6
	case "predicted":
		mediaType, bus = "hdd", "sata"
		predicted, realloc, pending, uncorrectable = 1, 84, 9, 3
	case "spare":
		spare, wear = 4, 70
	}
	if n.Role == "laptop" || n.Role == "field" {
		c.Batteries = append(c.Batteries, contracts.BatteryConditionV1{
			ID: "battery-0", DesignCapacity: count(design, "milliwatt_hours"),
			FullChargeCapacity: count(full, "milliwatt_hours"), CycleCount: count(cycles, "count"),
		})
	}
	disk := contracts.StorageConditionV1{
		ID: "disk-0", MediaType: mediaType, BusType: bus,
		PowerOnHours: count(hours, "hours"),
		TemperatureC: &contracts.MetricV2{Value: floatPtr(math.Round((34+n.CPUPercent*0.15)*10) / 10), Unit: "celsius"},
	}
	if bus == "nvme" {
		disk.CriticalWarningFlags = count(0, "bitmask")
		disk.PercentageUsed = count(wear, "percent")
		disk.AvailableSpare = count(spare, "percent")
		disk.AvailableSpareThreshold = count(threshold, "percent")
		disk.MediaErrors = count(media, "count")
		disk.UnsafeShutdowns = count(4, "count")
	} else {
		disk.FailurePredicted = count(predicted, "flag")
		disk.ReallocatedSectors = count(realloc, "count")
		disk.PendingSectors = count(pending, "count")
		disk.UncorrectableSectors = count(uncorrectable, "count")
	}
	c.Storage = append(c.Storage, disk)
	return c
}

func floatPtr(v float64) *float64 { return &v }

// expectedCondition is the dashboard grade of the newest sample.
func (n node) expectedCondition() string {
	if !n.hasTelemetry() || n.FailureMode == "omitted" {
		return "not-reported"
	}
	sample, err := n.sample(time.Now().UTC(), historySamples-1)
	if err != nil {
		return "invalid"
	}
	if sample.Condition == nil {
		return "not-reported"
	}
	return health.AssessCondition(health.ConditionInput{Latest: sample.Condition}).Status
}
