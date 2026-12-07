package health

import (
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func cm(v float64, unit string) *contracts.MetricV2 {
	return &contracts.MetricV2{Value: &v, Unit: unit}
}

func findingsBySignal(a ConditionAssessment) map[string]ConditionFinding {
	out := map[string]ConditionFinding{}
	for _, f := range a.Findings {
		out[f.Component+"/"+f.Signal] = f
	}
	return out
}

func TestAssessConditionThresholds(t *testing.T) {
	cond := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{
			{ID: "battery-0", DesignCapacity: cm(50000, "milliwatt_hours"), FullChargeCapacity: cm(39000, "milliwatt_hours"), CycleCount: cm(400, "count")},
			{ID: "battery-1", DesignCapacity: cm(50000, "milliwatt_hours"), FullChargeCapacity: &contracts.MetricV2{Unit: "milliwatt_hours", MissingReason: "permission_denied"}},
		},
		Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "ssd", BusType: "nvme", CriticalWarningFlags: cm(0, "bitmask"), PercentageUsed: cm(100, "percent"),
				AvailableSpare: cm(100, "percent"), AvailableSpareThreshold: cm(10, "percent"), MediaErrors: cm(0, "count"), TemperatureC: cm(41, "celsius")},
			{ID: "disk-1", MediaType: "hdd", BusType: "sata", FailurePredicted: cm(0, "flag"), ReallocatedSectors: cm(8, "count"),
				PendingSectors: &contracts.MetricV2{Unit: "count", MissingReason: "permission_denied"}},
		}}
	got := AssessCondition(cond, nil)
	if !got.Reported || got.RulesVersion != ConditionRulesVersion || got.Status != ConditionCritical {
		t.Fatalf("assessment = %+v", got)
	}
	f := findingsBySignal(got)
	cases := map[string]string{
		"battery-0/battery_health": ConditionDegraded, "battery-0/cycle_count": ConditionInfo,
		"battery-1/battery_health": ConditionUnknown, "disk-1/failure_predicted": ConditionHealthy,
		"disk-0/percentage_used": ConditionCritical, "disk-0/available_spare": ConditionHealthy,
		"disk-0/media_errors": ConditionHealthy, "disk-0/temperature_c": ConditionInfo,
		"disk-1/reallocated_sectors": ConditionDegraded, "disk-1/pending_sectors": ConditionUnknown,
	}
	for key, want := range cases {
		if f[key].Status != want {
			t.Errorf("%s = %s, want %s", key, f[key].Status, want)
		}
	}
	if v := f["battery-0/battery_health"].Value; v == nil || *v != 78 {
		t.Fatalf("battery health = %v", v)
	}
	if f["battery-1/battery_health"].MissingReason != "permission_denied" || f["disk-1/pending_sectors"].MissingReason != "permission_denied" {
		t.Fatal("missing reasons must survive")
	}
	if _, ok := f["disk-1/uncorrectable_sectors"]; ok {
		t.Fatal("an omitted counter must not become a finding")
	}
}

func TestAssessConditionWithoutSignalsIsUnknown(t *testing.T) {
	if got := AssessCondition(nil, nil); got.Reported || got.Status != ConditionUnknown || len(got.Findings) != 0 {
		t.Fatalf("no condition = %+v", got)
	}
	empty := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{}}
	if got := AssessCondition(empty, nil); !got.Reported || got.Status != ConditionUnknown {
		t.Fatalf("empty condition = %+v", got)
	}
}

func TestCPULoadSkipsUnknownAndNeedsSustainedSamples(t *testing.T) {
	var metrics []contracts.MetricsV2
	for range 12 {
		metrics = append(metrics, contracts.MetricsV2{CPUUtilization: cm(90, "percent")})
	}
	metrics = append(metrics, contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Unit: "percent", MissingReason: "collection_error"}}, contracts.MetricsV2{})
	load := CPULoadFrom(24*time.Hour, metrics)
	if load.Samples != 12 || *load.Average != 90 || *load.Peak != 90 {
		t.Fatalf("load = %+v", load)
	}
	if got := AssessCondition(nil, &load); got.Status != ConditionDegraded || got.Findings[0].Status != ConditionDegraded {
		t.Fatalf("sustained load = %+v", got)
	}
	short := CPULoadFrom(time.Hour, metrics[:3])
	if got := AssessCondition(nil, &short); got.Status != ConditionUnknown || got.Findings[0].Status != ConditionInfo {
		t.Fatalf("short window = %+v", got)
	}
	none := CPULoadFrom(time.Hour, nil)
	if got := AssessCondition(nil, &none); got.Findings[0].Value != nil || got.Findings[0].Status != ConditionUnknown {
		t.Fatalf("no samples = %+v", got)
	}
}

// Thresholds apply to the exact value; only the displayed value is rounded.
func TestConditionGradesBeforeRounding(t *testing.T) {
	b := batteryFindings(contracts.BatteryConditionV1{ID: "battery-0", DesignCapacity: cm(5000, "milliwatt_hours"), FullChargeCapacity: cm(2998, "milliwatt_hours")})[0]
	if b.Status != ConditionCritical || b.Value == nil || *b.Value != 60 {
		t.Fatalf("59.96%% battery = %s %v", b.Status, b.Value)
	}
	avg := 84.96
	c := cpuFinding(CPULoad{Window: time.Hour, Samples: SustainedCPUMinSamples, Average: &avg})
	if c.Status != ConditionHealthy || *c.Value != 85 {
		t.Fatalf("84.96%% CPU = %s %v", c.Status, *c.Value)
	}
	avg = 85
	if c := cpuFinding(CPULoad{Window: time.Hour, Samples: SustainedCPUMinSamples, Average: &avg}); c.Status != ConditionDegraded {
		t.Fatalf("85%% CPU = %s", c.Status)
	}
}

func TestAssessConditionGradesNVMeCriticalWarningReadOnlyBit(t *testing.T) {
	cond := &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries:     []contracts.BatteryConditionV1{},
		Storage: []contracts.StorageConditionV1{
			{
				ID:                      "disk-0",
				MediaType:               "ssd",
				BusType:                 "nvme",
				PercentageUsed:          cm(10, "percent"),
				AvailableSpare:          cm(100, "percent"),
				AvailableSpareThreshold: cm(10, "percent"),
				MediaErrors:             cm(0, "count"),
				CriticalWarningFlags:    cm(8, "bitmask"), // bit 3: media read-only
			},
		},
	}
	got := AssessCondition(cond, nil)
	if got.Status != ConditionCritical {
		t.Fatalf("NVMe Critical Warning bit 3 (read-only) = %s, want critical (%+v)", got.Status, got.Findings)
	}
}
