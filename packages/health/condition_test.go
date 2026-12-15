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

func TestAssessConditionThresholdsAndDomainSeparation(t *testing.T) {
	cond := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{
			{ID: "battery-0", DesignCapacity: cm(50000, "milliwatt_hours"), FullChargeCapacity: cm(39000, "milliwatt_hours"), CycleCount: cm(400, "count")},
			{ID: "battery-1", DesignCapacity: cm(50000, "milliwatt_hours"), FullChargeCapacity: &contracts.MetricV2{Unit: "milliwatt_hours", MissingReason: "permission_denied"}},
		},
		Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "ssd", BusType: "nvme", CriticalWarningFlags: cm(0, "bitmask"), PercentageUsed: cm(100, "percent"),
				AvailableSpare: cm(100, "percent"), AvailableSpareThreshold: cm(10, "percent"), MediaErrors: cm(0, "count"),
				ErrorLogEntries: cm(12, "count"), WarningTemperatureMinutes: cm(5, "minutes"), CriticalTemperatureMinutes: cm(1, "minutes"),
				TemperatureC: cm(41, "celsius")},
			{ID: "disk-1", MediaType: "hdd", BusType: "sata", FailurePredicted: cm(0, "flag"), ReallocatedSectors: cm(8, "count"),
				PendingSectors: &contracts.MetricV2{Unit: "count", MissingReason: "permission_denied"}},
		}}
	got := AssessCondition(ConditionInput{Latest: cond})
	if !got.Reported || got.RulesVersion != ConditionRulesVersion || got.Status != ConditionCritical || got.HardwareStatus != ConditionCritical || got.OperationalStatus != ConditionHealthy {
		t.Fatalf("assessment = %+v", got)
	}
	f := findingsBySignal(got)
	cases := map[string]string{
		"battery-0/battery_health":            ConditionDegraded,
		"battery-0/cycle_count":               ConditionInfo,
		"battery-1/battery_health":            ConditionUnknown,
		"disk-0/critical_warning_flags":       ConditionHealthy,
		"disk-0/percentage_used":              ConditionCritical,
		"disk-0/available_spare":              ConditionHealthy,
		"disk-0/media_errors":                 ConditionHealthy,
		"disk-0/critical_temperature_minutes": ConditionDegraded,
		"disk-0/warning_temperature_minutes":  ConditionInfo,
		"disk-0/error_log_entries":            ConditionInfo,
		"disk-0/temperature_c":                ConditionHealthy,
		"disk-1/failure_predicted":            ConditionHealthy,
		"disk-1/reallocated_sectors":          ConditionDegraded,
		"disk-1/pending_sectors":              ConditionUnknown,
	}
	for key, want := range cases {
		if f[key].Status != want {
			t.Errorf("%s = %s, want %s", key, f[key].Status, want)
		}
	}
	if f["disk-0/temperature_c"].Domain != DomainOperationalPressure || f["disk-0/percentage_used"].Domain != DomainHardwareWear {
		t.Fatalf("unexpected domains: temp=%s wear=%s", f["disk-0/temperature_c"].Domain, f["disk-0/percentage_used"].Domain)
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

func TestNVMeCriticalWarningBitmaskAndMonotonicDeltas(t *testing.T) {
	for mask, want := range map[float64]string{
		0:                           ConditionHealthy,
		NVMeWarnTemperature:         ConditionDegraded,
		NVMeWarnVolatileBackup:      ConditionDegraded,
		NVMeWarnSpareBelowThreshold: ConditionCritical,
		NVMeWarnReliabilityDegraded: ConditionCritical,
		NVMeWarnMediaReadOnly:       ConditionCritical,
		NVMeWarnTemperature | 1<<2:  ConditionCritical,
	} {
		cond := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "ssd", BusType: "nvme", CriticalWarningFlags: cm(mask, "bitmask")},
		}}
		got := AssessCondition(ConditionInput{Latest: cond})
		if got.HardwareStatus != want {
			t.Errorf("mask %v: status = %s, want %s", mask, got.HardwareStatus, want)
		}
	}

	earlier := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{
		{ID: "disk-0", MediaType: "ssd", BusType: "nvme", WarningTemperatureMinutes: cm(5, "minutes"), CriticalTemperatureMinutes: cm(1, "minutes"), ErrorLogEntries: cm(10, "count")},
	}}
	later := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{
		{ID: "disk-0", MediaType: "ssd", BusType: "nvme", WarningTemperatureMinutes: cm(8, "minutes"), CriticalTemperatureMinutes: cm(2, "minutes"), ErrorLogEntries: cm(14, "count")},
	}}
	deltas := StorageDeltasFrom([]*contracts.ConditionV1{earlier, later})
	got := AssessCondition(ConditionInput{Latest: later, StorageDelta: deltas})
	f := findingsBySignal(got)
	if f["disk-0/critical_temperature_minutes"].Status != ConditionCritical ||
		f["disk-0/warning_temperature_minutes"].Status != ConditionDegraded ||
		f["disk-0/error_log_entries"].Status != ConditionDegraded {
		t.Fatalf("increasing NVMe timers/errors = %+v", f)
	}

	// Counter reset (latest < earliest) leaves delta nil rather than degrading.
	resetDeltas := StorageDeltasFrom([]*contracts.ConditionV1{later, earlier})
	if resetDeltas["disk-0"].WarningTemperatureMinutes != nil || resetDeltas["disk-0"].ErrorLogEntries != nil {
		t.Fatalf("counter reset produced non-nil delta: %+v", resetDeltas["disk-0"])
	}
}

func TestOperationalLoadDoesNotInflateHardwareWearStatus(t *testing.T) {
	healthyHardware := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{
			{ID: "battery-0", DesignCapacity: cm(50000, "milliwatt_hours"), FullChargeCapacity: cm(48000, "milliwatt_hours")},
		},
		Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "ssd", BusType: "nvme", CriticalWarningFlags: cm(0, "bitmask"), PercentageUsed: cm(12, "percent"),
				AvailableSpare: cm(100, "percent"), AvailableSpareThreshold: cm(10, "percent"), MediaErrors: cm(0, "count"), TemperatureC: cm(42, "celsius")},
		}}
	var metrics []contracts.MetricsV2
	for range SustainedWindowMinSamples {
		metrics = append(metrics, contracts.MetricsV2{
			CPUUtilization:  cm(92, "percent"),
			MemoryPercent:   cm(96, "percent"),
			DiskUsedPercent: cm(91, "percent"),
			TemperatureC:    cm(88, "celsius"),
			GPUTemperatureC: cm(93, "celsius"),
		})
	}
	op := OperationalSummaryFrom(24*time.Hour, metrics)
	got := AssessCondition(ConditionInput{Latest: healthyHardware, Operational: &op})
	if got.HardwareStatus != ConditionHealthy || got.Status != ConditionHealthy {
		t.Fatalf("operational load inflated hardware wear status: hardware=%s status=%s", got.HardwareStatus, got.Status)
	}
	if got.OperationalStatus != ConditionCritical {
		t.Fatalf("operational status = %s, want critical", got.OperationalStatus)
	}
	f := findingsBySignal(got)
	for key, want := range map[string]string{
		"cpu/cpu_load":               ConditionDegraded,
		"memory/memory_pressure":     ConditionCritical,
		"disk/disk_used_percent":     ConditionDegraded,
		"thermal/acpi_temperature_c": ConditionDegraded,
		"gpu/gpu_temperature_c":      ConditionCritical,
	} {
		if f[key].Status != want || f[key].Domain != DomainOperationalPressure {
			t.Errorf("%s = (%s, %s), want (%s, %s)", key, f[key].Status, f[key].Domain, want, DomainOperationalPressure)
		}
	}
}

func TestAssessConditionWithoutSignalsIsUnknown(t *testing.T) {
	if got := AssessCondition(ConditionInput{}); got.Reported || got.Status != ConditionUnknown || got.OperationalStatus != ConditionUnknown || len(got.Findings) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	empty := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{}}
	if got := AssessCondition(ConditionInput{Latest: empty}); !got.Reported || got.Status != ConditionUnknown {
		t.Fatalf("empty = %+v", got)
	}
}

func TestOperationalWindowSkipsUnknownAndNeedsSustainedSamples(t *testing.T) {
	var metrics []contracts.MetricsV2
	for range SustainedWindowMinSamples {
		metrics = append(metrics, contracts.MetricsV2{CPUUtilization: cm(90, "percent")})
	}
	metrics = append(metrics, contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Unit: "percent", MissingReason: "sensor_unavailable"}})
	op := OperationalSummaryFrom(24*time.Hour, metrics)
	if op.CPU.Samples != SustainedWindowMinSamples || *op.CPU.Average != 90 {
		t.Fatalf("cpu = %+v", op.CPU)
	}
	if got := AssessCondition(ConditionInput{Operational: &op}); got.HardwareStatus != ConditionUnknown || got.OperationalStatus != ConditionDegraded || got.Findings[0].Status != ConditionDegraded {
		t.Fatalf("sustained = %+v", got)
	}
	short := OperationalSummaryFrom(time.Hour, metrics[:3])
	if got := AssessCondition(ConditionInput{Operational: &short}); got.OperationalStatus != ConditionUnknown || got.Findings[0].Status != ConditionInfo {
		t.Fatalf("short window = %+v", got)
	}
	allNull := OperationalSummaryFrom(time.Hour, []contracts.MetricsV2{
		{GPUTemperatureC: &contracts.MetricV2{Unit: "celsius", MissingReason: "not_applicable"}},
	})
	got := AssessCondition(ConditionInput{Operational: &allNull})
	if len(got.Findings) != 1 || got.Findings[0].Value != nil || got.Findings[0].Status != ConditionUnknown || got.Findings[0].MissingReason != "not_applicable" {
		t.Fatalf("all-null gpu temp = %+v", got.Findings)
	}

	// Exact boundary checks (84.99 vs 85.00).
	below := 84.99
	fBelow, _ := sustainedAverageFinding("cpu", "cpu", "cpu_load", "Average CPU utilization", "percent",
		MetricWindow{Window: time.Hour, Observed: SustainedWindowMinSamples, Samples: SustainedWindowMinSamples, Average: &below}, SustainedCPUPercent, 0, "rule")
	if fBelow.Status != ConditionHealthy || *fBelow.Value != 85 {
		t.Fatalf("84.99%% CPU = %+v, want healthy with display 85", fBelow)
	}
	at := 85.0
	fAt, _ := sustainedAverageFinding("cpu", "cpu", "cpu_load", "Average CPU utilization", "percent",
		MetricWindow{Window: time.Hour, Observed: SustainedWindowMinSamples, Samples: SustainedWindowMinSamples, Average: &at}, SustainedCPUPercent, 0, "rule")
	if fAt.Status != ConditionDegraded {
		t.Fatalf("85%% CPU = %+v, want degraded", fAt)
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
	got := AssessCondition(ConditionInput{Latest: cond})
	if got.Status != ConditionCritical {
		t.Fatalf("NVMe Critical Warning bit 3 (read-only) = %s, want critical (%+v)", got.Status, got.Findings)
	}
}

func TestAssessConditionGradesOSMemoryErrors(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		corrected, fatal     *contracts.MetricV2
		wantCorrected, wantF string
		wantStatus           string
	}{
		{"none recorded", cm(0, "count"), cm(0, "count"), ConditionHealthy, ConditionHealthy, ConditionHealthy},
		{"corrected only", cm(3, "count"), cm(0, "count"), ConditionDegraded, ConditionHealthy, ConditionDegraded},
		{"fatal error", cm(0, "count"), cm(1, "count"), ConditionHealthy, ConditionCritical, ConditionCritical},
		{"log unreadable", &contracts.MetricV2{Unit: "count", MissingReason: "permission_denied"}, nil, ConditionUnknown, "", ConditionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := AssessCondition(ConditionInput{Latest: &contracts.ConditionV1{
				SchemaVersion: contracts.ConditionV1Version, Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{},
				Memory: &contracts.MemoryConditionV1{WindowHours: 720, CorrectedErrors: tc.corrected, UncorrectedErrors: tc.fatal},
			}})
			got := findingsBySignal(a)
			if f := got["memory/corrected_memory_errors"]; f.Status != tc.wantCorrected || f.Kind != "memory" || f.Domain != DomainHardwareWear {
				t.Fatalf("corrected finding = %+v, want status %s", f, tc.wantCorrected)
			}
			if f, ok := got["memory/uncorrected_memory_errors"]; tc.wantF != "" && (!ok || f.Status != tc.wantF) {
				t.Fatalf("uncorrected finding = %+v, want status %s", f, tc.wantF)
			}
			if a.HardwareStatus != tc.wantStatus {
				t.Fatalf("hardware status = %s, want %s", a.HardwareStatus, tc.wantStatus)
			}
		})
	}
}

func TestOperationalThermalThrottle(t *testing.T) {
	sample := func(v float64) contracts.MetricsV2 {
		return contracts.MetricsV2{ThermalThrottlePercent: cm(v, "percent")}
	}
	var unthrottled, burst, sustained []contracts.MetricsV2
	for i := 0; i < SustainedWindowMinSamples; i++ {
		unthrottled = append(unthrottled, sample(0))
		sustained = append(sustained, sample(40))
		burst = append(burst, sample(0))
	}
	burst[3] = sample(15)
	for _, tc := range []struct {
		name    string
		samples []contracts.MetricsV2
		want    string
	}{
		{"unthrottled", unthrottled, ConditionHealthy},
		{"one throttled sample", burst, ConditionDegraded},
		{"sustained heavy throttle", sustained, ConditionCritical},
		{"single heavy sample is not sustained", []contracts.MetricsV2{sample(60)}, ConditionDegraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := OperationalSummaryFrom(time.Hour, tc.samples)
			a := AssessCondition(ConditionInput{Operational: &op})
			f, ok := findingsBySignal(a)["cpu/thermal_throttle"]
			if !ok || f.Status != tc.want || f.Kind != "cpu" || f.Domain != DomainOperationalPressure {
				t.Fatalf("thermal throttle finding = %+v (present %v), want %s", f, ok, tc.want)
			}
			if a.HardwareStatus != ConditionUnknown {
				t.Fatalf("throttling must not grade hardware wear, got %s", a.HardwareStatus)
			}
		})
	}
}
