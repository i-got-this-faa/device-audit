package webconsole

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func cmetric(v float64, unit string) *contracts.MetricV2 {
	return &contracts.MetricV2{Value: &v, Unit: unit}
}

func conditionDevice(at time.Time) contracts.DeviceStateV1 {
	state := sampledDevice("device:cond", "endpoint", at, contracts.MetricsV2{CPUUtilization: cmetric(10, "percent")})
	state.Latest.Condition = &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{{ID: "battery-0", DesignCapacity: cmetric(50000, "milliwatt_hours"), FullChargeCapacity: cmetric(29000, "milliwatt_hours")}},
		Storage: []contracts.StorageConditionV1{{ID: "disk-0", MediaType: "ssd", BusType: "nvme", PercentageUsed: cmetric(86, "percent"),
			CriticalWarningFlags: cmetric(0, "bitmask"), MediaErrors: &contracts.MetricV2{Unit: "count", MissingReason: "permission_denied"}}}}
	return state
}

func TestDeviceConditionGroupsFindingsAndAveragesCPU(t *testing.T) {
	reader := &fakeReader{state: conditionDevice(evaluatedAt.Add(-time.Minute))}
	for i := range 20 {
		at := evaluatedAt.Add(-time.Duration(i) * time.Minute)
		reader.history.Samples = append(reader.history.Samples, contracts.HistorySampleV1{CollectedAt: at, Metrics: contracts.MetricsV2{CPUUtilization: cmetric(90, "percent")}})
	}
	view, err := DeviceCondition(context.Background(), reader, "device:cond", evaluatedAt)
	if err != nil || view.State != "ready" || view.Status != "critical" || view.OperationalStatus != "degraded" {
		t.Fatalf("view = %+v, err = %v", view, err)
	}
	if len(view.Groups) != 3 || view.Groups[0].Title != "Battery" || view.Groups[0].Status != "critical" ||
		view.Groups[1].Title != "NVMe SSD" || view.Groups[1].Status != "degraded" || view.Groups[2].Kind != "cpu" || view.Groups[2].Status != "degraded" {
		t.Fatalf("groups = %+v", view.Groups)
	}
	if view.CPULong.Average != "90%" || view.CPULong.Samples != 20 || !view.CPULong.Known {
		t.Fatalf("cpu = %+v", view.CPULong)
	}
	var denied ConditionRow
	for _, row := range view.Groups[1].Rows {
		if row.Label == "Media and integrity errors" {
			denied = row
		}
	}
	if denied.Known || denied.Value != "Unknown" || denied.Missing != "Collection permission denied" {
		t.Fatalf("denied row = %+v", denied)
	}
	body := renderPredictions(t, &PredictionView{State: "empty", DeviceURL: "/console/devices/device:cond", Condition: view}, 200)
	for _, want := range []string{`"State":"ready"`, `"RulesVersion":"condition-rules.v1"`, `"Status":"critical"`, `"Title":"Battery"`,
		`"Label":"Battery health"`, `"Value":"58"`, `"Unit":"%"`, "Rated endurance used", "Collection permission denied", `"Label":"Last 24 hours"`} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered condition lacks %q", want)
		}
	}
}

func TestDeviceConditionStates(t *testing.T) {
	plain := sampledDevice("device:plain", "endpoint", evaluatedAt, contracts.MetricsV2{CPUUtilization: cmetric(10, "percent")})
	view, err := DeviceCondition(context.Background(), &fakeReader{state: plain}, "device:plain", evaluatedAt)
	if err != nil || view.State != "not-reported" || view.Status != "unknown" {
		t.Fatalf("plain = %+v %v", view, err)
	}
	body := renderPredictions(t, &PredictionView{State: "empty", Condition: view}, 200)
	if !strings.Contains(body, `"State":"not-reported"`) || !strings.Contains(body, `"Status":"unknown"`) || !strings.Contains(body, `"FixtureSource":false`) {
		t.Fatal("not-reported state must carry an unknown condition")
	}
	fixture := sampledDevice("device:plain", "fixture", evaluatedAt, contracts.MetricsV2{CPUUtilization: cmetric(10, "percent")})
	view, _ = DeviceCondition(context.Background(), &fakeReader{state: fixture}, "device:plain", evaluatedAt)
	if body := renderPredictions(t, &PredictionView{State: "empty", Condition: view}, 200); view.State != "not-reported" || !strings.Contains(body, `"FixtureSource":true`) {
		t.Fatal("a fixture sample without condition must keep the fixture warning")
	}
	view, err = DeviceCondition(context.Background(), &fakeReader{err: errors.New("down")}, "device:plain", evaluatedAt)
	if err == nil || view.State != "error" || len(view.Groups) != 0 {
		t.Fatalf("error = %+v", view)
	}
	view, _ = DeviceCondition(context.Background(), &fakeReader{state: contracts.DeviceStateV1{DeviceID: "device:none"}}, "device:none", evaluatedAt)
	if view.State != "no-sample" {
		t.Fatalf("no sample = %+v", view)
	}
}

func TestSummarizeCondition(t *testing.T) {
	state := conditionDevice(evaluatedAt)
	got := SummarizeCondition(state.Latest)
	if !got.Reported || got.Status != "critical" || got.Chip != "Condition critical" || got.BatteryHealth != "58%" || got.Wear != "86%" {
		t.Fatalf("summary = %+v", got)
	}
	if got := SummarizeCondition(nil); got.Reported || got.Chip != "" {
		t.Fatalf("nil summary = %+v", got)
	}
}

// A battery and a drive may share an ID; each keeps its own card.
func TestConditionGroupsKeepKindsApart(t *testing.T) {
	state := conditionDevice(evaluatedAt.Add(-time.Minute))
	state.Latest.Condition.Batteries[0].ID = "shared"
	state.Latest.Condition.Storage[0].ID = "shared"
	view, err := DeviceCondition(context.Background(), &fakeReader{state: state}, "device:cond", evaluatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Groups) < 2 || view.Groups[0].Kind != "battery" || view.Groups[1].Kind != "storage" || view.Groups[1].Title != "NVMe SSD" {
		t.Fatalf("groups = %+v", view.Groups)
	}
}

func TestDeviceConditionSeparatesDriveThermalFromWearAndUsesLatestDiskSpace(t *testing.T) {
	wear, spare, thresh, hot, diskNow, diskOld := 10.0, 100.0, 10.0, 82.0, 96.0, 40.0
	state := contracts.DeviceStateV1{
		DeviceID: "device:hot-full",
		Latest: &contracts.LatestSampleV1{
			CollectedAt: evaluatedAt,
			Source:      "endpoint",
			Metrics: contracts.MetricsV2{
				DiskUsedPercent: &contracts.MetricV2{Value: &diskNow, Unit: "percent"},
			},
			Condition: &contracts.ConditionV1{
				SchemaVersion: contracts.ConditionV1Version,
				Storage: []contracts.StorageConditionV1{{
					ID: "disk-0", MediaType: "ssd", BusType: "nvme",
					PercentageUsed:          &contracts.MetricV2{Value: &wear, Unit: "percent"},
					AvailableSpare:          &contracts.MetricV2{Value: &spare, Unit: "percent"},
					AvailableSpareThreshold: &contracts.MetricV2{Value: &thresh, Unit: "percent"},
					TemperatureC:            &contracts.MetricV2{Value: &hot, Unit: "celsius"},
				}},
			},
		},
	}
	reader := &fakeReader{
		state: state,
		history: contracts.TelemetryHistoryV1{Samples: []contracts.HistorySampleV1{
			{CollectedAt: evaluatedAt.Add(-12 * time.Hour), Metrics: contracts.MetricsV2{
				DiskUsedPercent: &contracts.MetricV2{Value: &diskOld, Unit: "percent"},
			}},
		}},
	}
	view, err := DeviceCondition(context.Background(), reader, "device:hot-full", evaluatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != health.ConditionHealthy || view.OperationalStatus != health.ConditionCritical {
		t.Fatalf("status=%s op=%s, want healthy/critical", view.Status, view.OperationalStatus)
	}
	var wearGroup, thermalGroup, diskGroup *ConditionGroup
	for i := range view.Groups {
		g := &view.Groups[i]
		if g.Kind == "storage" && g.Domain == health.DomainHardwareWear {
			wearGroup = g
		}
		if g.Kind == "storage" && g.Domain == health.DomainOperationalPressure {
			thermalGroup = g
		}
		if g.Kind == "disk" {
			diskGroup = g
		}
	}
	if wearGroup == nil || wearGroup.Status != health.ConditionHealthy {
		t.Fatalf("hardware wear group was inflated by drive temperature: %+v", wearGroup)
	}
	if thermalGroup == nil || thermalGroup.Status != health.ConditionCritical {
		t.Fatalf("drive thermal group missing or not critical: %+v", thermalGroup)
	}
	if diskGroup == nil || diskGroup.Status != health.ConditionCritical || len(diskGroup.Rows) == 0 || diskGroup.Rows[0].Value != "96" {
		t.Fatalf("disk capacity did not use latest sample 96%%: %+v", diskGroup)
	}
}
