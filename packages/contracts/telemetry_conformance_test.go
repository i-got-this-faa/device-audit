package contracts

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type telemetryVector struct {
	Name      string          `json:"name"`
	Valid     bool            `json:"valid"`
	Telemetry json.RawMessage `json:"telemetry"`
}

func TestTelemetryJSONVectors(t *testing.T) {
	path := filepath.Join("fixtures", "telemetry", "vectors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var collection struct {
		Vectors []telemetryVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &collection); err != nil {
		t.Fatal(err)
	}
	if len(collection.Vectors) == 0 {
		t.Fatal("no telemetry vectors")
	}
	for _, vector := range collection.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			decoder := json.NewDecoder(bytes.NewReader(vector.Telemetry))
			decoder.DisallowUnknownFields()
			var telemetry Telemetry
			err := decoder.Decode(&telemetry)
			if err == nil {
				err = telemetry.Validate()
			}
			if gotValid := err == nil; gotValid != vector.Valid {
				t.Fatalf("valid = %t, want %t (error: %v)", gotValid, vector.Valid, err)
			}
		})
	}
}

func TestTelemetryRejectsZeroTimeInstant(t *testing.T) {
	for _, collectedAt := range []string{
		"0001-01-01T00:00:00Z",
		"0001-01-01T01:00:00+01:00",
	} {
		t.Run(collectedAt, func(t *testing.T) {
			data := []byte(`{"schema_version":"device-audit.v1","device_id":"node-zero-time","collected_at":"` + collectedAt + `","source":"fixture","metrics":{"cpu_percent":1}}`)
			var telemetry Telemetry
			if err := json.Unmarshal(data, &telemetry); err != nil {
				t.Fatal(err)
			}
			if err := telemetry.Validate(); err == nil {
				t.Fatal("Validate() accepted the zero time instant")
			}
		})
	}
}

func TestTelemetryV2JSONVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("fixtures", "telemetry", "v2-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var collection struct {
		Vectors []telemetryVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &collection); err != nil {
		t.Fatal(err)
	}
	if len(collection.Vectors) == 0 {
		t.Fatal("no v2 telemetry vectors")
	}
	for _, vector := range collection.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			decoder := json.NewDecoder(bytes.NewReader(vector.Telemetry))
			decoder.DisallowUnknownFields()
			var telemetry TelemetryV2
			err := decoder.Decode(&telemetry)
			if err == nil {
				err = telemetry.Validate()
			}
			if got := err == nil; got != vector.Valid {
				t.Fatalf("valid = %t, want %t (error: %v)", got, vector.Valid, err)
			}
		})
	}
}

func TestTelemetryV2RejectsReversedLogWindow(t *testing.T) {
	start, _ := time.Parse(time.RFC3339, "2026-10-13T06:00:00Z")
	end, _ := time.Parse(time.RFC3339, "2026-10-13T05:00:00Z")
	value := 1.0
	telemetry := TelemetryV2{
		SchemaVersion: TelemetryV2Version, DeviceID: "node-1", CollectedAt: start, Source: "fixture",
		Metrics:   MetricsV2{MemoryPercent: &MetricV2{Value: &value, Unit: "percent"}},
		Inventory: InventoryV2{Components: []ComponentV2{}}, LogReferences: []LogReferenceV2{{
			ReferenceID: "log-1", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ByteSize: 1, WindowStart: start, WindowEnd: end,
		}},
	}
	telemetry.LogReferences[0].WindowEnd = start
	if err := telemetry.Validate(); err != nil {
		t.Fatalf("valid log window rejected: %v", err)
	}
	telemetry.LogReferences[0].WindowEnd = end
	if err := telemetry.Validate(); err == nil {
		t.Fatal("Validate() accepted a reversed log time window")
	}
}

func TestMetricV2UnmarshalClearsReusedValue(t *testing.T) {
	value := 50.0
	metric := MetricV2{Value: &value, Unit: "percent"}
	if err := json.Unmarshal([]byte(`{"value":null,"unit":"percent","missing_reason":"sensor_unavailable"}`), &metric); err != nil {
		t.Fatal(err)
	}
	if metric.Value != nil {
		t.Fatalf("reused metric value = %v, want nil", *metric.Value)
	}
}

func TestTelemetryV2RejectsReversedErrorSummaryWindowAndOverflow(t *testing.T) {
	start, _ := time.Parse(time.RFC3339, "2026-12-07T06:00:00Z")
	end, _ := time.Parse(time.RFC3339, "2026-12-07T05:00:00Z")
	value := 50.0
	summary := ErrorSummaryV1{
		Log:            "System",
		Provider:       "Disk",
		ProviderSHA256: "1111111111111111111111111111111111111111111111111111111111111111",
		EventID:        7,
		Level:          2,
		RecordCount:    2,
		WindowStart:    start,
		WindowEnd:      start,
		DigestSHA256:   "2222222222222222222222222222222222222222222222222222222222222222",
	}
	telemetry := TelemetryV2{
		SchemaVersion: TelemetryV2Version, DeviceID: "node-1", CollectedAt: start, Source: "endpoint",
		Metrics:        MetricsV2{GPUTemperatureC: &MetricV2{Value: &value, Unit: "celsius"}},
		Inventory:      InventoryV2{Components: []ComponentV2{}},
		LogReferences:  []LogReferenceV2{},
		ErrorSummaries: []ErrorSummaryV1{summary},
	}
	if err := telemetry.Validate(); err != nil {
		t.Fatalf("valid error summary rejected: %v", err)
	}
	telemetry.ErrorSummaries[0].WindowEnd = end
	if err := telemetry.Validate(); err == nil {
		t.Fatal("Validate() accepted a reversed error summary time window")
	}
	telemetry.ErrorSummaries = make([]ErrorSummaryV1, MaxErrorSummariesV1+1)
	for i := range telemetry.ErrorSummaries {
		telemetry.ErrorSummaries[i] = summary
	}
	if err := telemetry.Validate(); err == nil {
		t.Fatal("Validate() accepted more than MaxErrorSummariesV1 summaries")
	}
	rawSubtleFloat := []byte(`{"log":"System","provider":"stornvme","provider_sha256":"1111111111111111111111111111111111111111111111111111111111111111","event_id":7.0000000000000001,"level":2,"record_count":1,"window_start":"2026-12-07T05:00:00Z","window_end":"2026-12-07T06:00:00Z","digest_sha256":"2222222222222222222222222222222222222222222222222222222222222222"}`)
	var decoded ErrorSummaryV1
	if err := json.Unmarshal(rawSubtleFloat, &decoded); err == nil {
		t.Fatalf("UnmarshalJSON accepted non-integral high-precision float: %+v", decoded)
	}
}

func TestSensorStatesIncludesGPUTemperature(t *testing.T) {
	gpuTemp, throttle := 58.0, 12.0
	states := SensorStates(MetricsV2{
		GPUTemperatureC:        &MetricV2{Value: &gpuTemp, Unit: "celsius"},
		TemperatureC:           &MetricV2{Unit: "celsius", MissingReason: "sensor_unavailable"},
		ThermalThrottlePercent: &MetricV2{Value: &throttle, Unit: "percent"},
		NetworkSentBPS:         &MetricV2{Unit: "bytes_per_second", MissingReason: "sensor_unavailable"},
	})
	want := []SensorStateV1{
		{Metric: "cpu_utilization", Availability: SensorNotReported},
		{Metric: "gpu_utilization", Availability: SensorNotReported},
		{Metric: "memory_percent", Availability: SensorNotReported},
		{Metric: "disk_used_percent", Availability: SensorNotReported},
		{Metric: "battery_percent", Availability: SensorNotReported},
		{Metric: "temperature_c", Availability: SensorMissing, MissingReason: "sensor_unavailable"},
		{Metric: "gpu_temperature_c", Availability: SensorAvailable},
		{Metric: "network_latency_ms", Availability: SensorNotReported},
		{Metric: "thermal_throttle_percent", Availability: SensorAvailable},
		{Metric: "network_received_bytes_per_second", Availability: SensorNotReported},
		{Metric: "network_sent_bytes_per_second", Availability: SensorMissing, MissingReason: "sensor_unavailable"},
	}
	if len(states) != len(want) {
		t.Fatalf("len(SensorStates) = %d, want %d", len(states), len(want))
	}
	for i, expected := range want {
		if states[i] != expected {
			t.Fatalf("sensor[%d] = %+v, want %+v", i, states[i], expected)
		}
	}
}
