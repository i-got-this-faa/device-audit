package contracts

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestFleetReliabilityV1Vectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/fleet-reliability/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
			Valid   bool
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, v := range fixture.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var version struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(v.Payload, &version); err != nil {
				t.Fatal(err)
			}
			newValue := func() interface{ Validate() error } {
				if version.SchemaVersion == FleetReliabilityV1Version {
					return &FleetReliabilityV1{}
				}
				return &FleetReliabilityRequestV1{}
			}
			value := newValue()
			err := json.Unmarshal(v.Payload, value)
			if err == nil {
				err = value.Validate()
			}
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v err=%v", v.Valid, err)
			}
			if v.Valid {
				wire, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				roundTrip := newValue()
				if err := json.Unmarshal(wire, roundTrip); err != nil {
					t.Fatal(err)
				}
				if err := roundTrip.Validate(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestNormalizeHardwareLabel(t *testing.T) {
	normalized, err := NormalizeHardwareLabel(" Synthetic\t Model   2 ")
	if err != nil || normalized != "synthetic model 2" {
		t.Fatalf("normalized=%q err=%v", normalized, err)
	}
	for _, unsafe := range []string{"//fixture.local", "Fixture\nModel", "DESKTOP-AB123", "SN ABC123", "synthetic@example.invalid"} {
		if _, err := NormalizeHardwareLabel(unsafe); err == nil {
			t.Errorf("accepted %q", unsafe)
		}
	}
}

// A telemetry-only day covers any_issue for device grouping. Component
// grouping has no telemetry coverage, so the same summary is invalid there.
func TestReliabilitySummaryTelemetryCoverageByGrouping(t *testing.T) {
	zero, upper := 0.0, 0.5
	request := FleetReliabilityRequestV1{
		SchemaVersion: FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: ReliabilityWindowV1{
			Start: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC),
		},
		MinCohortDevices: 1, MinObservedDeviceDays: 1,
	}
	summary := ReliabilitySummaryV1{
		Status: ReliabilityComplete, EnrolledDevices: 1,
		AnyIssue: ReliabilityMetricsV1{
			ObservedDevices: 1, ObservedDeviceDays: 1,
			RatePer1000DeviceDays: &zero, RateCI95: &ReliabilityIntervalV1{Lower: 0, Upper: upper},
			AffectedDeviceShare: &zero, AffectedDeviceShareCI95: &ReliabilityIntervalV1{Lower: 0, Upper: upper},
		},
	}
	for _, layer := range ReliabilityLayers() {
		summary.Layers = append(summary.Layers, ReliabilityLayerMetricsV1{Layer: layer})
	}
	request.GroupBy = ReliabilityByManufacturerModelYear
	if err := summary.validate(request, request.ReliabilityWindowV1); err != nil {
		t.Fatalf("device grouping rejected telemetry coverage: %v", err)
	}
	request.GroupBy = ReliabilityByComponentMakerModel
	if err := summary.validate(request, request.ReliabilityWindowV1); err == nil {
		t.Fatal("component grouping accepted coverage beyond its layers")
	}
}
