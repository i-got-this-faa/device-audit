package contracts

import (
	"encoding/json"
	"os"
	"testing"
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
