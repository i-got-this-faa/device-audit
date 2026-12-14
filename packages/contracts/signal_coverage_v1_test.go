package contracts

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSignalCoverageV1Vectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/signal-coverage/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
			Valid   bool
		}
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		t.Fatal(err)
	}
	for _, v := range catalogue.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var coverage SignalCoverageV1
			err := json.Unmarshal(v.Payload, &coverage)
			if err == nil {
				err = coverage.Validate()
			}
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v err=%v", v.Valid, err)
			}
		})
	}
}

func TestSignalCoverageV1StrictJSON(t *testing.T) {
	for _, wire := range []string{
		`{"schema_version":"device-audit.signal-coverage.v1","evaluated_groups":["hardware_wear"],"evaluated_groups":["hardware_wear"],"expected_groups":["hardware_wear"],"missing_groups":[]}`,
		`{"schema_version":"device-audit.signal-coverage.v1","Evaluated_groups":["hardware_wear"],"expected_groups":["hardware_wear"],"missing_groups":[]}`,
		`{"schema_version":"device-audit.signal-coverage.v1","evaluated_groups":["hardware_wear"],"expected_groups":["hardware_wear"],"missing_groups":[],"extra":1}`,
		`{"schema_version":"device-audit.signal-coverage.v1","evaluated_groups":[],"expected_groups":["hardware_wear"],"missing_groups":[{"group":"hardware_wear","reason":"not_reported","detail":null}]}`,
		`{"schema_version":"device-audit.signal-coverage.v1","evaluated_groups":[],"expected_groups":["hardware_wear"],"missing_groups":[{"group":"hardware_wear","reason":"not_reported","detail":""}]}`,
	} {
		var cov SignalCoverageV1
		if err := json.Unmarshal([]byte(wire), &cov); err == nil {
			t.Fatalf("accepted ambiguous or malformed wire: %s", wire)
		}
	}
}
