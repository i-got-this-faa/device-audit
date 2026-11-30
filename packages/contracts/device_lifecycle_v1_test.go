package contracts

import (
	"encoding/json"
	"os"
	"testing"
)

func lifecycleReader(version string) interface {
	Validate() error
} {
	switch version {
	case DeviceLifecycleEventV1Version:
		return &DeviceLifecycleEventV1{}
	case DeviceLifecycleHistoryV1Version:
		return &DeviceLifecycleHistoryV1{}
	}
	return &DeviceLifecycleRequestV1{}
}

func TestDeviceLifecycleV1Vectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/device-lifecycle/v1-vectors.json")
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
	if len(catalogue.Vectors) == 0 {
		t.Fatal("no device lifecycle vectors")
	}
	for _, v := range catalogue.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var version struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(v.Payload, &version); err != nil {
				t.Fatal(err)
			}
			value := lifecycleReader(version.SchemaVersion)
			err := json.Unmarshal(v.Payload, value)
			if err == nil {
				err = value.Validate()
			}
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v err=%v", v.Valid, err)
			}
		})
	}
}

// The controller used to decode these bodies with encoding/json, which takes the
// last of a repeated key and matches key names without regard to case.
func TestDeviceLifecycleStrictJSON(t *testing.T) {
	for _, wire := range []string{
		`{"schema_version":"device-audit.device-lifecycle-request.v1","device_id":"a","device_id":"b","reason_reference":"r"}`,
		`{"schema_version":"device-audit.device-lifecycle-request.v1","Device_id":"a","reason_reference":"r"}`,
		`{"schema_version":"device-audit.device-lifecycle-request.v1","device_id":null,"reason_reference":"r"}`,
		`{"schema_version":"device-audit.device-lifecycle-request.v1","device_id":"a","reason_reference":"r","actor_subject":"forged"}`,
		`{"schema_version":"device-audit.device-lifecycle-request.v1","device_id":"a","reason_reference":"r"} {}`,
	} {
		var request DeviceLifecycleRequestV1
		if err := json.Unmarshal([]byte(wire), &request); err == nil {
			t.Fatalf("accepted ambiguous or incomplete wire: %s", wire)
		}
	}
	for _, wire := range []string{
		`{"schema_version":"device-audit.device-lifecycle-event.v1","deployment_id":"d","device_id":"a","action":"retire","occurred_at":"2026-11-20T00:00:00Z","reason_reference":"r","signing_key_id":"ed25519:` +
			`a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","actor_issuer":"i","actor_subject":"s","evidence_cleanup":{"scheduled_at":"2026-11-20T00:00:00Z","scheduled_at":"2026-11-20T00:00:00Z","complete_after":"2026-11-21T00:00:00Z","completed_at":null}}`,
		`{"schema_version":"device-audit.device-lifecycle-history.v1","deployment_id":"d","device_id":"a","state":"active","keys":[],"network_keys":[],"events":[],"Events":[]}`,
	} {
		var event DeviceLifecycleEventV1
		var history DeviceLifecycleHistoryV1
		if json.Unmarshal([]byte(wire), &event) == nil && json.Unmarshal([]byte(wire), &history) == nil {
			t.Fatalf("accepted ambiguous wire: %s", wire)
		}
	}
}

// A decoded value marshals back to the same fields, so a stored or served
// record round-trips through the contract unchanged.
func TestDeviceLifecycleRoundTrip(t *testing.T) {
	data, err := os.ReadFile("fixtures/device-lifecycle/v1-vectors.json")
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
		if !v.Valid {
			continue
		}
		var version struct {
			SchemaVersion string `json:"schema_version"`
		}
		_ = json.Unmarshal(v.Payload, &version)
		value := lifecycleReader(version.SchemaVersion)
		if err := json.Unmarshal(v.Payload, value); err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		out, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var want, got any
		_ = json.Unmarshal(v.Payload, &want)
		_ = json.Unmarshal(out, &got)
		a, _ := json.Marshal(want)
		b, _ := json.Marshal(got)
		if string(a) != string(b) {
			t.Fatalf("%s: round trip changed the record\nwant %s\n got %s", v.Name, a, b)
		}
	}
}
