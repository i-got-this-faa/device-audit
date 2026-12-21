package contracts

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInstallerDeviceNameV1(t *testing.T) {
	for _, tc := range []struct{ prefix, suffix, want string }{
		{"lab-a", "014", "lab-a-014"},
		{"lab-a", "front-desk", "lab-a-front-desk"},
		{strings.Repeat("p", 32), strings.Repeat("s", 31), strings.Repeat("p", 32) + "-" + strings.Repeat("s", 31)},
	} {
		got, err := InstallerDeviceNameV1(tc.prefix, tc.suffix)
		if err != nil || got != tc.want {
			t.Errorf("InstallerDeviceNameV1(%q, %q) = %q, %v", tc.prefix, tc.suffix, got, err)
		}
	}
	for _, suffix := range []string{"", "-1", "1-", "A1", "a_b", "a b", strings.Repeat("s", 32)} {
		if _, err := InstallerDeviceNameV1("lab-a", suffix); err == nil {
			t.Errorf("suffix %q accepted", suffix)
		}
	}
	if got := NumberedDeviceNameV1("lab-a", 7); got != "lab-a-007" {
		t.Errorf("numbered name = %q", got)
	}
	if got := NumberedDeviceNameV1("lab-a", 1234); got != "lab-a-1234" {
		t.Errorf("numbered name = %q", got)
	}
}

func TestDeviceNameUpdateV1(t *testing.T) {
	var update DeviceNameUpdateV1
	if err := json.Unmarshal([]byte(`{"schema_version":"device-audit.device-name-update.v1","name":"reception-pc"}`), &update); err != nil || update.Validate() != nil {
		t.Fatalf("valid update refused: %v", err)
	}
	for _, wire := range []string{
		`{"schema_version":"device-audit.device-name-update.v1","name":"Reception"}`,
		`{"schema_version":"device-audit.device-name-update.v1","name":""}`,
		`{"schema_version":"device-audit.device-name-update.v1","name":"` + strings.Repeat("a", 65) + `"}`,
		`{"schema_version":"device-audit.device-name-update.v1"}`,
		`{"schema_version":"device-audit.device-name-update.v1","name":"a","extra":1}`,
	} {
		var v DeviceNameUpdateV1
		if json.Unmarshal([]byte(wire), &v) == nil && v.Validate() == nil {
			t.Errorf("accepted %s", wire)
		}
	}
}
