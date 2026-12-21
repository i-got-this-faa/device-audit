package contracts

import (
	"fmt"
	"regexp"
)

// A device name is the memorable label people use for a device, such as
// lab-a-014. It is not the device ID: the device ID stays bound to the signing
// key, and only the name can change. Names are unique within a deployment.
// See device-name-v1.md.
const (
	// EnrolledDeviceNameHeader carries a display hint on successful admission.
	// The signed identity and the locally saved receipt remain independent of it.
	EnrolledDeviceNameHeader  = "X-Device-Audit-Device-Name"
	DeviceNameUpdateV1Version = "device-audit.device-name-update.v1"
	DeviceNameV1Version       = "device-audit.device-name.v1"
	// MaxDeviceNameSuffixV1 bounds the part of an installer name after the
	// prefix, so a 32-character prefix still fits MaxDeviceNameV1.
	MaxDeviceNameSuffixV1 = 31
	MaxDeviceNameV1       = 64
	// DeviceNameNumberDigitsV1 zero-pads the number the controller assigns
	// when an installer names no suffix: lab-a-001, lab-a-002, ...
	DeviceNameNumberDigitsV1 = 3
)

var (
	deviceNamePattern       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	deviceNameSuffixPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$`)
)

// ValidDeviceNameV1 reports whether name is 1 to 64 lowercase letters, digits
// and inner hyphens.
func ValidDeviceNameV1(name string) bool {
	return deviceNamePattern.MatchString(name)
}

// ValidDeviceNameSuffixV1 reports whether suffix can follow an installer
// prefix: 1 to 31 lowercase letters, digits and inner hyphens.
func ValidDeviceNameSuffixV1(suffix string) bool {
	return deviceNameSuffixPattern.MatchString(suffix)
}

// InstallerDeviceNameV1 joins an installer prefix and a chosen suffix into the
// name a device requests at enrollment: <prefix>-<suffix>.
func InstallerDeviceNameV1(prefix, suffix string) (string, error) {
	name := prefix + "-" + suffix
	if !installerPrefixPattern.MatchString(prefix) || !ValidDeviceNameSuffixV1(suffix) || !ValidDeviceNameV1(name) {
		return "", fmt.Errorf("device name must be the installer prefix, a hyphen and 1 to %d lowercase letters, digits or inner hyphens", MaxDeviceNameSuffixV1)
	}
	return name, nil
}

// NumberedDeviceNameV1 is the name the controller assigns when an installer
// names no suffix: the prefix and a zero-padded number.
func NumberedDeviceNameV1(prefix string, number int) string {
	return fmt.Sprintf("%s-%0*d", prefix, DeviceNameNumberDigitsV1, number)
}

// DeviceNameUpdateV1 is an administrator's request to rename one device.
type DeviceNameUpdateV1 struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
}

// DeviceNameV1 is a device's current name.
type DeviceNameV1 struct {
	SchemaVersion string `json:"schema_version"`
	DeviceID      string `json:"device_id"`
	Name          string `json:"name"`
}

func (v *DeviceNameUpdateV1) UnmarshalJSON(data []byte) error {
	type wire DeviceNameUpdateV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "name"})
}

func (v *DeviceNameV1) UnmarshalJSON(data []byte) error {
	type wire DeviceNameV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "device_id", "name"})
}

func (v DeviceNameUpdateV1) Validate() error {
	if v.SchemaVersion != DeviceNameUpdateV1Version || !ValidDeviceNameV1(v.Name) {
		return fmt.Errorf("device name must be 1 to %d lowercase letters, digits or inner hyphens", MaxDeviceNameV1)
	}
	return nil
}

func (v DeviceNameV1) Validate() error {
	if v.SchemaVersion != DeviceNameV1Version || !opaqueIDPattern.MatchString(v.DeviceID) || !ValidDeviceNameV1(v.Name) {
		return fmt.Errorf("invalid device name")
	}
	return nil
}
