//go:build darwin

package telemetry

import (
	"errors"
	"syscall"
)

// readSMBIOS reads the non-identifying macOS model identifier via sysctl
// hw.model. Serial numbers and hardware UUIDs are never read.
func readSMBIOS() (SMBIOSSystem, error) {
	model, err := syscall.Sysctl("hw.model")
	if err != nil {
		return SMBIOSSystem{}, err
	}
	system := SMBIOSFromDarwinModel(model)
	if system == (SMBIOSSystem{}) {
		return system, errors.New("no macOS hardware model")
	}
	return system, nil
}
