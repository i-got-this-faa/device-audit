//go:build !linux && !windows && !darwin

package telemetry

import "errors"

func readSMBIOS() (SMBIOSSystem, error) {
	return SMBIOSSystem{}, errors.New("hardware profile is not collected on this platform")
}
