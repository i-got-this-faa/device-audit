//go:build !linux

package telemetry

import "errors"

func WriteHardwareIdentity() error { return ErrHardwareIdentityUnsupported }

func WriteStorageHealth() error {
	return errors.New("--write-storage-health runs only on Linux")
}
