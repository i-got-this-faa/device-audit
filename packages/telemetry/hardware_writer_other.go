//go:build !linux

package telemetry

func WriteHardwareIdentity() error { return ErrHardwareIdentityUnsupported }
