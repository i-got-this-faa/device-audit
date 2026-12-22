//go:build !windows && !linux

package telemetry

import (
	"context"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func PlatformHardwareIdentity(context.Context) (contracts.HardwareIdentityV1, error) {
	return contracts.HardwareIdentityV1{}, ErrHardwareIdentityUnsupported
}
