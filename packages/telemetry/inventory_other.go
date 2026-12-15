//go:build !windows && !linux

package telemetry

import (
	"context"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformInventory reports only the hardware profile (the macOS model
// identifier on Darwin), or nil where none is read. No component source is
// implemented on these platforms.
func PlatformInventory(context.Context) (*contracts.InventoryV2, error) {
	return InventoryFromHardware(HardwareProfile(time.Now()), nil), nil
}
