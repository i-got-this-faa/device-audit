//go:build linux

package telemetry

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformComponents reads unprivileged sysfs hardware catalog attributes.
// RAM is omitted when /sys/firmware/dmi/tables/DMI is root-only or absent.
func PlatformComponents(ctx context.Context) ([]contracts.ComponentV2, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return CollectLinuxComponents("/sys"), nil
}
