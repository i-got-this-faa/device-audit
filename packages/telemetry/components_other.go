//go:build !windows && !linux

package telemetry

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformComponents returns no components on platforms without a native
// unprivileged catalog collector.
func PlatformComponents(ctx context.Context) ([]contracts.ComponentV2, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}
