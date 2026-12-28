//go:build !windows

package telemetry

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Other platforms have no Windows startup observation.
func LatestStartup(context.Context) *contracts.StartupV1 { return nil }
