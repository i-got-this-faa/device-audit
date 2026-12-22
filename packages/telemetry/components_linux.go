//go:build linux

package telemetry

import (
	"context"
	"slices"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformComponents reads unprivileged sysfs hardware catalog attributes.
// An agent without root takes memory modules from the snapshot that
// WriteHardwareIdentity publishes.
func PlatformComponents(ctx context.Context) ([]contracts.ComponentV2, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return withMemory(CollectLinuxComponents("/sys"), readMemorySnapshot(memorySnapshot)), nil
}

func withMemory(found, memory []contracts.ComponentV2) []contracts.ComponentV2 {
	if slices.ContainsFunc(found, func(c contracts.ComponentV2) bool { return c.Type == "memory" }) {
		return found
	}
	all := slices.Concat(memory, found)
	return all[:min(len(all), maxCollectedComponents)]
}
