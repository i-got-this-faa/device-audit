//go:build windows

package telemetry

import (
	"context"
	"testing"
)

// TestPlatformConditionWindows reads this host's batteries and drives. It
// proves the IOCTL path runs and validates here, including on a host with no
// battery, not that any counter is available on the target laptop or under
// the LocalSystem service.
func TestPlatformConditionWindows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultSensorDeadline)
	defer cancel()
	c, err := PlatformCondition(ctx)
	if err != nil {
		reason, detail := ClassifySensorError(err)
		t.Fatalf("condition not read on this host: %s %s", reason, detail)
	}
	if c == nil {
		t.Fatal("Windows returned no condition block")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	t.Logf("batteries %d, drives %d", len(c.Batteries), len(c.Storage))
}
