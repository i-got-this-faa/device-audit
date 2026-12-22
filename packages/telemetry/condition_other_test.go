//go:build !windows && !linux

package telemetry

import (
	"context"
	"testing"
)

func TestPlatformConditionOffWindows(t *testing.T) {
	if c, err := PlatformCondition(context.Background()); c != nil || err != nil {
		t.Fatalf("non-Windows condition = %v, %v", c, err)
	}
	if c, err := NewConditionReader().Current(context.Background()); c != nil || err != nil {
		t.Fatalf("non-Windows reader = %v, %v", c, err)
	}
}
