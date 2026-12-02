//go:build !windows

package telemetry

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformCondition reports no condition block off Windows. V1 selects only
// the Windows target (#14), and an omitted block means "not attempted", so
// these platforms send exactly the telemetry they sent before condition.v1.
func PlatformCondition(context.Context) (*contracts.ConditionV1, error) {
	return nil, nil
}
