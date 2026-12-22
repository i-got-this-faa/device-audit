//go:build !windows && !linux

package telemetry

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformCondition reports no condition block here. An omitted block means
// "not attempted".
func PlatformCondition(context.Context) (*contracts.ConditionV1, error) {
	return nil, nil
}
