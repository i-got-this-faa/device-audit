package main

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

// collectEndpointTelemetry reads every platform source once and returns a
// validated telemetry v2 payload with source "endpoint". Per-source provider,
// observation time and network rates stay in the collector sample; v2 has no
// field for them. The condition block is read under its own deadline; when it
// fails the payload is sent without it.
func collectEndpointTelemetry(ctx context.Context, deviceID string) (contracts.TelemetryV2, error) {
	return collectEndpointTelemetryWithComponents(ctx, deviceID, nil, false)
}

func collectEndpointTelemetryWithComponents(ctx context.Context, deviceID string, components *telemetry.ComponentReader, allowPartNumber bool) (contracts.TelemetryV2, error) {
	sample, err := telemetry.NewSensorCollector().Collect(ctx)
	if err != nil {
		return contracts.TelemetryV2{}, err
	}
	condition, _ := telemetry.NewConditionReader().Current(ctx)
	var comps []contracts.ComponentV2
	if allowPartNumber && components != nil {
		comps, _ = components.Current(ctx)
	}
	return telemetry.EndpointTelemetryV2(sample, deviceID, condition, nil, telemetry.WithComponents(comps, allowPartNumber))
}
