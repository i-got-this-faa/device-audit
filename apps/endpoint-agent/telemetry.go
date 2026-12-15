package main

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

// collectEndpointTelemetry reads every platform source once and returns a
// validated telemetry v2 payload with source "endpoint". Per-source provider,
// observation time and per-interface rates stay in the collector sample. The
// condition block is read under its own deadline; when it fails the payload is
// sent without it. inventory, when not nil, is the hardware inventory to
// attach; nil sends the empty inventory.
func collectEndpointTelemetry(ctx context.Context, deviceID string, inventory *contracts.InventoryV2) (contracts.TelemetryV2, error) {
	sample, err := telemetry.NewSensorCollector().Collect(ctx)
	if err != nil {
		return contracts.TelemetryV2{}, err
	}
	condition, _ := telemetry.NewConditionReader().Current(ctx)
	return telemetry.EndpointTelemetryV2(sample, deviceID, condition, nil, inventory)
}

// readInventoryOnce reads the hardware inventory for a one-shot payload. A
// failed read returns nil, so the payload carries the empty inventory.
func readInventoryOnce(ctx context.Context) *contracts.InventoryV2 {
	inventory, _, _ := telemetry.NewInventoryReader().Current(ctx)
	return inventory
}
