package main

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

// collectEndpointTelemetry reads every platform source once and returns a
// validated telemetry v2 payload with source "endpoint".
func collectEndpointTelemetry(ctx context.Context, deviceID string, inventory *contracts.InventoryV2) (contracts.TelemetryV2, error) {
	return collectEndpointTelemetryWithComponents(ctx, deviceID, inventory, true, nil, false)
}

func collectEndpointTelemetryWithComponents(ctx context.Context, deviceID string, inventory *contracts.InventoryV2, fresh bool, components *telemetry.ComponentReader, allowPartNumber bool) (contracts.TelemetryV2, error) {
	sample, err := telemetry.NewSensorCollector().Collect(ctx)
	if err != nil {
		return contracts.TelemetryV2{}, err
	}
	condition, _ := telemetry.NewConditionReader().Current(ctx)
	var comps []contracts.ComponentV2
	if allowPartNumber && components != nil {
		comps, _ = components.Current(ctx)
	}
	return telemetry.EndpointTelemetryV2(sample, deviceID, condition, nil, inventoryForSample(inventory, fresh, comps), telemetry.WithComponents(comps, allowPartNumber))
}

// readInventoryOnce reads the hardware inventory for a one-shot payload. A
// failed read returns nil, so the payload carries the empty inventory.
func readInventoryOnce(ctx context.Context) *contracts.InventoryV2 {
	inventory, _, _ := telemetry.NewInventoryReader().Current(ctx)
	return inventory
}

// Between hardware reads, include cached components alongside catalog updates
// so those updates do not remove CPUs or network adapters from inventory.
func inventoryForSample(inventory *contracts.InventoryV2, fresh bool, parts []contracts.ComponentV2) *contracts.InventoryV2 {
	if fresh {
		return inventory
	}
	if inventory == nil || len(parts) == 0 {
		return nil
	}
	return &contracts.InventoryV2{Components: inventory.Components}
}
