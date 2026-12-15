// Package telemetry defines read-only collection boundaries: the TEL04 #85
// permission, cadence and sampling-overhead harness; the TEL05 #91 CPU, memory,
// disk and network sources and TEL06 #92 nullable battery, thermal and GPU
// sources of SensorCollector; the TEL07 #93 bounded error-evidence reader; and
// the TEL08 #94 per-source sampling Scheduler with its declared budget.
//
// The harness measures this process. It does not impersonate a service token or
// approve a production collector budget. Fixture and synthetic results are not
// endpoint telemetry.
package telemetry

import (
	"errors"
	"slices"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// TelemetryOption configures optional sections attached to EndpointTelemetryV2.
type TelemetryOption func(*telemetryOptions)

type telemetryOptions struct {
	components             []contracts.ComponentV2
	allowComponentPartNums bool
}

// WithComponents attaches collected hardware components when allowPartNumber
// is true (meaning the controller advertised support for
// ComponentV2.part_number). The base inventory remains available to older controllers.
func WithComponents(components []contracts.ComponentV2, allowPartNumber bool) TelemetryOption {
	return func(o *telemetryOptions) {
		o.components = components
		o.allowComponentPartNums = allowPartNumber
	}
}

// EndpointTelemetryV2 builds the telemetry v2 payload for one collector sample.
// The caller supplies the admitted device ID; the collector never reads a
// hardware identifier. The payload is validated before it is returned.
//
// condition is the optional condition.v1 block from a ConditionReader; nil
// omits it. A block that does not validate is dropped rather than failing the
// sample, so a condition fault never costs the rest of the telemetry.
// errorSummaries is the optional bounded list of digest-only error summaries
// from SummarizeErrorBatch; nil or empty omits it. inventory is the optional
// hardware inventory from an InventoryReader; nil or an inventory that does
// not validate leaves the payload's inventory empty.
func EndpointTelemetryV2(sample SensorSample, deviceID string, condition *contracts.ConditionV1, errorSummaries []contracts.ErrorSummaryV1, inventory *contracts.InventoryV2, opts ...TelemetryOption) (contracts.TelemetryV2, error) {
	if sample.CollectedAt.IsZero() {
		return contracts.TelemetryV2{}, errors.New("telemetry: sample has no collection time")
	}
	var cfg telemetryOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	components := []contracts.ComponentV2{}
	if cfg.allowComponentPartNums && len(cfg.components) > 0 {
		seen := make(map[string]bool, len(cfg.components))
		for _, c := range cfg.components {
			if len(components) >= maxCollectedComponents || seen[c.ID] {
				continue
			}
			if (contracts.InventoryV2{Components: []contracts.ComponentV2{c}}).Validate() != nil {
				continue
			}
			seen[c.ID] = true
			components = append(components, c)
		}
	}
	payload := contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version,
		DeviceID:      deviceID,
		CollectedAt:   sample.CollectedAt.UTC(),
		Source:        "endpoint",
		Metrics:       sample.MetricsV2(),
		Inventory:     contracts.InventoryV2{Components: components},
		LogReferences: []contracts.LogReferenceV2{},
	}
	if inventory != nil && inventory.Validate() == nil {
		payload.Inventory = *inventory
		// The reader caches its inventory; the payload gets its own list.
		payload.Inventory.Components = slices.Clone(inventory.Components)
		if len(components) > 0 {
			// Prefer catalog entries for the kinds the part reader covers.
			// Retain other hardware, such as CPUs and network adapters.
			kinds, ids := map[string]bool{}, map[string]bool{}
			for _, c := range components {
				kinds[c.Type], ids[c.ID] = true, true
			}
			for _, c := range inventory.Components {
				if len(components) < maxCollectedComponents && !kinds[c.Type] && !ids[c.ID] {
					components = append(components, c)
				}
			}
			payload.Inventory.Components = components
		}
	}
	if condition != nil && condition.Validate() == nil {
		payload.Condition = condition
	}
	if len(errorSummaries) > 0 {
		payload.ErrorSummaries = errorSummaries
	}
	if err := payload.Validate(); err != nil {
		return contracts.TelemetryV2{}, err
	}
	return payload, nil
}
