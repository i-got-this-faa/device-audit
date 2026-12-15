package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

// The service signs each newly read hardware inventory into exactly one
// sample: the first after the read. Samples in between carry the empty
// inventory, so stored evidence does not repeat it every emit.
func TestServicePipelineSignsEachInventoryReadOnce(t *testing.T) {
	s, stateDir, i, receipt := admittedStore(t)
	s.close()
	cfg := testServiceConfig(t, stateDir)
	var reads atomic.Int32
	inventory := &telemetry.InventoryReader{
		Interval: 12 * time.Second,
		Read: func(context.Context) (*contracts.InventoryV2, error) {
			n := reads.Add(1)
			return &contracts.InventoryV2{Manufacturer: "hp", HardwareClass: "laptop", Components: []contracts.ComponentV2{
				{ID: "cpu-0", Type: "cpu", Model: fmt.Sprintf("read %d", n)},
			}}, nil
		},
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 33*time.Second)
		defer cancel()
		if err := runServicePipelineWithCollectors(ctx, cfg, cpuSource(new(atomic.Bool), false), nil, inventory,
			telemetry.ErrorCollector{}, func(string, ...any) {}, executeInferenceWorker); err != nil {
			t.Fatal(err)
		}
	})
	envelopes := readEnvelopes(t, i, receipt, cfg.EvidenceDir)
	var carried []string
	for _, envelope := range envelopes {
		payload, err := base64.StdEncoding.DecodeString(envelope.PayloadBase64)
		if err != nil {
			t.Fatal(err)
		}
		var sample contracts.TelemetryV2
		if err := json.Unmarshal(payload, &sample); err != nil {
			t.Fatal(err)
		}
		if len(sample.Inventory.Components) == 0 {
			if sample.Inventory.Manufacturer != "" {
				t.Fatalf("partial inventory signed: %+v", sample.Inventory)
			}
			continue
		}
		if sample.Inventory.Manufacturer != "hp" || sample.Inventory.HardwareClass != "laptop" {
			t.Fatalf("inventory = %+v", sample.Inventory)
		}
		carried = append(carried, sample.Inventory.Components[0].Model)
	}
	if n := int(reads.Load()); n < 2 || len(carried) != n || len(envelopes) <= n {
		t.Fatalf("reads=%d, samples with inventory=%v, samples=%d", n, carried, len(envelopes))
	}
	for idx, model := range carried {
		if want := fmt.Sprintf("read %d", idx+1); model != want {
			t.Fatalf("sample %d carried %q, want %q", idx, model, want)
		}
	}
}
