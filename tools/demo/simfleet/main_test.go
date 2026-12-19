package main

import (
	"context"
	"math/rand/v2"
	"testing"
	"time"
)

func TestSyntheticSamplesValidate(t *testing.T) {
	for profile := range 3 {
		rng := rand.New(rand.NewPCG(uint64(profile), 7))
		e := &endpoint{deviceID: "device:sim", rng: rng, cpu: 20, mem: 40, disk: 50, battery: 80,
			profile: profile, designMWh: 50000, fullMWh: 47000, cycles: 300, powerOnHours: 1000, wear: 129, reallocated: 59}
		for range 2000 {
			sample := e.next()
			if err := sample.Validate(); err != nil {
				t.Fatalf("profile %d: %v", profile, err)
			}
			bp := sample.Metrics.BatteryPercent
			if profile == 2 {
				if bp == nil || bp.Value != nil || bp.Unit != "percent" || bp.MissingReason != "not_applicable" {
					t.Fatalf("desktop profile battery_percent=%+v, want not_applicable", bp)
				}
			} else if bp == nil || bp.Value == nil || bp.Unit != "percent" {
				t.Fatalf("laptop profile %d battery_percent=%+v, want measured percent", profile, bp)
			}
		}
	}
}

// time.NewTicker panics on a zero or negative interval.
func TestRunRejectsNonpositiveInterval(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		if err := run(context.Background(), config{interval: interval}); err == nil {
			t.Fatalf("interval %s accepted", interval)
		}
	}
}
