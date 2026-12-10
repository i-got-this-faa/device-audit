//go:build linux

package telemetry

import (
	"context"
	"math"
	"testing"
)

func TestParseProcStatAndMeminfo(t *testing.T) {
	first, err := parseLinuxProcStat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 100 0 50 800 50 0 0 0 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseLinuxProcStat("cpu  150 0 100 900 50 0 0 0 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	readings, err := CPUReadings(first, second)
	if err != nil || len(readings) != 1 || readings[0].Value == nil {
		t.Fatalf("readings=%+v err=%v", readings, err)
	}
	// Busy delta = (50 user + 50 system) = 100; total delta = 200 -> 50%.
	if math.Abs(*readings[0].Value-50.0) > 0.01 {
		t.Fatalf("cpu=%v want 50.0", *readings[0].Value)
	}

	total, avail, err := parseProcMeminfo("MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    8000000 kB\n")
	if err != nil {
		t.Fatal(err)
	}
	mem, err := MemoryReadings(total, avail)
	if err != nil || len(mem) != 1 || mem[0].Value == nil || math.Abs(*mem[0].Value-50.0) > 0.01 {
		t.Fatalf("mem=%+v err=%v", mem, err)
	}
}

func TestLinuxSensorsCollectCoreMetrics(t *testing.T) {
	sample, err := NewSensorCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, src := range sample.Sources {
		for _, r := range src.Readings {
			if r.Value != nil {
				found[src.Source] = true
			}
		}
	}
	for _, required := range []string{SensorCPU, SensorMemory, SensorDisk} {
		if !found[required] {
			t.Errorf("expected non-null Linux reading for %s", required)
		}
	}
}
