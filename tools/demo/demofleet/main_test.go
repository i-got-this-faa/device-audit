package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCatalogRejectsPathEscape(t *testing.T) {
	cat, err := loadCatalog(filepath.Join("..", "fleet-seed", "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	cat.Nodes[0].DeviceID = "demo-../../../.ssh"
	cat.Nodes[0].Hostname = cat.Nodes[0].DeviceID
	if err := cat.validate(); err == nil {
		t.Fatal("device_id path escape accepted")
	}
	cat.Nodes[0].DeviceID = "demo-laptop-01"
	cat.Nodes[0].Hostname = "demo-laptop-01"
	cat.Nodes[0].MachineID = "demo-mid-../x"
	if err := cat.validate(); err == nil {
		t.Fatal("machine_id path escape accepted")
	}
}

func TestCatalogGrades(t *testing.T) {
	cat, err := loadCatalog(filepath.Join("..", "fleet-seed", "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	fresh := map[string]int{}
	now := time.Now().UTC()
	for _, n := range cat.Nodes {
		counts[n.expectedCondition()]++
		fresh[n.Freshness]++
		if !n.hasTelemetry() {
			continue
		}
		times := n.sampleTimes(now)
		if len(times) != historySamples || !times[0].Before(times[len(times)-1]) {
			t.Fatalf("%s: history times not ordered", n.DeviceID)
		}
		if now.Sub(times[0]) > 24*time.Hour || now.Sub(times[len(times)-1]) < 0 {
			t.Fatalf("%s: history falls outside the default 24h window", n.DeviceID)
		}
		age := now.Sub(times[len(times)-1])
		switch n.Freshness {
		case "current":
			if age >= 3*time.Minute {
				t.Fatalf("%s: current sample age %s", n.DeviceID, age)
			}
		case "stale":
			if age < 3*time.Minute || age >= 15*time.Minute {
				t.Fatalf("%s: stale sample age %s", n.DeviceID, age)
			}
		case "offline":
			if age < 15*time.Minute {
				t.Fatalf("%s: offline sample age %s", n.DeviceID, age)
			}
		}
		for i, at := range times {
			sample, err := n.sample(at, i)
			if err != nil {
				t.Fatalf("%s sample %d: %v", n.DeviceID, i, err)
			}
			if sample.Source != "fixture" || sample.DeviceID != n.DeviceID {
				t.Fatalf("%s: sample provenance", n.DeviceID)
			}
			bp := sample.Metrics.BatteryPercent
			if n.BatteryPercent == nil && n.Role != "laptop" && n.Role != "field" {
				if bp == nil || bp.Value != nil || bp.Unit != "percent" || bp.MissingReason != "not_applicable" {
					t.Fatalf("%s (%s) battery_percent=%+v, want not_applicable", n.DeviceID, n.Role, bp)
				}
			} else if n.BatteryPercent != nil && (bp == nil || bp.Value == nil || bp.Unit != "percent") {
				t.Fatalf("%s (%s) battery_percent=%+v, want measured percent", n.DeviceID, n.Role, bp)
			}
		}
		if got := n.expectedCondition(); got != n.Condition && !(n.Freshness == "no-sample") {
			// no-sample is excluded above. A seeded sample's grade must match the catalog.
			if got != n.Condition {
				t.Fatalf("%s: condition %s, grader returned %s", n.DeviceID, n.Condition, got)
			}
		}
	}
	want := map[string]int{"healthy": 21, "degraded": 9, "critical": 5, "unknown": 1, "not-reported": 4}
	for status, count := range want {
		if counts[status] != count {
			t.Fatalf("condition %s: got %d, want %d (%v)", status, counts[status], count, counts)
		}
	}
	if fresh["current"] != 31 || fresh["stale"] != 4 || fresh["offline"] != 2 || fresh["no-sample"] != 3 {
		t.Fatalf("freshness counts: %v", fresh)
	}
}
