package lifecycle

import (
	"slices"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

var planNow = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

func planMetric(v float64, unit string) *c.MetricV2 { return &c.MetricV2{Value: &v, Unit: unit} }

func planSample(source string, battery, wear, throttle float64) *c.LatestSampleV1 {
	s := &c.LatestSampleV1{Source: source, CollectedAt: planNow.Add(-time.Hour), Condition: &c.ConditionV1{
		SchemaVersion: c.ConditionV1Version,
		Batteries: []c.BatteryConditionV1{{ID: "battery-0", DesignCapacity: planMetric(50000, "milliwatt_hours"),
			FullChargeCapacity: planMetric(50000*battery/100, "milliwatt_hours")}},
		Storage: []c.StorageConditionV1{{ID: "disk-0", MediaType: "ssd", BusType: "nvme", PercentageUsed: planMetric(wear, "percent")}},
	}}
	s.Metrics.ThermalThrottlePercent = planMetric(throttle, "percent")
	return s
}

func planInventory(group, vendor string, acquired int) *c.InventoryV2 {
	return &c.InventoryV2{GroupID: group, Manufacturer: vendor, Model: "OptiPlex 7010", AcquisitionYear: acquired, Components: []c.ComponentV2{}}
}

func partActions(r c.ConditionRecommendationV1) []string {
	var out []string
	for _, p := range r.Parts {
		out = append(out, p.ComponentID+"/"+p.Signal+"="+p.Action)
	}
	return out
}

func TestRecommendFromCondition(t *testing.T) {
	cases := []struct {
		name             string
		device           ConditionDevice
		action, priority string
		score            int
		parts, reasons   []string
		age              int // -1 when unknown
	}{{
		name:   "worn parts on an aged device replace the device",
		device: ConditionDevice{Inventory: planInventory("crie.lab-1", "Dell Inc.", 2020), Latest: planSample("endpoint", 55, 100, 0)},
		action: c.ConditionActionReplace, priority: c.ConditionPriorityUrgent, score: 72, age: 77,
		parts:   []string{"battery:0/battery_health=replace", "storage:disk-0/percentage_used=replace"},
		reasons: []string{c.ConditionReasonPartCritical, c.ConditionReasonAgeLimit},
	}, {
		name:   "a critical battery on a young device is a part upgrade",
		device: ConditionDevice{Inventory: planInventory("crie.lab-1", "Acer", 2024), Latest: planSample("endpoint", 55, 10, 0)},
		action: c.ConditionActionUpgrade, priority: c.ConditionPriorityUrgent, score: 34, age: 29,
		parts:   []string{"battery:0/battery_health=replace"},
		reasons: []string{c.ConditionReasonPartCritical},
	}, {
		name:   "heavy throttling with healthy wear repairs the cooling",
		device: ConditionDevice{Inventory: planInventory("", "Acer", 2025), Latest: planSample("endpoint", 95, 10, 30)},
		action: c.ConditionActionRepair, priority: c.ConditionPriorityUrgent, score: 32, age: 17,
		parts:   []string{"cpu/thermal_throttle=repair"},
		reasons: []string{c.ConditionReasonCoolingCritical},
	}, {
		name:   "a degraded battery is watched, not replaced",
		device: ConditionDevice{Inventory: planInventory("", "Dell Inc.", 2025), Latest: planSample("endpoint", 78, 10, 0)},
		action: c.ConditionActionRetain, priority: c.ConditionPriorityWatch, score: 12, age: 17,
		parts:   []string{"battery:0/battery_health=monitor"},
		reasons: []string{c.ConditionReasonPartDegraded},
	}, {
		name:   "an aged device that never reported condition is insufficient evidence but watched",
		device: ConditionDevice{Inventory: planInventory("", "Dell Inc.", 2019)},
		action: c.ConditionActionInsufficient, priority: c.ConditionPriorityWatch, score: 14, age: 89,
		reasons: []string{c.ConditionReasonNotReported, c.ConditionReasonAgeLimit},
	}, {
		name:   "fixture telemetry is never evidence",
		device: ConditionDevice{Latest: planSample("fixture", 10, 150, 90)},
		action: c.ConditionActionInsufficient, priority: c.ConditionPriorityNone, age: -1,
		reasons: []string{c.ConditionReasonFixture},
	}, {
		name:   "healthy without inventory keeps the device and says the age is unknown",
		device: ConditionDevice{Latest: planSample("endpoint", 95, 10, 0)},
		action: c.ConditionActionRetain, priority: c.ConditionPriorityNone, age: -1,
		reasons: []string{c.ConditionReasonAgeUnknown},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.device.DeviceID = "endpoint:a"
			got := RecommendFromCondition(tc.device, planNow)
			if err := got.Validate(); err != nil {
				t.Fatalf("Validate() = %v for %+v", err, got)
			}
			if got.Action != tc.action || got.Priority != tc.priority || got.Score != tc.score {
				t.Fatalf("action, priority, score = %s, %s, %d; want %s, %s, %d", got.Action, got.Priority, got.Score, tc.action, tc.priority, tc.score)
			}
			if parts := partActions(got); !slices.Equal(parts, tc.parts) {
				t.Fatalf("parts = %v, want %v", parts, tc.parts)
			}
			if !slices.Equal(got.Reasons, tc.reasons) {
				t.Fatalf("reasons = %v, want %v", got.Reasons, tc.reasons)
			}
			if (got.AgeMonths == nil) != (tc.age < 0) || (got.AgeMonths != nil && *got.AgeMonths != tc.age) {
				t.Fatalf("age = %v, want %d", got.AgeMonths, tc.age)
			}
		})
	}
}

func TestConditionPlanFiltersAndOrders(t *testing.T) {
	devices := []ConditionDevice{
		{DeviceID: "a-healthy", Inventory: planInventory("crie.lab-1", "Dell Inc.", 2025), Latest: planSample("endpoint", 95, 10, 0)},
		{DeviceID: "b-watch", Inventory: planInventory("crie.lab-1", "Dell Inc.", 2025), Latest: planSample("endpoint", 78, 10, 0)},
		{DeviceID: "c-urgent", Inventory: planInventory("crie.lab-1", "Dell Inc.", 2020), Latest: planSample("endpoint", 55, 100, 0)},
		{DeviceID: "d-other-lab", Inventory: planInventory("crie.lab-2", "Acer", 2020), Latest: planSample("endpoint", 55, 100, 0)},
	}
	plan := ConditionPlan(devices, planNow, "", "")
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, d := range plan.Devices {
		order = append(order, d.DeviceID)
	}
	if want := []string{"c-urgent", "d-other-lab", "b-watch", "a-healthy"}; !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	if !slices.Equal(plan.Groups, []string{"crie.lab-1", "crie.lab-2"}) || !slices.Equal(plan.Manufacturers, []string{"Acer", "Dell Inc."}) {
		t.Fatalf("filter options = %v %v", plan.Groups, plan.Manufacturers)
	}
	scoped := ConditionPlan(devices, planNow, "crie.lab-1", "Dell Inc.")
	if len(scoped.Devices) != 3 || scoped.Devices[0].DeviceID != "c-urgent" || len(scoped.Groups) != 2 {
		t.Fatalf("scoped plan = %+v", scoped)
	}
	if none := ConditionPlan(devices, planNow, "crie.lab-2", "Dell Inc."); len(none.Devices) != 0 || none.Devices == nil {
		t.Fatalf("empty scope = %+v", none.Devices)
	}
}
