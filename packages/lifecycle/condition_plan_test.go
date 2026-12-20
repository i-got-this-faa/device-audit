package lifecycle

import (
	"slices"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

var (
	planNow     = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	planHorizon = time.Date(2028, 3, 31, 0, 0, 0, 0, time.UTC)
)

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
			got := RecommendFromCondition(tc.device, planNow, planHorizon)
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
	plan := ConditionPlan(devices, planNow, planHorizon, "", "")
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
	scoped := ConditionPlan(devices, planNow, planHorizon, "crie.lab-1", "Dell Inc.")
	if len(scoped.Devices) != 3 || scoped.Devices[0].DeviceID != "c-urgent" || len(scoped.Groups) != 2 {
		t.Fatalf("scoped plan = %+v", scoped)
	}
	if none := ConditionPlan(devices, planNow, planHorizon, "crie.lab-2", "Dell Inc."); len(none.Devices) != 0 || none.Devices == nil {
		t.Fatalf("empty scope = %+v", none.Devices)
	}
}

// dailyWear returns one reading a day for days days, ending the day before
// planNow, moving by perDay from start.
func dailyWear(start, perDay float64, days int) []WearPoint {
	end := planNow.Truncate(24*time.Hour).AddDate(0, 0, -1)
	out := make([]WearPoint, days)
	for i := range out {
		out[i] = WearPoint{Day: end.AddDate(0, 0, i-days+1), Value: start + perDay*float64(i)}
	}
	return out
}

func TestRecommendFromConditionProjectsWear(t *testing.T) {
	battery := c.ReliabilityGaugeBatteryHealth
	storage := c.ReliabilityGaugeStorageEndurance
	// Battery falls 0.1 points a day from 80.05 to 74.15: 14.15 points above the
	// critical 60% leaves 141.5 days (mid-day 2027-05-07), inside the horizon.
	falling := dailyWear(80.05, -0.1, 60)
	young := ConditionDevice{DeviceID: "young", Inventory: planInventory("crie.lab-1", "Acer", 2025),
		Latest: planSample("endpoint", 74.15, 10, 0), Wear: map[string][]WearPoint{battery: falling, storage: dailyWear(10, 0.01, 60)}}
	got := RecommendFromCondition(young, planNow, planHorizon)
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.Action != c.ConditionActionUpgrade || got.Priority != c.ConditionPriorityPlanned ||
		!slices.Equal(got.Reasons, []string{c.ConditionReasonWearProjected}) || got.Score != 22 {
		t.Fatalf("young device = %s %s %v %d", got.Action, got.Priority, got.Reasons, got.Score)
	}
	if parts := partActions(got); !slices.Equal(parts, []string{"battery:0/battery_health=replace"}) || got.Parts[0].Status != c.ConditionStatusProjected {
		t.Fatalf("parts = %v %+v", parts, got.Parts)
	}
	if len(got.Projections) != 2 {
		t.Fatalf("projections = %+v", got.Projections)
	}
	b, s := got.Projections[0], got.Projections[1]
	if b.Gauge != battery || b.ComponentID != "battery:0" || b.Readings != 60 || b.SpanDays != 59 || b.CrossesOn == nil ||
		*b.CrossesOn != "2027-05-07" || b.AtHorizon < 26.9 || b.AtHorizon > 27.1 || b.PerMonth > -3 || b.PerMonth < -3.1 {
		t.Fatalf("battery projection = %+v crosses %v", b, b.CrossesOn)
	}
	if s.Gauge != storage || s.ComponentID != "storage:disk-0" || s.CrossesOn != nil || s.AtHorizon < 15.2 || s.AtHorizon > 15.4 {
		t.Fatalf("slow drive projection = %+v", s)
	}

	// The same trend on a device that turns five before the horizon replaces it.
	agedLater := young
	agedLater.Inventory = planInventory("crie.lab-1", "Acer", 2022)
	if got := RecommendFromCondition(agedLater, planNow, planHorizon); got.Action != c.ConditionActionReplace || got.Priority != c.ConditionPriorityPlanned {
		t.Fatalf("aged at horizon = %s %s", got.Action, got.Priority)
	}
	// A nearer horizon leaves the crossing outside the plan.
	near := time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)
	if got := RecommendFromCondition(young, planNow, near); got.Action != c.ConditionActionRetain || got.Projections[0].CrossesOn != nil ||
		!slices.Equal(partActions(got), []string{"battery:0/battery_health=monitor"}) {
		t.Fatalf("near horizon = %s %v %+v", got.Action, partActions(got), got.Projections[0])
	}
	// Less than two weeks of readings is not a trend.
	short := young
	short.Wear = map[string][]WearPoint{battery: falling[len(falling)-10:]}
	if got := RecommendFromCondition(short, planNow, planHorizon); len(got.Projections) != 0 || got.Action != c.ConditionActionRetain {
		t.Fatalf("short history = %+v", got)
	}
	// A part already past its threshold stays urgent and gets no planned duplicate.
	worn := young
	worn.Latest = planSample("endpoint", 55, 10, 0)
	worn.Wear = map[string][]WearPoint{battery: dailyWear(62, -0.1, 60)}
	if got := RecommendFromCondition(worn, planNow, planHorizon); got.Priority != c.ConditionPriorityUrgent ||
		!slices.Equal(partActions(got), []string{"battery:0/battery_health=replace"}) || got.Parts[0].Status != "critical" {
		t.Fatalf("worn = %s %v", got.Priority, got.Parts)
	}
	// A battery exactly at 60% is only degraded, but a falling trend crosses
	// the threshold now, so its replacement is planned instead of watched.
	atThreshold := young
	atThreshold.Latest = planSample("endpoint", 60, 10, 0)
	atThreshold.Wear = map[string][]WearPoint{battery: dailyWear(74.75, -0.25, 60)}
	got = RecommendFromCondition(atThreshold, planNow, planHorizon)
	if got.Action != c.ConditionActionUpgrade || got.Priority != c.ConditionPriorityPlanned ||
		!slices.Equal(partActions(got), []string{"battery:0/battery_health=replace"}) || got.Parts[0].Status != c.ConditionStatusProjected ||
		got.Projections[0].CrossesOn == nil || *got.Projections[0].CrossesOn != planNow.Truncate(24*time.Hour).AddDate(0, 0, -1).Format(time.DateOnly) {
		t.Fatalf("battery at 60%% = %s %s %v %+v", got.Action, got.Priority, partActions(got), got.Projections)
	}
	// A drive at its 100% threshold is already critical: no crossing date.
	drive := young
	drive.Latest = planSample("endpoint", 95, 100, 0)
	drive.Wear = map[string][]WearPoint{storage: dailyWear(85.25, 0.25, 60)}
	if got := RecommendFromCondition(drive, planNow, planHorizon); got.Projections[0].CrossesOn != nil ||
		!slices.Equal(partActions(got), []string{"storage:disk-0/percentage_used=replace"}) || got.Parts[0].Status != "critical" {
		t.Fatalf("drive at 100%% = %v %+v", partActions(got), got.Projections)
	}
}

// A condition block that measures nothing is not evidence of health: the
// device is not retained on it.
func TestRecommendFromConditionNeedsAMeasuredValue(t *testing.T) {
	empty := &c.LatestSampleV1{Source: "endpoint", CollectedAt: planNow.Add(-time.Hour), Condition: &c.ConditionV1{
		SchemaVersion: c.ConditionV1Version, Batteries: []c.BatteryConditionV1{}, Storage: []c.StorageConditionV1{}}}
	d := ConditionDevice{DeviceID: "blank", Inventory: planInventory("crie.lab-1", "Acer", 2024), Latest: empty}
	got := RecommendFromCondition(d, planNow, planHorizon)
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.Action != c.ConditionActionInsufficient || got.Priority != c.ConditionPriorityNone || got.ObservedAt != nil ||
		!slices.Equal(got.Reasons, []string{c.ConditionReasonNotReported}) {
		t.Fatalf("empty condition = %s %s %v", got.Action, got.Priority, got.Reasons)
	}
	// Drive temperature is an operational reading, not wear.
	warm := 35.0
	empty.Condition.Storage = []c.StorageConditionV1{{ID: "disk-0", MediaType: "ssd", BusType: "nvme", TemperatureC: &c.MetricV2{Value: &warm, Unit: "celsius"}}}
	if got := RecommendFromCondition(d, planNow, planHorizon); got.Action != c.ConditionActionInsufficient {
		t.Fatalf("temperature only = %s %v", got.Action, got.Reasons)
	}
	// One measured value is enough: a cool CPU alone keeps the device.
	cool := 0.0
	empty.Metrics.ThermalThrottlePercent = &c.MetricV2{Value: &cool, Unit: "percent"}
	if got := RecommendFromCondition(d, planNow, planHorizon); got.Action != c.ConditionActionRetain {
		t.Fatalf("measured throttle = %s %v", got.Action, got.Reasons)
	}
}
