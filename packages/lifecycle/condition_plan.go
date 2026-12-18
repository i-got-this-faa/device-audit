package lifecycle

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// replaceableParts are the kinds a critical wear finding replaces as a part.
var replaceableParts = map[string]bool{"battery": true, "storage": true, "memory": true}

// ConditionDevice is one unrevoked device's latest evidence. Either field may
// be nil when the device never reported it.
type ConditionDevice struct {
	DeviceID  string
	Inventory *c.InventoryV2
	Latest    *c.LatestSampleV1
}

// RecommendFromCondition applies condition-policy.v1 to one device. It reads
// only the latest endpoint sample's hardware-wear findings, its thermal
// throttle reading and the inventory age, so it works before any prediction
// model is approved. Fixture samples and samples without a condition block
// give insufficient_evidence.
func RecommendFromCondition(d ConditionDevice, now time.Time) c.ConditionRecommendationV1 {
	r := c.ConditionRecommendationV1{DeviceID: d.DeviceID, Reasons: []string{}, Parts: []c.ConditionPartActionV1{}}
	if inv := d.Inventory; inv != nil {
		r.GroupID, r.Manufacturer, r.Model = inv.GroupID, inv.Manufacturer, inv.Model
		r.AgeMonths, r.AgeSource = ageMonths(*inv, now)
	}
	aged := r.AgeMonths != nil && float64(*r.AgeMonths) >= ServiceAgeLimitMonths
	latest := d.Latest
	switch {
	case latest == nil || latest.Condition == nil:
		r.Action = c.ConditionActionInsufficient
		r.Reasons = append(r.Reasons, c.ConditionReasonNotReported)
	case latest.Source != "endpoint":
		r.Action = c.ConditionActionInsufficient
		r.Reasons = append(r.Reasons, c.ConditionReasonFixture)
	}
	if r.Action == c.ConditionActionInsufficient {
		r.Priority = c.ConditionPriorityNone
		if aged {
			r.Priority, r.Reasons = c.ConditionPriorityWatch, append(r.Reasons, c.ConditionReasonAgeLimit)
		}
		r.Score = ageScore(r.AgeMonths)
		return r
	}
	observed := latest.CollectedAt.UTC()
	r.ObservedAt = &observed

	for _, f := range health.AssessCondition(health.ConditionInput{Latest: latest.Condition}).Findings {
		if f.Domain != health.DomainHardwareWear || !replaceableParts[f.Kind] {
			continue
		}
		switch f.Status {
		case health.ConditionCritical:
			r.Parts = append(r.Parts, partAction(f, c.ConditionPartReplace))
		case health.ConditionDegraded:
			r.Parts = append(r.Parts, partAction(f, c.ConditionPartMonitor))
		}
	}
	if m := latest.Metrics.ThermalThrottlePercent; m != nil && m.Value != nil {
		v := *m.Value
		rule := fmt.Sprintf("Latest sample's thermal throttle: monitor at %g%% or more, repair cooling at %g%% or more.",
			health.ThermalThrottleDegradedPercent, health.ThermalThrottleCriticalPercent)
		cooling := c.ConditionPartActionV1{ComponentID: "cpu", Kind: "cpu", Signal: "thermal_throttle", Label: "Thermal throttling",
			Value: &v, Unit: "percent", Rule: rule}
		switch {
		case v >= health.ThermalThrottleCriticalPercent:
			cooling.Action, cooling.Status = c.ConditionPartRepair, health.ConditionCritical
			r.Parts = append(r.Parts, cooling)
		case v >= health.ThermalThrottleDegradedPercent:
			cooling.Action, cooling.Status = c.ConditionPartMonitor, health.ConditionDegraded
			r.Parts = append(r.Parts, cooling)
		}
	}

	replace, repair, monitor := map[string]bool{}, false, map[string]bool{}
	for _, p := range r.Parts {
		switch p.Action {
		case c.ConditionPartReplace:
			replace[p.ComponentID] = true
		case c.ConditionPartRepair:
			repair = true
		case c.ConditionPartMonitor:
			monitor[p.ComponentID] = true
		}
	}
	switch {
	case len(replace) > 0 && aged:
		r.Action = c.ConditionActionReplace
	case len(replace) > 0:
		r.Action = c.ConditionActionUpgrade
	case repair:
		r.Action = c.ConditionActionRepair
	default:
		r.Action = c.ConditionActionRetain
	}
	if len(replace) > 0 {
		r.Reasons = append(r.Reasons, c.ConditionReasonPartCritical)
	}
	if repair {
		r.Reasons = append(r.Reasons, c.ConditionReasonCoolingCritical)
	}
	if len(monitor) > 0 {
		r.Reasons = append(r.Reasons, c.ConditionReasonPartDegraded)
	}
	if aged {
		r.Reasons = append(r.Reasons, c.ConditionReasonAgeLimit)
	}
	if r.AgeMonths == nil {
		r.Reasons = append(r.Reasons, c.ConditionReasonAgeUnknown)
	}
	switch {
	case len(replace) > 0 || repair:
		r.Priority = c.ConditionPriorityUrgent
	case len(monitor) > 0 || aged:
		r.Priority = c.ConditionPriorityWatch
	default:
		r.Priority = c.ConditionPriorityNone
	}
	critical := len(replace)
	if repair {
		critical++
	}
	r.Score = min(100, 30*critical+10*len(monitor)+ageScore(r.AgeMonths))
	return r
}

// ConditionPlan recommends each device, lists the groups and manufacturers
// seen, keeps the devices that match the optional filters, and orders them
// most urgent first, then by score, then by device ID.
func ConditionPlan(devices []ConditionDevice, now time.Time, group, manufacturer string) c.ConditionPlanV1 {
	plan := c.ConditionPlanV1{SchemaVersion: c.ConditionPlanV1Version, PolicyVersion: c.ConditionPolicyV1,
		GeneratedAt: now.UTC(), GroupID: group, Manufacturer: manufacturer,
		Groups: []string{}, Manufacturers: []string{}, Devices: []c.ConditionRecommendationV1{}}
	for _, d := range devices {
		r := RecommendFromCondition(d, now)
		if r.GroupID != "" && !slices.Contains(plan.Groups, r.GroupID) {
			plan.Groups = append(plan.Groups, r.GroupID)
		}
		if r.Manufacturer != "" && !slices.Contains(plan.Manufacturers, r.Manufacturer) {
			plan.Manufacturers = append(plan.Manufacturers, r.Manufacturer)
		}
		if (group == "" || r.GroupID == group) && (manufacturer == "" || r.Manufacturer == manufacturer) {
			plan.Devices = append(plan.Devices, r)
		}
	}
	slices.Sort(plan.Groups)
	slices.Sort(plan.Manufacturers)
	rank := map[string]int{c.ConditionPriorityUrgent: 0, c.ConditionPriorityWatch: 1, c.ConditionPriorityNone: 2}
	slices.SortFunc(plan.Devices, func(a, b c.ConditionRecommendationV1) int {
		return cmp.Or(cmp.Compare(rank[a.Priority], rank[b.Priority]), cmp.Compare(b.Score, a.Score), cmp.Compare(a.DeviceID, b.DeviceID))
	})
	return plan
}

func partAction(f health.ConditionFinding, action string) c.ConditionPartActionV1 {
	return c.ConditionPartActionV1{ComponentID: c.ConditionComponentID(f.Component), Kind: f.Kind, Action: action,
		Status: f.Status, Signal: f.Signal, Label: f.Label, Value: f.Value, Unit: f.Unit, Rule: f.Rule}
}

// ageMonths counts from 1 July of the acquisition year, or of the manufacture
// year when no acquisition year is recorded: inventory holds years only, so
// mid-year keeps the error within six months either way.
func ageMonths(inv c.InventoryV2, now time.Time) (*int, string) {
	year, source := inv.AcquisitionYear, "acquisition_year"
	if year == 0 {
		year, source = inv.ManufactureYear, "manufacture_year"
	}
	if year == 0 {
		return nil, ""
	}
	now = now.UTC()
	months := max(0, (now.Year()-year)*12+int(now.Month())-int(time.July))
	return &months, source
}

// ageScore adds up to 20 points: one per six months of service.
func ageScore(age *int) int {
	if age == nil {
		return 0
	}
	return min(20, *age/6)
}
