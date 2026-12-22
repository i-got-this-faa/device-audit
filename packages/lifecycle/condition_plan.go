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

// ConditionDevice is one unrevoked device's latest evidence. Inventory and
// Latest are nil when the device never reported them. Wear holds daily
// readings by reliability gauge name, in any order.
type ConditionDevice struct {
	DeviceID   string
	DeviceName string
	Inventory  *c.InventoryV2
	Latest     *c.LatestSampleV1
	Wear       map[string][]WearPoint
}

// WearPoint is one UTC day's reading of a reliability wear gauge.
type WearPoint struct {
	Day   time.Time
	Value float64
}

// wearGaugeParts maps each reliability gauge to the condition signal and part
// kind it measures.
var wearGaugeParts = map[string]struct{ kind, signal, label string }{
	c.ReliabilityGaugeBatteryHealth:    {"battery", "battery_health", "Battery health"},
	c.ReliabilityGaugeStorageEndurance: {"storage", "percentage_used", "Rated endurance used"},
}

// RecommendFromCondition applies condition-policy.v1 to one device. It reads
// only the latest endpoint sample's hardware-wear findings, its thermal
// throttle reading and the inventory age, so it works before any prediction
// model is approved. Daily battery and drive wear trends that cross their
// critical threshold by the end of the horizon day plan a part replacement.
// Fixture samples and samples without a condition block give
// insufficient_evidence.
func RecommendFromCondition(d ConditionDevice, now, horizon time.Time) c.ConditionRecommendationV1 {
	r := c.ConditionRecommendationV1{DeviceID: d.DeviceID, DeviceName: d.DeviceName, Reasons: []string{}, Parts: []c.ConditionPartActionV1{},
		Projections: []c.ConditionWearProjectionV1{}}
	agedAtHorizon := false
	if inv := d.Inventory; inv != nil {
		r.GroupID, r.Manufacturer, r.Model = inv.GroupID, inv.Manufacturer, inv.Model
		r.AgeMonths, r.AgeSource = ageMonths(*inv, now)
		later, _ := ageMonths(*inv, horizon)
		agedAtHorizon = later != nil && float64(*later) >= ServiceAgeLimitMonths
	}
	aged := r.AgeMonths != nil && float64(*r.AgeMonths) >= ServiceAgeLimitMonths
	insufficient := func(reason string) c.ConditionRecommendationV1 {
		r.Action, r.Priority, r.Reasons = c.ConditionActionInsufficient, c.ConditionPriorityNone, append(r.Reasons, reason)
		r.ObservedAt, r.Parts, r.Projections = nil, []c.ConditionPartActionV1{}, []c.ConditionWearProjectionV1{}
		if aged {
			r.Priority, r.Reasons = c.ConditionPriorityWatch, append(r.Reasons, c.ConditionReasonAgeLimit)
		}
		r.Score = ageScore(r.AgeMonths)
		return r
	}
	latest := d.Latest
	switch {
	case latest == nil || latest.Condition == nil:
		return insufficient(c.ConditionReasonNotReported)
	case latest.Source != "endpoint":
		return insufficient(c.ConditionReasonFixture)
	}
	observed := latest.CollectedAt.UTC()
	r.ObservedAt = &observed

	assessment := health.AssessCondition(health.ConditionInput{Latest: latest.Condition})
	for _, f := range assessment.Findings {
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

	for _, gauge := range c.ReliabilityWearGauges() {
		projection, ok := projectWear(gauge, d.Wear[gauge.Name], horizon)
		if !ok {
			continue
		}
		part := wearGaugeParts[gauge.Name]
		projection.ComponentID = worstComponent(assessment, part.signal, gauge.Falling, part.kind)
		r.Projections = append(r.Projections, projection)
		if projection.CrossesOn == nil || slices.ContainsFunc(r.Parts, func(p c.ConditionPartActionV1) bool {
			return p.Kind == part.kind && p.Action == c.ConditionPartReplace
		}) {
			continue
		}
		// The planned replacement supersedes watching the same part.
		r.Parts = slices.DeleteFunc(r.Parts, func(p c.ConditionPartActionV1) bool {
			return p.ComponentID == projection.ComponentID && p.Signal == part.signal && p.Action == c.ConditionPartMonitor
		})
		latest := projection.Latest
		r.Parts = append(r.Parts, c.ConditionPartActionV1{ComponentID: projection.ComponentID, Kind: part.kind,
			Action: c.ConditionPartReplace, Status: c.ConditionStatusProjected, Signal: part.signal, Label: part.label,
			Value: &latest, Unit: projection.Unit, Rule: fmt.Sprintf(
				"The daily trend of %+.2f %s a month over %d days reaches the critical %g%% on %s, by the plan horizon %s.",
				projection.PerMonth, "points", projection.SpanDays, projection.Threshold, *projection.CrossesOn, horizon.UTC().Format(time.DateOnly))})
	}

	// A condition block with no measured part wear, throttle or trend is no
	// evidence of health, so the device is not retained on it. Operational
	// readings such as drive temperature say nothing about wear.
	measured := len(r.Projections) > 0 || latest.Metrics.ThermalThrottlePercent != nil && latest.Metrics.ThermalThrottlePercent.Value != nil
	for _, f := range assessment.Findings {
		measured = measured || f.Domain == health.DomainHardwareWear && replaceableParts[f.Kind] && f.Value != nil
	}
	if !measured {
		return insufficient(c.ConditionReasonNotReported)
	}
	replace, projected, repair, monitor := map[string]bool{}, map[string]bool{}, false, map[string]bool{}
	for _, p := range r.Parts {
		switch {
		case p.Action == c.ConditionPartReplace && p.Status == c.ConditionStatusProjected:
			projected[p.ComponentID] = true
		case p.Action == c.ConditionPartReplace:
			replace[p.ComponentID] = true
		case p.Action == c.ConditionPartRepair:
			repair = true
		case p.Action == c.ConditionPartMonitor:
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
	case len(projected) > 0 && agedAtHorizon:
		r.Action = c.ConditionActionReplace
	case len(projected) > 0:
		r.Action = c.ConditionActionUpgrade
	default:
		r.Action = c.ConditionActionRetain
	}
	if len(replace) > 0 {
		r.Reasons = append(r.Reasons, c.ConditionReasonPartCritical)
	}
	if repair {
		r.Reasons = append(r.Reasons, c.ConditionReasonCoolingCritical)
	}
	if len(projected) > 0 {
		r.Reasons = append(r.Reasons, c.ConditionReasonWearProjected)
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
	case len(projected) > 0:
		r.Priority = c.ConditionPriorityPlanned
	case len(monitor) > 0 || aged:
		r.Priority = c.ConditionPriorityWatch
	default:
		r.Priority = c.ConditionPriorityNone
	}
	critical := len(replace)
	if repair {
		critical++
	}
	r.Score = min(100, 30*critical+20*len(projected)+10*len(monitor)+ageScore(r.AgeMonths))
	return r
}

// ConditionPlan recommends each device, lists the groups and manufacturers
// seen, keeps the devices that match the optional filters, and orders them
// most urgent first, then by score, then by device ID. horizon is a UTC date.
func ConditionPlan(devices []ConditionDevice, now, horizon time.Time, group, manufacturer string) c.ConditionPlanV1 {
	plan := c.ConditionPlanV1{SchemaVersion: c.ConditionPlanV1Version, PolicyVersion: c.ConditionPolicyV1,
		GeneratedAt: now.UTC(), Horizon: horizon.UTC().Format(time.DateOnly), GroupID: group, Manufacturer: manufacturer,
		Groups: []string{}, Manufacturers: []string{}, Devices: []c.ConditionRecommendationV1{}}
	for _, d := range devices {
		r := RecommendFromCondition(d, now, horizon)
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
	rank := map[string]int{c.ConditionPriorityUrgent: 0, c.ConditionPriorityPlanned: 1, c.ConditionPriorityWatch: 2, c.ConditionPriorityNone: 3}
	slices.SortFunc(plan.Devices, func(a, b c.ConditionRecommendationV1) int {
		return cmp.Or(cmp.Compare(rank[a.Priority], rank[b.Priority]), cmp.Compare(b.Score, a.Score), cmp.Compare(a.DeviceID, b.DeviceID))
	})
	return plan
}

// projectWear fits a least-squares line through one gauge's daily readings,
// like the fleet reliability wear projection, and needs two readings at least
// ReliabilityWearMinSpanDays apart. The trend is read at the end of the
// horizon day; a gauge already past its threshold gets no crossing date.
func projectWear(gauge c.ReliabilityWearGauge, readings []WearPoint, horizon time.Time) (c.ConditionWearProjectionV1, bool) {
	points := make([]reliabilityWearPoint, 0, len(readings))
	for _, p := range readings {
		points = append(points, reliabilityWearPoint{day: float64(p.Day.Unix()) / 86400, value: p.Value})
	}
	slices.SortFunc(points, func(a, b reliabilityWearPoint) int { return cmp.Compare(a.day, b.day) })
	if len(points) < 2 || points[len(points)-1].day-points[0].day < c.ReliabilityWearMinSpanDays {
		return c.ConditionWearProjectionV1{}, false
	}
	first, last := points[0], points[len(points)-1]
	slope := leastSquaresSlope(points) // gauge points per day
	end := float64(horizon.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1).Unix()) / 86400
	out := c.ConditionWearProjectionV1{Gauge: gauge.Name, Unit: "percent", Threshold: gauge.Threshold, Readings: len(points),
		SpanDays: int(last.day - first.day), Latest: last.value, PerMonth: slope * c.ReliabilityDaysPerMonth,
		AtHorizon: max(0, last.value+slope*(end-last.day))}
	wear, headroom := slope, gauge.Threshold-last.value
	if gauge.Falling {
		wear, headroom = -wear, -headroom
	}
	// Battery health is critical only below its threshold, so a falling
	// reading exactly at it crosses now; drive endurance is critical at it.
	if (headroom > 0 || gauge.Falling && headroom == 0) && wear > 0 {
		if crosses := last.day + headroom/wear; crosses < end {
			date := time.Unix(int64(crosses*86400), 0).UTC().Format(time.DateOnly)
			out.CrossesOn = &date
		}
	}
	return out, true
}

// worstComponent names the part with the worst current reading of signal,
// or the kind when the latest condition block does not report it.
func worstComponent(a health.ConditionAssessment, signal string, falling bool, kind string) string {
	id, worst := kind, 0.0
	for _, f := range a.Findings {
		if f.Signal != signal || f.Value == nil {
			continue
		}
		if id == kind || (falling && *f.Value < worst) || (!falling && *f.Value > worst) {
			id, worst = c.ConditionComponentID(f.Component), *f.Value
		}
	}
	return id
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
