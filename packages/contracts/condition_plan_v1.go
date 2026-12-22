package contracts

import (
	"fmt"
	"slices"
	"time"
)

// Meeting feedback (lifecycle and IT operations): device and part actions
// from measured condition and device age, readable without an approved
// prediction model. See condition-plan-v1.md. The policy thresholds are
// provisional review choices, not calibrated economics.
const (
	ConditionPlanV1Version = "device-audit.condition-plan.v1"
	ConditionPolicyV1      = "condition-policy.v1"
)

// Device actions use the lifecycle action names.
const (
	ConditionActionRetain       = "retain"
	ConditionActionRepair       = "repair"
	ConditionActionUpgrade      = "upgrade"
	ConditionActionReplace      = "replace"
	ConditionActionInsufficient = "insufficient_evidence"
)

// Part actions. Monitor is not a work order; it marks a part to watch. A
// replace whose Status is ConditionStatusProjected has not crossed its
// threshold yet: its wear trend crosses before the plan horizon.
const (
	ConditionPartReplace = "replace"
	ConditionPartRepair  = "repair"
	ConditionPartMonitor = "monitor"
)

const ConditionStatusProjected = "projected"

// Priorities, most urgent first. Urgent means a part already crossed a
// critical threshold; planned means a part's trend crosses before the horizon.
const (
	ConditionPriorityUrgent  = "urgent"
	ConditionPriorityPlanned = "planned"
	ConditionPriorityWatch   = "watch"
	ConditionPriorityNone    = "none"
)

// Reason codes.
const (
	ConditionReasonNotReported     = "condition_not_reported"
	ConditionReasonFixture         = "fixture_telemetry"
	ConditionReasonPartCritical    = "part_critical"
	ConditionReasonPartDegraded    = "part_degraded"
	ConditionReasonCoolingCritical = "cooling_critical"
	ConditionReasonAgeLimit        = "age_limit_reached"
	ConditionReasonAgeUnknown      = "age_unknown"
	ConditionReasonWearProjected   = "wear_projected"
)

// ConditionWearProjectionV1 is one wear gauge's least-squares trend over the
// device's daily readings, projected to the plan horizon. PerMonth is signed
// in gauge units. CrossesOn is the UTC date the trend crosses Threshold, set
// only when that falls after the last reading and on or before the horizon.
type ConditionWearProjectionV1 struct {
	Gauge       string  `json:"gauge"`
	ComponentID string  `json:"component_id"`
	Unit        string  `json:"unit"`
	Threshold   float64 `json:"threshold"`
	Readings    int     `json:"readings"`
	SpanDays    int     `json:"span_days"`
	Latest      float64 `json:"latest"`
	PerMonth    float64 `json:"per_month"`
	AtHorizon   float64 `json:"at_horizon"`
	CrossesOn   *string `json:"crosses_on"`
}

// ConditionPartActionV1 is one part's action and the finding behind it.
// ComponentID uses inventory catalogue IDs (storage:disk-0, battery:0).
type ConditionPartActionV1 struct {
	ComponentID string   `json:"component_id"`
	Kind        string   `json:"kind"`
	Action      string   `json:"action"`
	Status      string   `json:"status"`
	Signal      string   `json:"signal"`
	Label       string   `json:"label"`
	Value       *float64 `json:"value"`
	Unit        string   `json:"unit"`
	Rule        string   `json:"rule"`
}

// ConditionRecommendationV1 is one device's action. AgeMonths is null when
// the inventory has neither an acquisition nor a manufacture year.
type ConditionRecommendationV1 struct {
	DeviceID     string                  `json:"device_id"`
	DeviceName   string                  `json:"device_name,omitempty"`
	GroupID      string                  `json:"group_id,omitempty"`
	Manufacturer string                  `json:"manufacturer,omitempty"`
	Model        string                  `json:"model,omitempty"`
	AgeMonths    *int                    `json:"age_months"`
	AgeSource    string                  `json:"age_source,omitempty"`
	ObservedAt   *time.Time              `json:"observed_at"`
	Action       string                  `json:"action"`
	Priority     string                  `json:"priority"`
	Score        int                     `json:"score"`
	Reasons      []string                `json:"reasons"`
	Parts        []ConditionPartActionV1 `json:"parts"`
	// Projections is empty when the device has fewer than two daily readings
	// ReliabilityWearMinSpanDays apart for a gauge.
	Projections []ConditionWearProjectionV1 `json:"projections"`
	// Cost is set only when the plan was priced in a currency.
	Cost *ConditionCostV1 `json:"cost,omitempty"`
}

// Cost sources. Saved costs are the operator's lifecycle inputs and include
// whatever labour and tax they chose; a stored part price is the indicative
// retail bracket from Part prices and excludes labour, tax and shipping.
const (
	ConditionCostSavedReplacement = "saved_replacement_cost"
	ConditionCostSavedRepair      = "saved_repair_cost"
	ConditionCostSavedUpgrade     = "saved_upgrade_cost"
	ConditionCostManualPartPrice  = "manual_part_price"
	ConditionCostStoredPartPrice  = "stored_part_price"
)

// Reasons a cost line has no price.
const (
	ConditionUnpricedNoSavedCost   = "no_saved_cost"
	ConditionUnpricedNoPartNumber  = "no_part_number"
	ConditionUnpricedNoPartPrice   = "no_part_price"
	ConditionUnpricedOutdatedPrice = "outdated_part_price"
	ConditionUnpricedPricesOff     = "part_prices_off"
)

// ConditionCostLineV1 prices one piece of work. Kind is "device" for a whole
// replacement, "upgrade" for a saved all-in upgrade cost, or the part kind.
// A priced line has Source and both amounts; an unpriced line has Unpriced.
type ConditionCostLineV1 struct {
	ManualSetAt *time.Time `json:"manual_set_at,omitempty"`
	ComponentID string     `json:"component_id,omitempty"`
	Kind        string     `json:"kind"`
	Source      string     `json:"source,omitempty"`
	PartNumber  string     `json:"part_number,omitempty"`
	LowMinor    *int64     `json:"low_minor"`
	HighMinor   *int64     `json:"high_minor"`
	Unpriced    string     `json:"unpriced,omitempty"`
}

// ConditionCostV1 is one device's planned spend in minor units of the plan
// currency. Low and High sum the priced lines; Complete is false when any
// line is unpriced, so the amounts are then a known subtotal.
type ConditionCostV1 struct {
	LowMinor  int64                 `json:"low_minor"`
	HighMinor int64                 `json:"high_minor"`
	Complete  bool                  `json:"complete"`
	Lines     []ConditionCostLineV1 `json:"lines"`
}

// ConditionBudgetTotalV1 is the planned spend of one slice of the plan.
// Devices counts devices with at least one cost line in the slice.
type ConditionBudgetTotalV1 struct {
	Key           string `json:"key"`
	Devices       int    `json:"devices"`
	LowMinor      int64  `json:"low_minor"`
	HighMinor     int64  `json:"high_minor"`
	UnpricedLines int    `json:"unpriced_lines"`
}

// ConditionBudgetV1 totals the listed devices' costs. It covers work the plan
// recommends through its horizon; Unassessed devices have no condition
// evidence and are not budgeted. PartPrices is false when Part prices are
// off. OldestPriceCheck is the oldest stored part price used.
type ConditionBudgetV1 struct {
	Currency         string                   `json:"currency"`
	PartPrices       bool                     `json:"part_prices"`
	Total            ConditionBudgetTotalV1   `json:"total"`
	Unassessed       int                      `json:"unassessed"`
	OldestPriceCheck *time.Time               `json:"oldest_price_check"`
	ByPriority       []ConditionBudgetTotalV1 `json:"by_priority"`
	ByGroup          []ConditionBudgetTotalV1 `json:"by_group"`
	ByManufacturer   []ConditionBudgetTotalV1 `json:"by_manufacturer"`
	ByKind           []ConditionBudgetTotalV1 `json:"by_kind"`
}

// ConditionPlanV1 lists devices most urgent first. GroupID and Manufacturer
// echo the filters; Groups and Manufacturers list every value in the scanned
// fleet. Partial is true when the fleet was larger than one scan. Horizon is
// the UTC date wear is projected to; WearHistory is false when the controller
// has no daily wear store, so no projection was attempted.
type ConditionPlanV1 struct {
	SchemaVersion string    `json:"schema_version"`
	PolicyVersion string    `json:"policy_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	GroupID       string    `json:"group_id,omitempty"`
	Manufacturer  string    `json:"manufacturer,omitempty"`
	Horizon       string    `json:"horizon"`
	WearHistory   bool      `json:"wear_history"`
	Partial       bool      `json:"partial"`
	// InventoryUnreadable counts scanned devices whose stored inventory could
	// not be read: their group and vendor are unknown, so a filtered plan may
	// leave them out.
	InventoryUnreadable int                         `json:"inventory_unreadable"`
	Groups              []string                    `json:"groups"`
	Manufacturers       []string                    `json:"manufacturers"`
	Devices             []ConditionRecommendationV1 `json:"devices"`
	// Budget is set only when the plan was priced in a currency.
	Budget *ConditionBudgetV1 `json:"budget,omitempty"`
}

func (p ConditionPlanV1) Validate() error {
	if p.SchemaVersion != ConditionPlanV1Version || p.PolicyVersion != ConditionPolicyV1 || p.GeneratedAt.IsZero() ||
		p.Devices == nil || p.Groups == nil || p.Manufacturers == nil || p.InventoryUnreadable < 0 {
		return fmt.Errorf("invalid condition plan")
	}
	if _, err := time.Parse(time.DateOnly, p.Horizon); err != nil {
		return fmt.Errorf("invalid condition plan")
	}
	for _, d := range p.Devices {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("device %q: %w", d.DeviceID, err)
		}
		if (d.Cost == nil) != (p.Budget == nil) {
			return fmt.Errorf("device %q: cost and plan budget disagree", d.DeviceID)
		}
	}
	if b := p.Budget; b != nil {
		if !lifecycleCurrencyPattern.MatchString(b.Currency) || b.Unassessed < 0 || b.ByPriority == nil || b.ByGroup == nil ||
			b.ByManufacturer == nil || b.ByKind == nil {
			return fmt.Errorf("invalid condition plan budget")
		}
		for _, t := range slices.Concat([]ConditionBudgetTotalV1{b.Total}, b.ByPriority, b.ByGroup, b.ByManufacturer, b.ByKind) {
			if t.Devices < 0 || t.UnpricedLines < 0 || t.LowMinor < 0 || t.HighMinor < t.LowMinor {
				return fmt.Errorf("invalid condition plan budget total")
			}
		}
	}
	return nil
}

func (r ConditionRecommendationV1) Validate() error {
	if r.DeviceID == "" || r.Reasons == nil || r.Parts == nil || r.Projections == nil || r.Score < 0 || r.Score > 100 ||
		(r.AgeMonths == nil) != (r.AgeSource == "") || (r.AgeMonths != nil && *r.AgeMonths < 0) {
		return fmt.Errorf("invalid condition recommendation")
	}
	switch r.Action {
	case ConditionActionRetain, ConditionActionRepair, ConditionActionUpgrade, ConditionActionReplace:
		if r.ObservedAt == nil {
			return fmt.Errorf("action without observed condition")
		}
	case ConditionActionInsufficient:
		if len(r.Parts) != 0 {
			return fmt.Errorf("insufficient evidence with part actions")
		}
	default:
		return fmt.Errorf("unknown condition action")
	}
	switch r.Priority {
	case ConditionPriorityUrgent, ConditionPriorityPlanned, ConditionPriorityWatch, ConditionPriorityNone:
	default:
		return fmt.Errorf("unknown condition priority")
	}
	if cost := r.Cost; cost != nil {
		if err := cost.Validate(); err != nil {
			return err
		}
	}
	for _, part := range r.Parts {
		switch part.Action {
		case ConditionPartReplace, ConditionPartRepair, ConditionPartMonitor:
		default:
			return fmt.Errorf("unknown part action")
		}
		if part.ComponentID == "" || part.Signal == "" || part.Rule == "" {
			return fmt.Errorf("part action without its finding")
		}
	}
	return nil
}

func (c ConditionCostV1) Validate() error {
	if c.Lines == nil || c.LowMinor < 0 || c.HighMinor < c.LowMinor {
		return fmt.Errorf("invalid device cost")
	}
	var low, high int64
	complete := true
	for _, l := range c.Lines {
		priced := l.Source != "" && l.LowMinor != nil && l.HighMinor != nil && l.Unpriced == ""
		unpriced := l.Source == "" && l.LowMinor == nil && l.HighMinor == nil && l.Unpriced != ""
		if (l.Source == ConditionCostManualPartPrice) != (l.ManualSetAt != nil) || l.ManualSetAt != nil && (l.ManualSetAt.IsZero() || !priced || *l.LowMinor <= 0 || *l.LowMinor != *l.HighMinor) {
			return fmt.Errorf("manual price requires an edit date and a single positive amount")
		}
		if l.Kind == "" || priced == unpriced || (priced && (*l.LowMinor < 0 || *l.HighMinor < *l.LowMinor)) {
			return fmt.Errorf("invalid device cost line")
		}
		if priced {
			low, high = low+*l.LowMinor, high+*l.HighMinor
		}
		complete = complete && priced
	}
	if low != c.LowMinor || high != c.HighMinor || complete != c.Complete {
		return fmt.Errorf("device cost does not match its lines")
	}
	return nil
}
