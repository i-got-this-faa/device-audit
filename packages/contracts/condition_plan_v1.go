package contracts

import (
	"fmt"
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

// Part actions. Monitor is not a work order; it marks a part to watch.
const (
	ConditionPartReplace = "replace"
	ConditionPartRepair  = "repair"
	ConditionPartMonitor = "monitor"
)

// Priorities, most urgent first. Urgent means a part already crossed a
// critical threshold.
const (
	ConditionPriorityUrgent = "urgent"
	ConditionPriorityWatch  = "watch"
	ConditionPriorityNone   = "none"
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
)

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
}

// ConditionPlanV1 lists devices most urgent first. GroupID and Manufacturer
// echo the filters; Groups and Manufacturers list every value in the scanned
// fleet. Partial is true when the fleet was larger than one scan.
type ConditionPlanV1 struct {
	SchemaVersion string                      `json:"schema_version"`
	PolicyVersion string                      `json:"policy_version"`
	GeneratedAt   time.Time                   `json:"generated_at"`
	GroupID       string                      `json:"group_id,omitempty"`
	Manufacturer  string                      `json:"manufacturer,omitempty"`
	Partial       bool                        `json:"partial"`
	Groups        []string                    `json:"groups"`
	Manufacturers []string                    `json:"manufacturers"`
	Devices       []ConditionRecommendationV1 `json:"devices"`
}

func (p ConditionPlanV1) Validate() error {
	if p.SchemaVersion != ConditionPlanV1Version || p.PolicyVersion != ConditionPolicyV1 || p.GeneratedAt.IsZero() ||
		p.Devices == nil || p.Groups == nil || p.Manufacturers == nil {
		return fmt.Errorf("invalid condition plan")
	}
	for _, d := range p.Devices {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("device %q: %w", d.DeviceID, err)
		}
	}
	return nil
}

func (r ConditionRecommendationV1) Validate() error {
	if r.DeviceID == "" || r.Reasons == nil || r.Parts == nil || r.Score < 0 || r.Score > 100 ||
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
	case ConditionPriorityUrgent, ConditionPriorityWatch, ConditionPriorityNone:
	default:
		return fmt.Errorf("unknown condition priority")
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
