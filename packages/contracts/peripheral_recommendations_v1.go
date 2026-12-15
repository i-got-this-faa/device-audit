package contracts

import (
	"fmt"
	"regexp"
	"time"
)

// #379: administrator review of self-reported peripheral faults and the
// per-device peripheral repair/replacement view. See
// peripheral-recommendations-v1.md. Self-reports are never sensor evidence.
const (
	PeripheralReviewV1Version          = "device-audit.peripheral-review.v1"
	PeripheralRecommendationsV1Version = "device-audit.peripheral-recommendations.v1"
)

// Peripherals covered by the survey, in display order.
var PeripheralNamesV1 = [...]string{"monitor", "keyboard", "mouse"}

// Review decisions.
const (
	PeripheralDecisionRepair       = "repair"
	PeripheralDecisionReplace      = "replace"
	PeripheralDecisionNoFaultFound = "no_fault_found"
)

// Recommendation statuses. Only repair and replace are actionable, and both
// require an administrator review. Unknown never means healthy.
const (
	PeripheralStatusRepair          = "repair"
	PeripheralStatusReplace         = "replace"
	PeripheralStatusNoFaultFound    = "no_fault_found"
	PeripheralStatusReviewRequired  = "review_required"
	PeripheralStatusReportedWorking = "reported_working"
	PeripheralStatusReportedAbsent  = "reported_not_present"
	PeripheralStatusUnknown         = "unknown"
)

// Basis names the evidence a status rests on.
const (
	PeripheralBasisReview     = "administrator_review"
	PeripheralBasisSelfReport = "self_report"
	PeripheralBasisNoReport   = "no_report"
)

var peripheralIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// PeripheralReviewV1 is the console request body. The reviewer identity comes
// from the authenticated session, not the body.
type PeripheralReviewV1 struct {
	SchemaVersion string `json:"schema_version"`
	DeviceID      string `json:"device_id"`
	SurveyID      string `json:"survey_id"`
	Peripheral    string `json:"peripheral"`
	Decision      string `json:"decision"`
}

func (r PeripheralReviewV1) Validate() error {
	if r.SchemaVersion != PeripheralReviewV1Version {
		return fmt.Errorf("unsupported peripheral review schema")
	}
	if r.DeviceID == "" || len(r.DeviceID) > 128 || !peripheralIDPattern.MatchString(r.SurveyID) || !ValidPeripheralNameV1(r.Peripheral) {
		return fmt.Errorf("invalid peripheral review target")
	}
	switch r.Decision {
	case PeripheralDecisionRepair, PeripheralDecisionReplace, PeripheralDecisionNoFaultFound:
		return nil
	}
	return fmt.Errorf("invalid peripheral review decision")
}

func ValidPeripheralNameV1(name string) bool {
	for _, n := range PeripheralNamesV1 {
		if n == name {
			return true
		}
	}
	return false
}

// PeripheralRecommendationV1 describes one peripheral from the device's latest
// accepted survey response and any review of that response. Times are UTC.
type PeripheralRecommendationV1 struct {
	Peripheral        string     `json:"peripheral"`
	Status            string     `json:"status"`
	Basis             string     `json:"basis"`
	SurveyID          string     `json:"survey_id,omitempty"`
	ReportedCondition string     `json:"reported_condition,omitempty"`
	Observed          string     `json:"observed,omitempty"`
	ReportedAt        *time.Time `json:"reported_at"`
	ReviewedAt        *time.Time `json:"reviewed_at"`
}

// PeripheralRecommendationsV1 always lists every surveyed peripheral.
type PeripheralRecommendationsV1 struct {
	SchemaVersion string                       `json:"schema_version"`
	DeviceID      string                       `json:"device_id"`
	Peripherals   []PeripheralRecommendationV1 `json:"peripherals"`
}

func (p PeripheralRecommendationsV1) Validate() error {
	if p.SchemaVersion != PeripheralRecommendationsV1Version || p.DeviceID == "" || len(p.Peripherals) != len(PeripheralNamesV1) {
		return fmt.Errorf("invalid peripheral recommendations")
	}
	for i, r := range p.Peripherals {
		if r.Peripheral != PeripheralNamesV1[i] {
			return fmt.Errorf("peripheral recommendations out of order")
		}
		reviewed := r.Status == PeripheralStatusRepair || r.Status == PeripheralStatusReplace || r.Status == PeripheralStatusNoFaultFound
		switch r.Status {
		case PeripheralStatusRepair, PeripheralStatusReplace, PeripheralStatusNoFaultFound, PeripheralStatusReviewRequired,
			PeripheralStatusReportedWorking, PeripheralStatusReportedAbsent, PeripheralStatusUnknown:
		default:
			return fmt.Errorf("unknown peripheral status")
		}
		switch {
		case reviewed && (r.Basis != PeripheralBasisReview || r.ReviewedAt == nil || r.ReportedAt == nil):
			return fmt.Errorf("reviewed status without review")
		case !reviewed && r.ReviewedAt != nil:
			return fmt.Errorf("review time on unreviewed status")
		case r.Basis == PeripheralBasisNoReport && (r.Status != PeripheralStatusUnknown || r.ReportedAt != nil):
			return fmt.Errorf("unreported peripheral must be unknown")
		}
	}
	return nil
}
