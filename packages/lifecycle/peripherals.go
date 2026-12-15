package lifecycle

import (
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

// PeripheralReport is a device's latest accepted survey answer. The answer's
// device identity comes from enrollment and is not part of the submission.
type PeripheralReport struct {
	ReceivedAt time.Time
	Answer     peripherals.Submission
}

// PeripheralReview is an administrator decision about one peripheral in one
// survey response.
type PeripheralReview struct {
	SurveyID, Peripheral, Decision string
	ReviewedAt                     time.Time
}

// RecommendPeripherals combines the latest self-report with reviews of that
// same survey response. A review of an older response is superseded by a newer
// report. Without a report every peripheral is unknown, never healthy; a
// reported problem needs a review before it becomes repair or replace.
func RecommendPeripherals(deviceID string, latest *PeripheralReport, reviews []PeripheralReview) contracts.PeripheralRecommendationsV1 {
	out := contracts.PeripheralRecommendationsV1{SchemaVersion: contracts.PeripheralRecommendationsV1Version, DeviceID: deviceID}
	for _, name := range contracts.PeripheralNamesV1 {
		r := contracts.PeripheralRecommendationV1{Peripheral: name, Status: contracts.PeripheralStatusUnknown, Basis: contracts.PeripheralBasisNoReport}
		if latest != nil {
			at := latest.ReceivedAt.UTC()
			cond, observed := answerFor(latest.Answer, name)
			r.Basis, r.SurveyID, r.ReportedCondition, r.Observed, r.ReportedAt =
				contracts.PeripheralBasisSelfReport, latest.Answer.SurveyID, string(cond), string(observed), &at
			switch {
			case peripherals.Problem(cond):
				r.Status = contracts.PeripheralStatusReviewRequired
				if review, ok := reviewFor(reviews, latest.Answer.SurveyID, name); ok {
					reviewed := review.ReviewedAt.UTC()
					r.Basis, r.ReviewedAt = contracts.PeripheralBasisReview, &reviewed
					r.Status = map[string]string{
						contracts.PeripheralDecisionRepair:       contracts.PeripheralStatusRepair,
						contracts.PeripheralDecisionReplace:      contracts.PeripheralStatusReplace,
						contracts.PeripheralDecisionNoFaultFound: contracts.PeripheralStatusNoFaultFound,
					}[review.Decision]
				}
			case cond == peripherals.Working:
				r.Status = contracts.PeripheralStatusReportedWorking
			case cond == peripherals.NotPresent:
				r.Status = contracts.PeripheralStatusReportedAbsent
			}
		}
		out.Peripherals = append(out.Peripherals, r)
	}
	return out
}

func answerFor(s peripherals.Submission, name string) (peripherals.Condition, peripherals.Observed) {
	switch name {
	case "monitor":
		return s.Monitor, s.MonitorObserved
	case "keyboard":
		return s.Keyboard, s.KeyboardObserved
	default:
		return s.Mouse, s.MouseObserved
	}
}

func reviewFor(reviews []PeripheralReview, surveyID, name string) (PeripheralReview, bool) {
	for _, r := range reviews {
		if r.SurveyID == surveyID && r.Peripheral == name && (r.Decision == contracts.PeripheralDecisionRepair ||
			r.Decision == contracts.PeripheralDecisionReplace || r.Decision == contracts.PeripheralDecisionNoFaultFound) {
			return r, true
		}
	}
	return PeripheralReview{}, false
}
