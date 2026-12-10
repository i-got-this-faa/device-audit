package peripherals

import (
	"errors"
	"regexp"
	"time"
)

const SubmissionVersion = "device-audit.peripheral-survey-submission.v1"

var (
	ErrInvalidSubmission = errors.New("invalid peripheral survey submission")
	surveyIDPattern      = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

// Assignment contains no user name or device secret. Only admitted eligible
// endpoints may receive it.
type Assignment struct {
	SurveyID string    `json:"survey_id"`
	OpensAt  time.Time `json:"opens_at"`
	ClosesAt time.Time `json:"closes_at"`
}

// Submission omits the device ID. The controller obtains the identity from
// the authenticated connection and chooses the receive time.
type Submission struct {
	SchemaVersion string    `json:"schema_version"`
	SurveyID      string    `json:"survey_id"`
	ResponseID    string    `json:"response_id"`
	Monitor       Condition `json:"monitor"`
	Keyboard      Condition `json:"keyboard"`
	Mouse         Condition `json:"mouse"`
}

func (s Submission) Validate() error {
	if s.SchemaVersion != SubmissionVersion || !surveyIDPattern.MatchString(s.SurveyID) || !surveyIDPattern.MatchString(s.ResponseID) ||
		!valid(s.Monitor) || !valid(s.Keyboard) || !valid(s.Mouse) {
		return ErrInvalidSubmission
	}
	return nil
}

// Campaign is the administrative summary for one survey; it exposes
// aggregate condition and participation, never individual responses.
type Campaign struct {
	Assignment
	Trend CycleTrend `json:"trend"`
}

var ErrIneligibleDevice = errors.New("survey cohort contains an unavailable device")
