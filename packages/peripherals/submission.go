package peripherals

import (
	"errors"
	"regexp"
	"time"
)

// SubmissionVersion is v1: three conditions only. SubmissionV2Version adds the
// optional per-peripheral time a reported problem was first noticed. A helper
// sends v1 when no time was given so older brokers keep accepting it.
const (
	SubmissionVersion   = "device-audit.peripheral-survey-submission.v1"
	SubmissionV2Version = "device-audit.peripheral-survey-submission.v2"
)

var (
	ErrInvalidSubmission = errors.New("invalid peripheral survey submission")
	surveyIDPattern      = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

// Observed is a coarse, user-chosen bucket for when a problem was first
// noticed. It avoids clock skew and free text. Empty means not answered.
type Observed string

const (
	ObservedToday    Observed = "today"
	ObservedPastWeek Observed = "past_week"
	ObservedLonger   Observed = "longer"
)

func validObserved(o Observed) bool {
	switch o {
	case ObservedToday, ObservedPastWeek, ObservedLonger:
		return true
	}
	return false
}

// Problem reports whether a condition is a self-reported fault that may carry
// an observed time and an administrator review.
func Problem(c Condition) bool { return c == Intermittent || c == NotWorking }

// Assignment contains no user name or device secret. Only admitted eligible
// endpoints may receive it. QuietFrom/QuietUntil are local hours [from, until)
// in which the user-session helper must not prompt; nil keeps the endpoint's
// local default and equal values disable quiet hours. DeferHours is how long
// "Ask later" suppresses the prompt; zero keeps the helper default.
type Assignment struct {
	SurveyID   string    `json:"survey_id"`
	OpensAt    time.Time `json:"opens_at"`
	ClosesAt   time.Time `json:"closes_at"`
	QuietFrom  *int      `json:"quiet_from,omitempty"`
	QuietUntil *int      `json:"quiet_until,omitempty"`
	DeferHours int       `json:"defer_hours,omitempty"`
}

// Valid checks an assignment received from the controller before the broker
// passes it to a user-session helper.
func (a Assignment) Valid() bool {
	hour := func(h *int) bool { return h == nil || (*h >= 0 && *h <= 23) }
	return surveyIDPattern.MatchString(a.SurveyID) && a.ClosesAt.After(a.OpensAt) &&
		(a.QuietFrom == nil) == (a.QuietUntil == nil) && hour(a.QuietFrom) && hour(a.QuietUntil) &&
		a.DeferHours >= 0 && a.DeferHours <= 72
}

// Submission omits the device ID. The controller obtains the identity from
// the authenticated connection and chooses the receive time.
type Submission struct {
	SchemaVersion    string    `json:"schema_version"`
	SurveyID         string    `json:"survey_id"`
	ResponseID       string    `json:"response_id"`
	Monitor          Condition `json:"monitor"`
	Keyboard         Condition `json:"keyboard"`
	Mouse            Condition `json:"mouse"`
	MonitorObserved  Observed  `json:"monitor_observed,omitempty"`
	KeyboardObserved Observed  `json:"keyboard_observed,omitempty"`
	MouseObserved    Observed  `json:"mouse_observed,omitempty"`
}

func (s Submission) Validate() error {
	if !surveyIDPattern.MatchString(s.SurveyID) || !surveyIDPattern.MatchString(s.ResponseID) ||
		!valid(s.Monitor) || !valid(s.Keyboard) || !valid(s.Mouse) {
		return ErrInvalidSubmission
	}
	pairs := [...]struct {
		c Condition
		o Observed
	}{{s.Monitor, s.MonitorObserved}, {s.Keyboard, s.KeyboardObserved}, {s.Mouse, s.MouseObserved}}
	switch s.SchemaVersion {
	case SubmissionVersion:
		for _, p := range pairs {
			if p.o != "" {
				return ErrInvalidSubmission
			}
		}
	case SubmissionV2Version:
		for _, p := range pairs {
			// A time is meaningful only for a reported problem.
			if p.o != "" && (!validObserved(p.o) || !Problem(p.c)) {
				return ErrInvalidSubmission
			}
		}
	default:
		return ErrInvalidSubmission
	}
	return nil
}

// SameAnswer reports whether a retry carries the stored answer. The schema
// version is not compared: a v1 answer and an equivalent v2 answer without
// times are the same response.
func (s Submission) SameAnswer(o Submission) bool {
	return s.SurveyID == o.SurveyID && s.ResponseID == o.ResponseID &&
		s.Monitor == o.Monitor && s.Keyboard == o.Keyboard && s.Mouse == o.Mouse &&
		s.MonitorObserved == o.MonitorObserved && s.KeyboardObserved == o.KeyboardObserved && s.MouseObserved == o.MouseObserved
}

// Campaign is the administrative summary for one survey; it exposes
// aggregate condition and participation, never individual responses.
type Campaign struct {
	Assignment
	CooldownDays int        `json:"cooldown_days"`
	Trend        CycleTrend `json:"trend"`
}

var ErrIneligibleDevice = errors.New("survey cohort contains an unavailable device")
