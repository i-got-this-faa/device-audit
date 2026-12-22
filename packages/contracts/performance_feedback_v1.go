package contracts

import (
	"errors"
	"regexp"
	"slices"
	"time"
)

const (
	PerformanceFeedbackAsksV1Version   = "device-audit.performance-feedback-asks.v1"
	PerformanceFeedbackAnswerV1Version = "device-audit.performance-feedback-answer.v1"
	MaxFeedbackAsks                    = 20
	MaxFeedbackTimes                   = 6
	// A prompt set for a time of day may appear for this long after it. A
	// desktop checks every five minutes, and a user may log on a little late.
	feedbackTimeWindow = time.Hour
	// Without set times, a recurring ask waits for ordinary working hours.
	feedbackDayStart, feedbackDayEnd = 8, 20
)

var (
	ErrInvalidPerformanceFeedback = errors.New("invalid performance feedback")
	feedbackIDPattern             = regexp.MustCompile(`^[a-f0-9]{32}$`)
	feedbackTimePattern           = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// FeedbackIssues are the only reasons a user can add to a rating. There is no
// free text, so an answer cannot carry personal or confidential words.
var FeedbackIssues = []string{"slow_start", "slow_apps", "freezes", "heat_or_noise", "network"}

// PerformanceFeedbackAskV1 is one open question for a device. The endpoint
// decides when to show it, because only the endpoint knows its local time.
type PerformanceFeedbackAskV1 struct {
	ScheduleID string    `json:"schedule_id"`
	Round      int       `json:"round"`
	ClosesAt   time.Time `json:"closes_at"`
	// Times are endpoint-local "HH:MM" values. Empty means any working hour.
	Times []string `json:"times"`
	// Now is set when an administrator asked for the prompt directly.
	Now bool `json:"now"`
}

type PerformanceFeedbackAsksV1 struct {
	SchemaVersion string                     `json:"schema_version"`
	Asks          []PerformanceFeedbackAskV1 `json:"asks"`
}

// PerformanceFeedbackAnswerV1 names no user. The controller takes the device
// from the mesh peer and the time from its own clock.
type PerformanceFeedbackAnswerV1 struct {
	SchemaVersion string `json:"schema_version"`
	ScheduleID    string `json:"schedule_id"`
	Round         int    `json:"round"`
	AnswerID      string `json:"answer_id"`
	Rating        int    `json:"rating"`
	Issue         string `json:"issue,omitempty"`
}

// ValidFeedbackTimes accepts up to six distinct "HH:MM" values.
func ValidFeedbackTimes(times []string) bool {
	if len(times) > MaxFeedbackTimes {
		return false
	}
	for i, t := range times {
		if !feedbackTimePattern.MatchString(t) || slices.Contains(times[:i], t) {
			return false
		}
	}
	return true
}

func (a PerformanceFeedbackAskV1) valid() bool {
	return feedbackIDPattern.MatchString(a.ScheduleID) && a.Round >= 0 && !a.ClosesAt.IsZero() && a.Times != nil && ValidFeedbackTimes(a.Times)
}

// DueAt reports whether the prompt may appear at now, read in now's location.
func (a PerformanceFeedbackAskV1) DueAt(now time.Time) bool {
	if !now.Before(a.ClosesAt) {
		return false
	}
	if a.Now {
		return true
	}
	if len(a.Times) == 0 {
		return now.Hour() >= feedbackDayStart && now.Hour() < feedbackDayEnd
	}
	minute := now.Hour()*60 + now.Minute()
	for _, value := range a.Times {
		at, err := time.Parse("15:04", value)
		if err != nil {
			continue
		}
		// The window of a late time continues past midnight.
		since := (minute - at.Hour()*60 - at.Minute() + 24*60) % (24 * 60)
		if since < int(feedbackTimeWindow/time.Minute) {
			return true
		}
	}
	return false
}

func (l PerformanceFeedbackAsksV1) Validate() error {
	if l.SchemaVersion != PerformanceFeedbackAsksV1Version || l.Asks == nil || len(l.Asks) > MaxFeedbackAsks {
		return ErrInvalidPerformanceFeedback
	}
	for _, a := range l.Asks {
		if !a.valid() {
			return ErrInvalidPerformanceFeedback
		}
	}
	return nil
}

func (a PerformanceFeedbackAnswerV1) Validate() error {
	if a.SchemaVersion != PerformanceFeedbackAnswerV1Version || !feedbackIDPattern.MatchString(a.ScheduleID) || a.Round < 0 ||
		!feedbackIDPattern.MatchString(a.AnswerID) || a.Rating < 1 || a.Rating > 5 ||
		(a.Issue != "" && !slices.Contains(FeedbackIssues, a.Issue)) {
		return ErrInvalidPerformanceFeedback
	}
	return nil
}
