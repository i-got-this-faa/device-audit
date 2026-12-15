package peripherals

import (
	"errors"
	"time"
)

// ErrInvalidSchedule reports administrator campaign settings outside bounds.
var ErrInvalidSchedule = errors.New("invalid peripheral survey schedule")

// Schedule is an administrator's request for a fixed device cohort. One
// request creates Cycles non-overlapping windows of Days each, starting every
// IntervalDays. Each cycle is a separate survey with its own response.
type Schedule struct {
	DeviceIDs    []string
	Days         int
	Cycles       int
	IntervalDays int
	// QuietFrom/QuietUntil are endpoint-local hours; nil keeps the helper's
	// local default (20:00-08:00). Equal values disable quiet hours.
	QuietFrom, QuietUntil *int
	// DeferHours is how long "Ask later" or an unanswered prompt suppresses
	// the survey on that user account.
	DeferHours int
	// CooldownDays hides a cycle from a device that answered any survey in
	// the preceding CooldownDays, so overlapping campaigns do not re-ask.
	CooldownDays int
}

const (
	DefaultDeferHours = 12
	MaxCycles         = 12
	MaxCohort         = 100
)

// Normalize fills defaults and validates bounds. It does not check
// enrollment; storage must snapshot only active enrolled devices.
func (s Schedule) Normalize() (Schedule, error) {
	if s.Cycles == 0 {
		s.Cycles = 1
	}
	if s.IntervalDays == 0 {
		s.IntervalDays = s.Days
	}
	if s.DeferHours == 0 {
		s.DeferHours = DefaultDeferHours
	}
	hour := func(h *int) bool { return h == nil || (*h >= 0 && *h <= 23) }
	if len(s.DeviceIDs) < 1 || len(s.DeviceIDs) > MaxCohort || s.Days < 1 || s.Days > 30 ||
		s.Cycles < 1 || s.Cycles > MaxCycles || s.IntervalDays < s.Days || s.IntervalDays > 90 ||
		(s.QuietFrom == nil) != (s.QuietUntil == nil) || !hour(s.QuietFrom) || !hour(s.QuietUntil) ||
		s.DeferHours < 1 || s.DeferHours > 72 || s.CooldownDays < 0 || s.CooldownDays > 90 {
		return Schedule{}, ErrInvalidSchedule
	}
	seen := make(map[string]bool, len(s.DeviceIDs))
	for _, id := range s.DeviceIDs {
		if id == "" || seen[id] {
			return Schedule{}, ErrInvalidSchedule
		}
		seen[id] = true
	}
	return s, nil
}

// Windows returns the open/close times of each cycle starting at start.
func (s Schedule) Windows(start time.Time) [][2]time.Time {
	out := make([][2]time.Time, 0, s.Cycles)
	for i := 0; i < s.Cycles; i++ {
		opens := start.Add(time.Duration(i*s.IntervalDays) * 24 * time.Hour)
		out = append(out, [2]time.Time{opens, opens.Add(time.Duration(s.Days) * 24 * time.Hour)})
	}
	return out
}
