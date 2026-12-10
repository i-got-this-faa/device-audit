// Package peripherals analyzes structured, self-reported hardware condition.
// These observations are not sensor measurements or diagnostic evidence.
package peripherals

import (
	"fmt"
	"time"
)

type Condition string

const (
	Working      Condition = "working"
	Intermittent Condition = "intermittent"
	NotWorking   Condition = "not_working"
	NotPresent   Condition = "not_present"
	NotSure      Condition = "not_sure"
)

// Response contains no user identity or free text. The enrollment-bound
// controller must supply DeviceID and ReceivedAt; it must not trust those
// fields from an endpoint. The response ID should be generated once by the
// user-session prompt and reused on retries.
type Response struct {
	SurveyID, ResponseID, DeviceID string
	ReceivedAt                     time.Time
	Monitor, Keyboard, Mouse       Condition
}

type Cycle struct {
	SurveyID      string
	OpensAt, AsOf time.Time
	// EligibleDeviceIDs is the fixed cohort for this cycle, not the set that
	// responded. Pass only devices eligible to display the user-session prompt.
	EligibleDeviceIDs []string
}

type Breakdown struct {
	Working, Intermittent, NotWorking, NotPresent, NotSure int
}

type CycleTrend struct {
	SurveyID                                          string
	AsOf                                              time.Time
	EligibleDevices, RespondedDevices, Nonrespondents int
	ResponseRatePercent                               *float64
	Monitor, Keyboard, Mouse                          Breakdown
}

// SummarizeCycle returns one snapshot per cycle. Use a series of cycle
// snapshots to build trends. Only the latest accepted response per device
// counts; retries are idempotent, and answers from previous cycles do not
// imply that any peripheral is still healthy.
func SummarizeCycle(cycle Cycle, responses []Response) (CycleTrend, error) {
	if cycle.SurveyID == "" || cycle.OpensAt.IsZero() || cycle.AsOf.Before(cycle.OpensAt) {
		return CycleTrend{}, fmt.Errorf("invalid survey cycle")
	}
	eligible := make(map[string]bool, len(cycle.EligibleDeviceIDs))
	for _, id := range cycle.EligibleDeviceIDs {
		if id == "" || eligible[id] {
			return CycleTrend{}, fmt.Errorf("missing or duplicate survey cohort device")
		}
		eligible[id] = true
	}
	latest := make(map[string]Response, len(eligible))
	seen := make(map[string]Response)
	for _, r := range responses {
		if r.SurveyID != cycle.SurveyID || r.ReceivedAt.After(cycle.AsOf) {
			continue
		}
		if r.ResponseID == "" || r.ReceivedAt.IsZero() || r.ReceivedAt.Before(cycle.OpensAt) || !eligible[r.DeviceID] ||
			!valid(r.Monitor) || !valid(r.Keyboard) || !valid(r.Mouse) {
			return CycleTrend{}, fmt.Errorf("invalid survey response for this cycle")
		}
		if prior, ok := seen[r.ResponseID]; ok {
			// An idempotent retry can have a different receive time if a
			// storage adapter returned multiple rows; use the earliest time
			// at which this answer was accepted.
			if r.DeviceID != prior.DeviceID || r.Monitor != prior.Monitor ||
				r.Keyboard != prior.Keyboard || r.Mouse != prior.Mouse {
				return CycleTrend{}, fmt.Errorf("conflicting retried survey response")
			}
			if !r.ReceivedAt.Before(prior.ReceivedAt) {
				continue
			}
		}
		seen[r.ResponseID] = r
	}
	for _, r := range seen {
		p, ok := latest[r.DeviceID]
		if !ok || r.ReceivedAt.After(p.ReceivedAt) || (r.ReceivedAt.Equal(p.ReceivedAt) && r.ResponseID > p.ResponseID) {
			latest[r.DeviceID] = r
		}
	}

	out := CycleTrend{
		SurveyID: cycle.SurveyID, AsOf: cycle.AsOf, EligibleDevices: len(eligible),
		RespondedDevices: len(latest), Nonrespondents: len(eligible) - len(latest),
	}
	if len(eligible) > 0 {
		pct := float64(len(latest)) * 100 / float64(len(eligible))
		out.ResponseRatePercent = &pct
	}
	for _, r := range latest {
		count(&out.Monitor, r.Monitor)
		count(&out.Keyboard, r.Keyboard)
		count(&out.Mouse, r.Mouse)
	}
	return out, nil
}

func valid(c Condition) bool {
	switch c {
	case Working, Intermittent, NotWorking, NotPresent, NotSure:
		return true
	}
	return false
}

func count(b *Breakdown, c Condition) {
	switch c {
	case Working:
		b.Working++
	case Intermittent:
		b.Intermittent++
	case NotWorking:
		b.NotWorking++
	case NotPresent:
		b.NotPresent++
	case NotSure:
		b.NotSure++
	}
}
