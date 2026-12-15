package telemetry

import (
	"context"
	"fmt"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// OS-reported memory errors (condition.v1 memory). On Windows the source is
// the System log: WHEA-Logger event 47 is a corrected memory error and event
// 46 a fatal (uncorrected) memory error. The reader only counts matching
// records; it never renders or keeps their content.

const (
	// MemoryErrorWindowHours is the trailing window the errors are counted over.
	MemoryErrorWindowHours = 30 * 24
	// MaxMemoryErrorEvents bounds one count. A count at the cap is a lower
	// bound, as is any count from a log that rolled over inside the window.
	MaxMemoryErrorEvents = 100000
	// WHEALoggerProvider is the publisher of the memory error events.
	WHEALoggerProvider = "Microsoft-Windows-WHEA-Logger"
	// WHEA-Logger memory error event IDs.
	WHEACorrectedMemoryErrorEvent = 47
	WHEAFatalMemoryErrorEvent     = 46
)

// MemoryErrorQuery is the System-channel XPath that selects WHEA-Logger
// records with eventID created in the windowHours before the query runs.
func MemoryErrorQuery(eventID uint16, windowHours int) string {
	return fmt.Sprintf("*[System[Provider[@Name='%s'] and (EventID=%d) and TimeCreated[timediff(@SystemTime) <= %d]]]",
		WHEALoggerProvider, eventID, int64(windowHours)*3600*1000)
}

// MemoryErrorCount is one counted event ID. Err is the classified failure of
// its query; Count is meaningful only when Err is nil.
type MemoryErrorCount struct {
	Count uint64
	Err   error
}

// MemoryErrorProbe is what the platform reader counted over WindowHours.
type MemoryErrorProbe struct {
	WindowHours int
	Corrected   MemoryErrorCount
	Uncorrected MemoryErrorCount
}

// MemoryCondition converts the counts into condition.v1 memory. A failed
// query is a null counter with its classified reason, never a zero.
func MemoryCondition(p MemoryErrorProbe) *contracts.MemoryConditionV1 {
	count := func(c MemoryErrorCount) *contracts.MetricV2 {
		if c.Err != nil {
			return nullMetric(unitCount, conditionReason(c.Err))
		}
		return boundedMetric(float64(c.Count), unitCount, 0, 1e9)
	}
	return &contracts.MemoryConditionV1{
		WindowHours:       p.WindowHours,
		CorrectedErrors:   count(p.Corrected),
		UncorrectedErrors: count(p.Uncorrected),
	}
}

// memoryQueryReserve is the part of the condition read deadline kept back
// from the memory error queries, so a slow event log scan cannot make the
// whole condition read, battery and storage included, time out.
const memoryQueryReserve = 500 * time.Millisecond

// memoryQueryContext derives the memory query context from the condition
// read context: its deadline is memoryQueryReserve before the parent's.
func memoryQueryContext(parent context.Context) (context.Context, context.CancelFunc) {
	if d, ok := parent.Deadline(); ok {
		return context.WithDeadline(parent, d.Add(-memoryQueryReserve))
	}
	return context.WithCancel(parent)
}

// waitMilliseconds is how long one blocking event-log call may wait: the time
// left before ctx's deadline, rounded up, or fallback without a deadline. A
// passed deadline is the context error, so the call is never made.
func waitMilliseconds(ctx context.Context, fallback uint32) (uint32, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	d, ok := ctx.Deadline()
	if !ok {
		return fallback, nil
	}
	left := time.Until(d)
	if left <= 0 {
		return 0, context.DeadlineExceeded
	}
	return uint32((min(left, MaxSensorDeadline) + time.Millisecond - 1) / time.Millisecond), nil
}
