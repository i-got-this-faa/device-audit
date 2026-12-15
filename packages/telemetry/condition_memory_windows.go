//go:build windows

package telemetry

import (
	"context"
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// eventCountBatch is how many record handles one EvtNext call may return
// while counting. The handles are closed unread.
const eventCountBatch = 64

// probeMemoryErrors counts WHEA-Logger corrected (47) and fatal (46) memory
// error records in the System log over MemoryErrorWindowHours. It never
// fails as a whole: each count carries its own classified error.
func probeMemoryErrors(parent context.Context) MemoryErrorProbe {
	ctx, cancel := memoryQueryContext(parent)
	defer cancel()
	p := MemoryErrorProbe{WindowHours: MemoryErrorWindowHours}
	p.Corrected.Count, p.Corrected.Err = countEvents(ctx, LogSystem,
		MemoryErrorQuery(WHEACorrectedMemoryErrorEvent, MemoryErrorWindowHours), MaxMemoryErrorEvents)
	p.Uncorrected.Count, p.Uncorrected.Err = countEvents(ctx, LogSystem,
		MemoryErrorQuery(WHEAFatalMemoryErrorEvent, MemoryErrorWindowHours), MaxMemoryErrorEvents)
	return p
}

// countEvents counts the records a channel query matches, up to limit,
// without rendering them. Access denied is permission_denied and an absent
// channel sensor_unavailable, as in the error evidence reader. Each EvtNext
// waits at most until ctx's deadline. The goroutine stays on one OS thread
// until every handle is closed, as the query handle requires.
func countEvents(ctx context.Context, log, query string, limit uint64) (uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := wevtapi.Load(); err != nil {
		return 0, sensorErr(ErrSensorUnavailable, "wevtapi_absent")
	}
	path, err := windows.UTF16PtrFromString(log)
	if err != nil {
		return 0, sensorErr(err, "event_log_name_invalid")
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return 0, sensorErr(err, "event_query_invalid")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	results, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|evtQueryForwardDirection)
	if results == 0 {
		return 0, eventLogError(callErr, "event_query_failed")
	}
	defer evtClose(windows.Handle(results))
	var count uint64
	for count < limit {
		wait, err := waitMilliseconds(ctx, evtNextTimeoutMS)
		if err != nil {
			return 0, err
		}
		var handles [eventCountBatch]windows.Handle
		want := min(uint64(eventCountBatch), limit-count)
		var returned uint32
		r, _, callErr := procEvtNext.Call(results, uintptr(want), uintptr(unsafe.Pointer(&handles[0])), uintptr(wait), 0, uintptr(unsafe.Pointer(&returned)))
		if r == 0 {
			if errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			return 0, eventLogError(callErr, "event_next_failed")
		}
		returned = min(returned, uint32(want))
		for _, h := range handles[:returned] {
			evtClose(h)
		}
		count += uint64(returned)
	}
	return count, nil
}
