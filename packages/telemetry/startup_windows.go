package telemetry

import (
	"context"
	"time"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

// LatestStartup reads local event metadata. Duration and previous shutdown
// status can each be unavailable independently of the kernel start.
func LatestStartup(ctx context.Context) *contracts.StartupV1 {
	starts, err := queryEvents(ctx, "System", "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]", 1, false, true)
	if err != nil || len(starts) == 0 || starts[0].Malformed || starts[0].TimeCreated.IsZero() {
		return nil
	}
	started := starts[0].TimeCreated.UTC()
	observation := &contracts.StartupV1{SchemaVersion: contracts.StartupV1Version, StartedAt: started, Restart: "unknown"}
	power, err := queryEvents(ctx, "System", "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41]]", 1, false, true)
	if err == nil && len(power) > 0 && !power[0].Malformed && !power[0].TimeCreated.Before(started) && power[0].TimeCreated.Sub(started) <= 2*time.Minute {
		observation.Restart = "unclean"
	}
	_, _ = readEvents(ctx, "Microsoft-Windows-Diagnostics-Performance/Operational", "*[System[EventID=100]]", 1, false, true, func(handle windows.Handle) {
		const evtRenderEventXML = 1
		buf := make([]uint16, maxEventRenderBytes/2)
		var used, count uint32
		ok, _, _ := procEvtRender.Call(0, uintptr(handle), evtRenderEventXML, maxEventRenderBytes, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 && used <= maxEventRenderBytes && used%2 == 0 {
			observation.DurationMS = bootDurationMS(windows.UTF16ToString(buf[:used/2]), started)
		}
	})
	return observation
}
