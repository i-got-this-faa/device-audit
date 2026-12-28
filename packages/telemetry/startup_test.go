package telemetry

import (
	"strings"
	"testing"
	"time"
)

func TestBootDurationMatchesCurrentBootOnly(t *testing.T) {
	start := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	const event = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData><Data Name="BootTime">50980</Data><Data Name="BootStartTime">2026-12-26T00:59:59.000Z</Data></EventData></Event>`
	if got := bootDurationMS(event, start); got == nil || *got != 50980 {
		t.Fatalf("duration %v", got)
	}
	for _, data := range []string{"<", strings.Replace(event, "50980", "-1", 1), strings.Replace(event, "50980", "0", 1), strings.Replace(event, "50980", "86400001", 1), strings.Replace(event, "00:59", "00:58", 1), strings.Replace(event, "BootTime", "BootPostBootTime", 1)} {
		if got := bootDurationMS(data, start); got != nil {
			t.Fatalf("unexpected duration %d from %q", *got, data)
		}
	}
}
