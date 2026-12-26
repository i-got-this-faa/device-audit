package telemetry

import (
	"encoding/xml"
	"strconv"
	"time"
)

// Read only the two named fields. A delayed event from a previous boot
// cannot supply a duration for the current one.
func bootDurationMS(data string, started time.Time) *int64 {
	var event struct {
		Fields []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if xml.Unmarshal([]byte(data), &event) != nil {
		return nil
	}
	var boot time.Time
	var duration int64
	for _, field := range event.Fields {
		switch field.Name {
		case "BootStartTime":
			boot, _ = time.Parse(time.RFC3339Nano, field.Value)
		case "BootTime":
			duration, _ = strconv.ParseInt(field.Value, 10, 64)
		}
	}
	if boot.IsZero() || started.Sub(boot).Abs() > 30*time.Second || duration < 1 || duration > 86400000 {
		return nil
	}
	return &duration
}
