package contracts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestStartupStrictNullableDuration(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	const valid = `{"schema_version":"device-audit.startup.v1","started_at":"2026-12-26T01:00:00Z","duration_ms":null,"restart":"unknown"}`
	var boot StartupV1
	if err := json.Unmarshal([]byte(valid), &boot); err != nil || boot.Validate(now) != nil || boot.DurationMS != nil {
		t.Fatalf("%+v %v", boot, err)
	}
	for _, tc := range [][2]string{{"null", "0"}, {"null", "86400001"}, {"unknown", "planned"}, {"01:00", "01:01"}, {`"duration_ms":null,`, ""}, {`"restart"`, `"account":"user","restart"`}, {`"restart"`, `"restart":"unclean","restart"`}} {
		var b StartupV1
		if json.Unmarshal([]byte(strings.Replace(valid, tc[0], tc[1], 1)), &b) == nil && b.Validate(now) == nil {
			t.Errorf("accepted %q", tc)
		}
	}
}
