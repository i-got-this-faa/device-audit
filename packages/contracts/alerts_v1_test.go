package contracts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAlertKindsRegistry(t *testing.T) {
	kinds := AllAlertKindsV1()
	if len(kinds) != len(alertKindDefs) {
		t.Fatalf("AllAlertKindsV1 length %d != alertKindDefs length %d", len(kinds), len(alertKindDefs))
	}
	for _, k := range kinds {
		if !k.Valid() {
			t.Errorf("kind %q reported invalid", k)
		}
		if k == AlertKindControllerOps && !k.AdminOnly() {
			t.Errorf("controller_ops must be admin-only")
		}
		if k != AlertKindControllerOps && k.AdminOnly() {
			t.Errorf("kind %q should not be admin-only", k)
		}
	}
	if AlertKindV1("unknown_kind").Valid() {
		t.Fatal("unknown kind reported valid")
	}
}

func TestAlertValidation(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	dev := "device:lab-1"
	valid := AlertV1{
		ID: 1, Kind: AlertKindDeviceSilent, Severity: AlertSeverityWarning, State: AlertStateOpen,
		DeviceID: &dev, Summary: "Device has not reported for more than 24h.", OpenedAt: now, LastSeenAt: now,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid alert rejected: %v", err)
	}
	badAck := valid
	badAck.AcknowledgedAt = &now
	if err := badAck.Validate(); err == nil {
		t.Fatal("acknowledged_at without acknowledged_by accepted")
	}
	badResolved := valid
	earlier := now.Add(-time.Minute)
	badResolved.ResolvedAt = &earlier
	if err := badResolved.Validate(); err == nil {
		t.Fatal("resolved_at before opened_at accepted")
	}
}

func TestNotificationEventOmitsUserIdentity(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	ev := NotificationEventV1{
		ID: 7, Cursor: "100-7", EventType: AlertEventAcknowledged, OccurredAt: now,
		AlertID: 3, Kind: AlertKindDeviceSilent, Severity: AlertSeverityWarning,
		Summary: "Device has not reported for more than 24h.", OpenedAt: now, AcknowledgedAt: &now,
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("valid notification event rejected: %v", err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "acknowledged_by") || strings.Contains(text, "issuer") || strings.Contains(text, "subject") {
		t.Fatalf("notification event serialized identity field: %s", text)
	}
}
