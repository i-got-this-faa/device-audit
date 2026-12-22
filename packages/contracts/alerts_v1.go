package contracts

import (
	"fmt"
	"time"
)

const (
	AlertsPageV1Version       = "device-audit.alerts.v1"
	AlertAcknowledgeV1Version = "device-audit.alert-acknowledge.v1"
	NotificationsV1Version    = "device-audit.notifications.v1"

	AlertPageDefaultV1 = 50
	AlertPageMaxV1     = 100
)

// AlertKindV1 is the single registry of operational and device alert kinds.
// Adding a new kind requires adding one constant here and one entry in alertKindDefs.
type AlertKindV1 string

const (
	AlertKindDeviceSilent        AlertKindV1 = "device_silent"
	AlertKindDeviceNeverReported AlertKindV1 = "device_never_reported"
	AlertKindComponentCritical   AlertKindV1 = "component_critical"
	AlertKindComponentDegraded   AlertKindV1 = "component_degraded"
	AlertKindHardwareChanged     AlertKindV1 = "hardware_changed"
	AlertKindControllerOps       AlertKindV1 = "controller_ops"
)

type alertKindMeta struct {
	adminOnly bool
}

var alertKindOrder = []AlertKindV1{
	AlertKindDeviceSilent,
	AlertKindDeviceNeverReported,
	AlertKindComponentCritical,
	AlertKindComponentDegraded,
	AlertKindHardwareChanged,
	AlertKindControllerOps,
}

var alertKindDefs = map[AlertKindV1]alertKindMeta{
	AlertKindDeviceSilent:        {},
	AlertKindDeviceNeverReported: {},
	AlertKindComponentCritical:   {},
	AlertKindComponentDegraded:   {},
	AlertKindHardwareChanged:     {},
	AlertKindControllerOps:       {adminOnly: true},
}

// AllAlertKindsV1 returns every defined alert kind in stable order.
func AllAlertKindsV1() []AlertKindV1 {
	out := make([]AlertKindV1, len(alertKindOrder))
	copy(out, alertKindOrder)
	return out
}

// Valid reports whether k is a registered alert kind.
func (k AlertKindV1) Valid() bool {
	_, ok := alertKindDefs[k]
	return ok
}

// AdminOnly reports whether alerts of this kind are restricted to console administrators.
func (k AlertKindV1) AdminOnly() bool {
	return alertKindDefs[k].adminOnly
}

// AlertSeverityV1 is the severity of an alert.
type AlertSeverityV1 string

const (
	AlertSeverityWarning  AlertSeverityV1 = "warning"
	AlertSeverityCritical AlertSeverityV1 = "critical"
)

// Valid reports whether s is a defined alert severity.
func (s AlertSeverityV1) Valid() bool {
	return s == AlertSeverityWarning || s == AlertSeverityCritical
}

// AlertStateV1 is the lifecycle state of an alert row.
type AlertStateV1 string

const (
	AlertStateOpen         AlertStateV1 = "open"
	AlertStateAcknowledged AlertStateV1 = "acknowledged"
	AlertStateResolved     AlertStateV1 = "resolved"
)

// Valid reports whether s is a defined alert state.
func (s AlertStateV1) Valid() bool {
	return s == AlertStateOpen || s == AlertStateAcknowledged || s == AlertStateResolved
}

// AlertEventTypeV1 is one transition emitted to the notification feed.
type AlertEventTypeV1 string

const (
	AlertEventOpened       AlertEventTypeV1 = "opened"
	AlertEventAcknowledged AlertEventTypeV1 = "acknowledged"
	AlertEventResolved     AlertEventTypeV1 = "resolved"
)

// Valid reports whether t is a defined alert event type.
func (t AlertEventTypeV1) Valid() bool {
	return t == AlertEventOpened || t == AlertEventAcknowledged || t == AlertEventResolved
}

// AlertV1 is one alert returned by the console alerts API.
type AlertV1 struct {
	ID             int64           `json:"id"`
	Kind           AlertKindV1     `json:"kind"`
	Severity       AlertSeverityV1 `json:"severity"`
	State          AlertStateV1    `json:"state"`
	DeviceID       *string         `json:"device_id"`
	DeviceName     *string         `json:"device_name"`
	Component      *string         `json:"component"`
	Summary        string          `json:"summary"`
	OpenedAt       time.Time       `json:"opened_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	AcknowledgedBy *string         `json:"acknowledged_by"`
	AcknowledgedAt *time.Time      `json:"acknowledged_at"`
	ResolvedAt     *time.Time      `json:"resolved_at"`
}

// Validate checks AlertV1 invariants.
func (a AlertV1) Validate() error {
	if a.ID <= 0 {
		return fmt.Errorf("alert id must be positive")
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("unknown alert kind %q", a.Kind)
	}
	if !a.Severity.Valid() {
		return fmt.Errorf("unknown alert severity %q", a.Severity)
	}
	if !a.State.Valid() {
		return fmt.Errorf("unknown alert state %q", a.State)
	}
	if a.OpenedAt.IsZero() || a.LastSeenAt.IsZero() || a.LastSeenAt.Before(a.OpenedAt) {
		return fmt.Errorf("invalid alert timestamps")
	}
	if (a.AcknowledgedAt == nil) != (a.AcknowledgedBy == nil) {
		return fmt.Errorf("acknowledged_by and acknowledged_at must both be set or both null")
	}
	if a.ResolvedAt != nil && a.ResolvedAt.Before(a.OpenedAt) {
		return fmt.Errorf("resolved_at cannot precede opened_at")
	}
	return nil
}

// AlertPageV1 is one cursor-paginated page from GET /console/api/alerts.
type AlertPageV1 struct {
	SchemaVersion       string    `json:"schema_version"`
	DeploymentID        string    `json:"deployment_id"`
	OpenCount           int       `json:"open_count"`
	UnacknowledgedCount int       `json:"unacknowledged_count"`
	CriticalCount       int       `json:"critical_count"`
	Limit               int       `json:"limit"`
	NextAfter           *string   `json:"next_after"`
	Alerts              []AlertV1 `json:"alerts"`
}

// AlertAcknowledgeResponseV1 is returned by POST /console/api/alerts/{id}/acknowledge.
type AlertAcknowledgeResponseV1 struct {
	SchemaVersion string  `json:"schema_version"`
	Alert         AlertV1 `json:"alert"`
}

// NotificationEventV1 is one ordered transition returned by GET /v1/notifications.
// It intentionally omits serial numbers, raw evidence contents and user identities.
type NotificationEventV1 struct {
	ID             int64            `json:"id"`
	Cursor         string           `json:"cursor"`
	EventType      AlertEventTypeV1 `json:"event_type"`
	OccurredAt     time.Time        `json:"occurred_at"`
	AlertID        int64            `json:"alert_id"`
	Kind           AlertKindV1      `json:"kind"`
	Severity       AlertSeverityV1  `json:"severity"`
	DeviceID       *string          `json:"device_id"`
	DeviceName     *string          `json:"device_name"`
	Component      *string          `json:"component"`
	Summary        string           `json:"summary"`
	OpenedAt       time.Time        `json:"opened_at"`
	AcknowledgedAt *time.Time       `json:"acknowledged_at"`
	ResolvedAt     *time.Time       `json:"resolved_at"`
}

// Validate checks NotificationEventV1 invariants.
func (e NotificationEventV1) Validate() error {
	if e.ID <= 0 || e.AlertID <= 0 || e.Cursor == "" {
		return fmt.Errorf("notification event ids and cursor are required")
	}
	if !e.EventType.Valid() {
		return fmt.Errorf("unknown alert event type %q", e.EventType)
	}
	if !e.Kind.Valid() {
		return fmt.Errorf("unknown alert kind %q", e.Kind)
	}
	if !e.Severity.Valid() {
		return fmt.Errorf("unknown alert severity %q", e.Severity)
	}
	if e.OccurredAt.IsZero() || e.OpenedAt.IsZero() {
		return fmt.Errorf("notification timestamps are required")
	}
	return nil
}

// NotificationPageV1 is one ordered batch returned by GET /v1/notifications.
// Callers store Cursor and pass it back as ?after=<cursor> on the next poll.
type NotificationPageV1 struct {
	SchemaVersion string                `json:"schema_version"`
	DeploymentID  string                `json:"deployment_id"`
	Cursor        string                `json:"cursor"`
	HasMore       bool                  `json:"has_more"`
	Limit         int                   `json:"limit"`
	Events        []NotificationEventV1 `json:"events"`
}
