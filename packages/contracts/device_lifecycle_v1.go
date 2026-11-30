package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DeviceLifecycleRequestV1Version = "device-audit.device-lifecycle-request.v1"
	DeviceLifecycleEventV1Version   = "device-audit.device-lifecycle-event.v1"
	DeviceLifecycleHistoryV1Version = "device-audit.device-lifecycle-history.v1"

	DeviceLifecycleActionRetire = "retire"
	DeviceLifecycleActionRemove = "remove"

	DeviceLifecycleStateActive  = "active"
	DeviceLifecycleStateRevoked = "revoked"
	DeviceLifecycleStateRetired = "retired"
	DeviceLifecycleStateRemoved = "removed"

	DeviceKeyEndRevoked    = "revoked"
	DeviceKeyEndRetired    = "retired"
	DeviceKeyEndRemoved    = "removed"
	DeviceKeyEndSuperseded = "superseded"
)

// DeviceLifecycleRequestV1 is the body of a retire or remove request. The
// action comes from the route and the device must match the route's device.
// Retirement and removal are permanent; the reason is an opaque reference to an
// incident or ticket, never descriptive text.
type DeviceLifecycleRequestV1 struct {
	SchemaVersion   string `json:"schema_version"`
	DeviceID        string `json:"device_id"`
	ReasonReference string `json:"reason_reference"`
}

// DeviceEvidenceCleanupV1 says when a removed device's audit evidence will have
// been purged. It schedules the SEC10 retention job and deletes nothing itself.
type DeviceEvidenceCleanupV1 struct {
	ScheduledAt   time.Time  `json:"scheduled_at"`
	CompleteAfter time.Time  `json:"complete_after"`
	CompletedAt   *time.Time `json:"completed_at"`
}

// DeviceLifecycleEventV1 is one durable retire or remove audit record. Every
// field except the request's device and reason is controller-assigned.
type DeviceLifecycleEventV1 struct {
	SchemaVersion   string                   `json:"schema_version"`
	DeploymentID    string                   `json:"deployment_id"`
	DeviceID        string                   `json:"device_id"`
	Action          string                   `json:"action"`
	OccurredAt      time.Time                `json:"occurred_at"`
	ReasonReference string                   `json:"reason_reference"`
	SigningKeyID    string                   `json:"signing_key_id"`
	ActorIssuer     string                   `json:"actor_issuer"`
	ActorSubject    string                   `json:"actor_subject"`
	EvidenceCleanup *DeviceEvidenceCleanupV1 `json:"evidence_cleanup,omitempty"`
}

// DeviceKeyHistoryV1 is one signing key a device was enrolled with. An open key
// has a null ended_at and no end_reason.
type DeviceKeyHistoryV1 struct {
	SigningKeyID string     `json:"signing_key_id"`
	ValidFrom    time.Time  `json:"valid_from"`
	EndedAt      *time.Time `json:"ended_at"`
	EndReason    string     `json:"end_reason,omitempty"`
	ActorIssuer  string     `json:"actor_issuer,omitempty"`
	ActorSubject string     `json:"actor_subject,omitempty"`
}

// DeviceNetworkKeyHistoryV1 is one X25519 key a device was admitted with.
type DeviceNetworkKeyHistoryV1 struct {
	NetworkPublicKey string     `json:"network_public_key"`
	ValidFrom        time.Time  `json:"valid_from"`
	EndedAt          *time.Time `json:"ended_at"`
	EndReason        string     `json:"end_reason,omitempty"`
}

// DeviceLifecycleHistoryV1 is a device's state, key history and lifecycle events.
type DeviceLifecycleHistoryV1 struct {
	SchemaVersion   string                      `json:"schema_version"`
	DeploymentID    string                      `json:"deployment_id"`
	DeviceID        string                      `json:"device_id"`
	State           string                      `json:"state"`
	Keys            []DeviceKeyHistoryV1        `json:"keys"`
	NetworkKeys     []DeviceNetworkKeyHistoryV1 `json:"network_keys"`
	Events          []DeviceLifecycleEventV1    `json:"events"`
	EvidenceCleanup *DeviceEvidenceCleanupV1    `json:"evidence_cleanup,omitempty"`
}

// decodeStrictObject rejects trailing data, repeated keys, keys that differ
// from a field name by case, unknown keys, a missing required key and a null
// value for any key not listed as nullable, then decodes into target.
func decodeStrictObject(data []byte, target any, required, optional, nullable []string) error {
	if err := rejectEnvelopeDuplicateKeys(data); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	allowed := append(append([]string{}, required...), optional...)
	if err := requireJSONFieldNames(data, allowed...); err != nil {
		return err
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("missing field %s", name)
		}
	}
	for name, value := range fields {
		if !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			continue
		}
		ok := false
		for _, candidate := range nullable {
			ok = ok || candidate == name
		}
		if !ok {
			return fmt.Errorf("null field %s", name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func (r *DeviceLifecycleRequestV1) UnmarshalJSON(data []byte) error {
	type wire DeviceLifecycleRequestV1
	return decodeStrictObject(data, (*wire)(r), []string{"schema_version", "device_id", "reason_reference"}, nil, nil)
}

func (c *DeviceEvidenceCleanupV1) UnmarshalJSON(data []byte) error {
	type wire DeviceEvidenceCleanupV1
	return decodeStrictObject(data, (*wire)(c), []string{"scheduled_at", "complete_after", "completed_at"}, nil, []string{"completed_at"})
}

func (e *DeviceLifecycleEventV1) UnmarshalJSON(data []byte) error {
	type wire DeviceLifecycleEventV1
	return decodeStrictObject(data, (*wire)(e), []string{"schema_version", "deployment_id", "device_id", "action", "occurred_at", "reason_reference", "signing_key_id", "actor_issuer", "actor_subject"}, []string{"evidence_cleanup"}, nil)
}

func (k *DeviceKeyHistoryV1) UnmarshalJSON(data []byte) error {
	type wire DeviceKeyHistoryV1
	return decodeStrictObject(data, (*wire)(k), []string{"signing_key_id", "valid_from", "ended_at"}, []string{"end_reason", "actor_issuer", "actor_subject"}, []string{"ended_at"})
}

func (k *DeviceNetworkKeyHistoryV1) UnmarshalJSON(data []byte) error {
	type wire DeviceNetworkKeyHistoryV1
	return decodeStrictObject(data, (*wire)(k), []string{"network_public_key", "valid_from", "ended_at"}, []string{"end_reason"}, []string{"ended_at"})
}

func (h *DeviceLifecycleHistoryV1) UnmarshalJSON(data []byte) error {
	type wire DeviceLifecycleHistoryV1
	return decodeStrictObject(data, (*wire)(h), []string{"schema_version", "deployment_id", "device_id", "state", "keys", "network_keys", "events"}, []string{"evidence_cleanup"}, nil)
}

func (r DeviceLifecycleRequestV1) Validate() error {
	if r.SchemaVersion != DeviceLifecycleRequestV1Version || !opaqueIDPattern.MatchString(r.DeviceID) || !opaqueIDPattern.MatchString(r.ReasonReference) {
		return fmt.Errorf("invalid device lifecycle request version, device or reason reference")
	}
	return nil
}

func (c DeviceEvidenceCleanupV1) Validate() error {
	if c.ScheduledAt.IsZero() || c.CompleteAfter.IsZero() || c.CompleteAfter.Before(c.ScheduledAt) ||
		(c.CompletedAt != nil && (c.CompletedAt.IsZero() || c.CompletedAt.Before(c.CompleteAfter))) {
		return fmt.Errorf("invalid evidence cleanup schedule")
	}
	return nil
}

func validLifecycleActor(issuer, subject string) bool {
	return strings.TrimSpace(issuer) != "" && utf8.RuneCountInString(issuer) <= 2048 &&
		strings.TrimSpace(subject) != "" && utf8.RuneCountInString(subject) <= 255
}

func (e DeviceLifecycleEventV1) Validate() error {
	if e.SchemaVersion != DeviceLifecycleEventV1Version || !opaqueIDPattern.MatchString(e.DeploymentID) || !opaqueIDPattern.MatchString(e.DeviceID) ||
		(e.Action != DeviceLifecycleActionRetire && e.Action != DeviceLifecycleActionRemove) || e.OccurredAt.IsZero() ||
		!opaqueIDPattern.MatchString(e.ReasonReference) || !validEnvelopeKeyID(e.SigningKeyID) || !validLifecycleActor(e.ActorIssuer, e.ActorSubject) {
		return fmt.Errorf("invalid device lifecycle event provenance")
	}
	// Only a removal schedules evidence cleanup.
	if e.EvidenceCleanup != nil {
		if e.Action != DeviceLifecycleActionRemove {
			return fmt.Errorf("a retirement carries no evidence cleanup")
		}
		return e.EvidenceCleanup.Validate()
	}
	return nil
}

// validKeyEnd checks the shared end-of-key rule: ended_at and end_reason are
// both present or both absent, and the reason is one of the closed set.
func validKeyEnd(validFrom time.Time, endedAt *time.Time, reason string) error {
	if validFrom.IsZero() {
		return fmt.Errorf("key history has no start time")
	}
	if endedAt == nil {
		if reason != "" {
			return fmt.Errorf("an open key has an end reason")
		}
		return nil
	}
	switch reason {
	case DeviceKeyEndRevoked, DeviceKeyEndRetired, DeviceKeyEndRemoved, DeviceKeyEndSuperseded:
	default:
		return fmt.Errorf("an ended key needs a known end reason")
	}
	if endedAt.IsZero() || endedAt.Before(validFrom) {
		return fmt.Errorf("a key ends before it starts")
	}
	return nil
}

func (k DeviceKeyHistoryV1) Validate() error {
	if !validEnvelopeKeyID(k.SigningKeyID) {
		return fmt.Errorf("invalid history signing key id")
	}
	if err := validKeyEnd(k.ValidFrom, k.EndedAt, k.EndReason); err != nil {
		return err
	}
	if (k.ActorIssuer == "") != (k.ActorSubject == "") || (k.ActorIssuer != "" && !validLifecycleActor(k.ActorIssuer, k.ActorSubject)) {
		return fmt.Errorf("invalid key history actor")
	}
	return nil
}

func (k DeviceNetworkKeyHistoryV1) Validate() error {
	if _, err := NetworkPublicKeyV1(k.NetworkPublicKey); err != nil {
		return err
	}
	return validKeyEnd(k.ValidFrom, k.EndedAt, k.EndReason)
}

func (h DeviceLifecycleHistoryV1) Validate() error {
	if h.SchemaVersion != DeviceLifecycleHistoryV1Version || !opaqueIDPattern.MatchString(h.DeploymentID) || !opaqueIDPattern.MatchString(h.DeviceID) {
		return fmt.Errorf("invalid device lifecycle history version, deployment or device")
	}
	if h.Keys == nil || h.NetworkKeys == nil || h.Events == nil {
		return fmt.Errorf("history key and event lists must be present")
	}
	switch h.State {
	case DeviceLifecycleStateActive, DeviceLifecycleStateRevoked, DeviceLifecycleStateRetired, DeviceLifecycleStateRemoved:
	default:
		return fmt.Errorf("unknown device state")
	}
	open := 0
	for _, key := range h.Keys {
		if err := key.Validate(); err != nil {
			return err
		}
		if key.EndedAt == nil {
			open++
		}
	}
	openNetwork := 0
	for _, key := range h.NetworkKeys {
		if err := key.Validate(); err != nil {
			return err
		}
		if key.EndedAt == nil {
			openNetwork++
		}
	}
	if open > 1 || openNetwork > 1 {
		return fmt.Errorf("a device has at most one open key of each kind")
	}
	retired, removed := false, false
	for _, event := range h.Events {
		if err := event.Validate(); err != nil {
			return err
		}
		if event.DeploymentID != h.DeploymentID || event.DeviceID != h.DeviceID {
			return fmt.Errorf("a lifecycle event belongs to another device")
		}
		retired = retired || event.Action == DeviceLifecycleActionRetire
		removed = removed || event.Action == DeviceLifecycleActionRemove
	}
	// State follows the events: removal outranks retirement, and a device that
	// has neither event is active or revoked.
	switch {
	case removed:
		if h.State != DeviceLifecycleStateRemoved {
			return fmt.Errorf("a removed device must report state removed")
		}
	case retired:
		if h.State != DeviceLifecycleStateRetired {
			return fmt.Errorf("a retired device must report state retired")
		}
	default:
		if h.State == DeviceLifecycleStateRetired || h.State == DeviceLifecycleStateRemoved {
			return fmt.Errorf("state %s needs its lifecycle event", h.State)
		}
	}
	if h.EvidenceCleanup != nil {
		if !removed {
			return fmt.Errorf("only a removed device has evidence cleanup")
		}
		return h.EvidenceCleanup.Validate()
	}
	return nil
}
