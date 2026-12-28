# Alerts and notifications v1

Wire contracts for the console alerts API (`device-audit.alerts.v1`,
`device-audit.alert-acknowledge.v1`) and the pull-based notification feed
(`device-audit.notifications.v1`).

## Alert kinds

`AlertKindV1` in `alerts_v1.go` is the single registry of alert kinds:

- `device_silent`: an enrolled, non-revoked device has not reported evidence for
  longer than the configured silent window (default 24h).
- `device_never_reported`: an enrolled, non-revoked device was enrolled more
  than 1h ago and has never reported evidence.
- `component_critical`: a component graded `critical` by `condition-rules.v1`
  from stored evidence.
- `component_degraded`: a component graded `degraded` by `condition-rules.v1`
  from stored evidence.
- `hardware_changed`: a non-initial part `replaced` or `removed` change recorded
  in `hardware_changes` (summarizes component ID and change kind only, never a
  serial). Remains open until an administrator acknowledges it, then resolves on
  the next evaluator pass.
- `controller_ops`: an operational health alert from `OpsThresholds`, or a
  paused agent rollout (component `agent_updates`). Visible to
  console administrators only on `/console/api/alerts`.

## Notification feed privacy boundary

`NotificationEventV1` carries alert lifecycle transitions (`opened`,
`acknowledged`, `resolved`) with an opaque monotonic cursor. It
never carries hardware serial numbers, raw evidence contents, or user
identities (`acknowledged_by` is omitted).
