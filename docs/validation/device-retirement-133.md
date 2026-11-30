# Device retirement, removal and key history, SEC11 #133

Record for [issue #133](https://github.com/i-got-this-faa/device-audit/issues/133),
building on [SEC09 #90](device-revocation-90.md) and [SEC10 #132](audit-retention-132.md).
Migration 021 adds the schema.

## Operations

All three routes are on the administrator console API. Retire and remove need a
fresh administrator session, a CSRF token and the console Origin, like
revocation, and take `device-audit.device-lifecycle-request.v1`
(`device_id`, `reason_reference`). Unknown fields, a second JSON value, a
mismatched path ID and query parameters are 400; a different deployment is 403.

| Route | Result |
| --- | --- |
| `POST /console/api/devices/{id}/retirement` | 201 with the event, or 200 with the original on a repeat. 409 once removed |
| `POST /console/api/devices/{id}/removal` | 201 with the event and the evidence cleanup schedule, or 200 on a repeat. 409 for an active device |
| `GET /console/api/devices/{id}/lifecycle-history` | Viewer or administrator. State, every signing key with when and why it ended, events and cleanup |

Revoking a retired device is 409 `device is retired`.

## What each does

- **Retire** sets the same `revoked_at` revocation sets, under the same row lock,
  so peer admission, telemetry, diagnostic jobs and federated rounds refuse the
  device as they do for a revoked one. The key's history row is ended `retired`.
- **Remove** records the removal and creates the cleanup row. `complete_after` is
  the latest retention end of the device's audit evidence, so cleanup is never
  due before the SEC10 schedule allows. `CompleteDeviceEvidenceCleanups` marks it
  complete only once none of that device's evidence bytes remain. It deletes
  nothing and runs after each retention pass.
- **Revoke** (SEC09) now also ends the key's history as `revoked`.
- **Rotate** is NET06 #130. This issue's own tests still see one key, because
  they do not rotate. The later history and the superseded-key rule are in
  [identity-rotation-130](identity-rotation-130.md).

## Guards in the database

Triggers refuse to clear or change `revoked_at` once set, to change a device's
signing key except inside the NET06 transaction that sets
`device_audit.signing_rotation=admit`, to end a key history row twice or change another column, to
delete or edit lifecycle events, and to edit or delete cleanup rows beyond
completing one. A removal needs a revoked device and a retirement needs a device
that is not removed. Migration 021 backfills key history from existing
enrollments, ending revoked devices at their revocation time with the recorded actor.

## Evidence

`go test ./internal/controller/ -run 'TestDeviceRetirement|TestDeviceRemoval|TestRevokedDevice'`
on PostgreSQL 16 covers: denial for anonymous, viewer, stale-session, wrong CSRF
and other-deployment callers with nothing written; request shape errors; retire
refusing admission and ingestion while another device stays admitted; actor,
reason and time on the record; repeats returning the original with no second
event; revoke after retire is 409; removal needs retirement; the database
refusing each rewrite above; the cleanup waiting for retention, completing only
after the purge, leaving the other device's evidence and the tombstones intact;
and key history for a device revoked before retirement.

## Not tested or not done

- Signing and network rotation. Those checks are in
  [identity-rotation-130](identity-rotation-130.md), not in this issue's run.
- Deleting raw telemetry samples (`device_evidence`): prediction history
  references them, and that is separate work. Only audit evidence has a cleanup schedule.
- A real identity provider, a real tunnel, a console page for these actions
  and a restore from backup. The routes are API-only.
- Audit evidence source references are not scoped by device
  (`telemetry:<sequence>`), so two devices cannot both store audit evidence for
  the same sequence. This predates this change and is untouched.
- The actions are not in `packages/contracts` with JSON schemas and
  conformance vectors; the types are local to the controller until a contract PR.
