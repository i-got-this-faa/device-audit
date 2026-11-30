# Device lifecycle v1

SEC11 #133 added device retirement, removal and the signing-key history as
controller code. #314 gives their wire shapes a separately versioned contract,
schema and golden vectors, the way [device revocation](revocation-v1.md) has,
so the console routes cannot drift. These records do not delete evidence, change
admission by themselves, rotate keys or create an on-chain payload.

## Records

- `device-audit.device-lifecycle-request.v1` is the body of
  `POST /console/api/devices/{id}/retirement` and `.../removal`: `schema_version`,
  `device_id` and `reason_reference`. The action comes from the route and the
  device must match the route. The reason is an opaque off-chain reference
  (opaque ID grammar), not descriptive text or a serial number. Retirement and
  removal are permanent.
- `device-audit.device-lifecycle-event.v1` is the durable audit record of one
  retire or remove. Everything except the request's device and reason is
  controller-assigned: `deployment_id`, `action` (`retire` or `remove`),
  `occurred_at`, `signing_key_id` (the key that was open), and the authenticated
  `actor_issuer` and `actor_subject`. A removal may carry `evidence_cleanup`; a
  retirement never does.
- `evidence_cleanup` has `scheduled_at`, `complete_after` and a nullable
  `completed_at`. It only schedules the SEC10 retention job. `complete_after` is
  not before `scheduled_at`, and a completion is not before `complete_after`.
- `device-audit.device-lifecycle-history.v1` is the read at
  `GET /console/api/devices/{id}/lifecycle-history`: `state` (`active`,
  `revoked`, `retired`, `removed`), the lists `keys`, `network_keys` and
  `events` (always present, possibly empty), and an optional `evidence_cleanup`
  for a removed device.

A signing key history row has `signing_key_id`, `valid_from`, a nullable
`ended_at`, and when ended an `end_reason` (`revoked`, `retired`, `removed` or
`superseded`) and optional actor. A network key row has the same shape without
an actor. An open key has a null `ended_at` and no reason; a device has at most
one open key of each kind. Network keys are canonical lowercase X25519 keys and
low-order points are rejected.

## Strict decoding and what each reader checks

Go decoding rejects trailing data, repeated keys, keys that differ from a field
name by case, unknown keys, a missing required key and a null in any field that
is not documented as nullable (`ended_at`, `completed_at`). Optional keys are
`evidence_cleanup`, `end_reason`, and a key row's actor. The earlier
controller-local decoder used `encoding/json` with unknown fields disallowed, which
takes the last of a repeated key and matches names without regard to case.

JSON Schema checks shape only. Go additionally checks, and the vectors mark
`schema_valid` separately for: a retirement with an evidence cleanup, cleanup
times out of order, a state that does not follow the events (`retired` with no
retirement event, `removed` reported as `retired`), more than one open key, a key
that ends without a reason or has one while open or ends before it starts, a
low-order network key, a blank actor, and an event for another device.

Neither reader proves administrator authorization, that the actor is real, that
the device was admitted or that the history is complete. Those belong to the
controller and its database triggers.

Shared fixtures are registered in `conformance-v1.json`
(`fixtures/device-lifecycle/v1-vectors.json`) and the raw-wire cases in
`fixtures/conformance/v1-vectors.json`.
