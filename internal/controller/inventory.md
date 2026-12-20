# Inventory metadata API, API03 #97

Configure the database, OIDC authentication, deployment ID and TLS as described
in [the enrollment guide](../../infra/enrollment/README.md). The controller then
registers these session-protected routes. It does not import fixture/candidate
devices into the trusted inventory.

- `PUT /console/api/devices/{id}/inventory` appends a complete
  [inventory update v1](../../packages/contracts/inventory-v1.md) for an enrolled,
  non-revoked device. Administrator scope, authentication within five minutes,
  exact configured Origin and `X-CSRF-Token` are required. The body device ID
  must match the path. Send `Content-Type: application/json`; the body is bounded
  to 64 KiB. Query parameters, ambiguous JSON and caller-supplied actor fields
  are rejected.
- `POST /console/api/device-groups` moves 1 to 1,000 enrolled devices into one
  group (a lab or area), or out of every group when `group_id` is empty, with a
  [device group assignment v1](../../packages/contracts/inventory-v1.md#group-assignment).
  It has the same administrator, freshness, Origin and CSRF requirements. Each
  device whose group changes gets one revision with source
  `group-assignment:console` that copies the previous hardware, so later
  endpoint reports still update it. One unknown device (404) or revoked device
  (409) refuses the whole request. It returns 200 with changed and unchanged
  counts.
- `GET /console/api/devices/{id}/inventory` reads the latest record. Optional
  `?revision=N` reads an exact positive revision. Viewer or administrator scope
  is required. Other, repeated, malformed or out-of-range parameters fail with
  400. An unknown device or missing revision returns 404 with no metadata.

Successful writes return 201 with server-controlled enrollment/actor provenance.
Start with `expected_revision: 0`, then use the last observed revision. A stale
revision returns 409; reload before updating. A revoked device returns 409.
Invalid updates return 400. Store and commit failures return 503 without
database diagnostics or a success record. An uncertain commit can be reconciled
by reading the latest or expected historical revision and comparing its full
contents. Do not interpret a conflict as proof that your update committed.

The repository serializes writers on the enrolled-device row. It checks the
current revision, verifies the device is not revoked and appends the complete
snapshot in one synchronous-commit transaction. Earlier revisions remain
queryable when components or memberships change or become unknown. Device
signing keys, mesh bindings and telemetry sequence marks are unchanged.
PostgreSQL stores times to microsecond precision; stored observation and record
times are truncated to that precision. Observation time cannot exceed the
receiver clock, checked after lock acquisition. Administrator source and
component IDs are operator assertions; no model, cohort or identity is inferred
from a missing ID.

Revision records are off-chain metadata, not signed records, a tamper-resistant
audit log, a network access policy or an asset integration. A privileged database
operator can modify them. Membership supports the existing one-group/one-segment
shape. Historical cohort analytics, hierarchy queries, fleet listing, retention,
external observation verification and backup recovery remain later work.

### Endpoint-reported revisions

Two kinds of revision are written by the device rather than an administrator.
Both have `actor_issuer` `device-audit:endpoint` and the device ID as
`actor_subject`:

- Bootstrap admission writes revision 1 from the signed hardware profile
  (maker, model, years and class, no components).
- After an inventory read, roughly hourly, the endpoint agent puts its hardware
  in the signed telemetry v2 `inventory`: maker, model, manufacture year,
  hardware class and components such as `cpu-0`, `memory-N`, `gpu-N`,
  `network-N`, `disk-N` and `battery-N`. The disk and battery IDs match the
  condition.v1 storage and battery entries. When the controller advertises part-number support, the agent can
  also send component-only samples between hardware reads. Catalog entries
  replace the base entries for their hardware type. Other types stay in the
  list. Samples without either report carry an empty component list.

`AcceptEvidence` handles the report in the evidence transaction, while it holds
the enrollment row lock. It only does so for a newly committed sample with
`source: "endpoint"` and at least one component or hardware field. Exact
retries, replays and samples with an empty inventory never read
`inventory_revisions`. Fixture telemetry never becomes inventory.

A report with hardware metadata is merged with the device's latest revision.

- The report supplies only maker, model, manufacture year, hardware class and
  components. Group, network segment and acquisition year always come from the
  latest revision, so a device cannot assign its own membership.
- If no administrator revision exists, the report replaces the hardware fields
  and the component list, including fields it no longer reports.
- If an administrator revision exists, the newest one keeps every value it set.
  The report fills only the hardware fields that are empty there, and the
  components only when that list is empty. This also applies after later
  endpoint revisions, which carry the administrator's values forward. Once an
  administrator saves a snapshot with components, the endpoint stops updating
  them until an administrator clears the list.
- Nothing is written when the merge equals the latest revision. Components are
  compared in ID order, so a changed enumeration order is not a change.
- Nothing is written when the sample was collected before the latest revision's
  `observed_at`. The next report replaces a stale one. Without this rule the
  point-in-time joins, which order by observation time, and the latest-revision
  reads, which order by revision, would disagree about the current inventory.
- Nothing is written when the merged record fails inventory record validation,
  for example because of duplicate component IDs or an acquisition year before
  the reported manufacture year. The sample is still accepted. A storage error
  fails the whole transaction, so the sample is not accepted either.

For a hardware report the new revision is `latest + 1`. Its `observed_at` is the sample's
`collected_at`, capped at the receive time. Its `recorded_at` is the receive
time and its `source_reference` is `evidence:<sequence>`, naming the signed
sample in `device_evidence`. The revision row itself is not signed. An
administrator who read the previous revision gets 409 and must reload.

Inventory revisions do not mark fleet reliability days dirty, for either
writer. Daily rollups store only findings. Fleet reliability and component
cohorts join the latest revision observed before each UTC midnight when they
are read, so a new revision is visible on the next read.

Run `TEST_DATABASE_URL=... make database-check` for real PostgreSQL coverage.
Inventory tests verify immutable application history, unknown/missing/revoked
devices, exact source/enrollment/actor provenance, clearing to unknown metadata,
reopening connections, independent concurrent writers, deferred commit failure,
storage outages, denied updates and protected queries. Endpoint inventory tests
cover the first report, unchanged and reordered reports, changed components,
administrator values that stay, stale reports, empty and fixture samples,
invalid reports, exact retries, replays and rollback on a storage error. Shared
fixture review and a reviewed merge remain release gates.

## Device list and latest state, API01 #28

`GET /console/api/devices` and `GET /console/api/devices/{id}` return enrolled
devices with their latest durable sample (see
[device state v1](../../packages/contracts/device-state-v1.md)). Viewer or
administrator scope is required.

- `deployment_id` is required and must equal the controller's configured
  deployment. A different value returns 403; a missing one returns 400.
- The list takes `limit` (1 to 100, canonical decimal, default 50) and `after`
  (the previous page's `next_after`). A larger limit, a repeated or unknown
  parameter, or a malformed cursor returns 400; the page is never silently
  clamped.
- An unknown device returns 404. Store failures return 503 without diagnostics.
- The latest sample is joined at the device's committed `last_sequence`, so the
  list and detail agree and survive controller restarts. Revoked devices stay
  listed with `revoked_at`.

The list does not include inventory metadata revisions; read them with the
inventory route. Fixture/candidate devices from `/v1/devices` are never listed.

The console's `/console/devices` pages (WEB02 #30) read the same repository
methods and add observed-time freshness; see the
[console guide](../../apps/web-console/README.md#enrolled-devices-and-freshness).
This JSON API is unchanged and does not classify freshness.


## Telemetry and evidence history, API02 #98

`GET /console/api/devices/{id}/history` pages through a device's persisted samples
(see [telemetry history v1](../../packages/contracts/telemetry-history-v1.md)).
Viewer or administrator scope is required, and `deployment_id` follows the same
rules as the device list. `from` and `to` are required and the window is capped at
31 days; `limit` is capped at 100 and an excess is rejected, so one request cannot
read an unbounded range. Ordering is `(collected_at, sequence)` with a keyset
cursor, so equal timestamps are stable. Reads come from `device_evidence`, so a
controller restart changes nothing. Revoked devices stay readable; an unknown
device returns 404. Not covered: retention, aggregation, filtering by source or
metric, and export.

## Prediction history and latest check, ML11 #107

`GET /console/api/devices/{id}/predictions` pages through persisted prediction
and health assessments (`device_predictions`) in a bounded `[from, to)` window
capped at 31 days and `limit` 1..100, ordered by `(as_of, id)` with keyset
cursor pagination (see [prediction history v1](../../packages/contracts/prediction-history-v1.md)).
`GET /console/api/devices/{id}/predictions/latest` returns the newest stored
record alongside `current_health`, failing closed to `unknown` (`stale_evidence`)
once `expires_at` passes without synthesizing risk values. Both routes require
viewer or administrator scope, validate `deployment_id`, re-hash referenced
`device_evidence.payload_bytes` against `evidence_payload_sha256`, and verify
referenced `model_approvals` and embedded `PredictionV2` consistency on every
read, returning HTTP 500 (`ErrPredictionEvidenceBroken`) on broken evidence or
model integrity. Not covered: retention, backfill, or the web console view
(`WEB03 #39`).

### Component-only samples

A component-only report keeps the latest chassis and membership fields.
The controller ignores empty and duplicate-ID lists and compares the sorted
components with the last endpoint assertion. An unchanged assertion preserves
an administrator correction. A changed assertion records a replacement, with
`observed_at` clamped to the greatest previous observation time and capped at
receipt. Its source reference is `evidence:<request SHA-256>`. Both report
forms use the same revision validation and transaction.

Migration 035 queues existing endpoints for backfill. A newer correction
survives a delayed report. For a correction that predates the latest sample,
the controller compares the components with those reported before the edit.
The price lookup uses the latest revision, including administrator corrections.
