# API reference

Reference for the HTTP interfaces the controller serves, with authentication,
request and response shapes, pagination, error states and version rules.
It belongs to DOC07 [#146](https://github.com/i-got-this-faa/device-audit/issues/146).
Operator procedures that use these calls are in [runbooks](runbooks.md); the
wire contracts behind each body are in [`packages/contracts`](../../packages/contracts/README.md).

## What this reference does and does not establish

- It documents the handlers as they are on main. Nothing here describes a
  release candidate, a deployed controller or a production-qualified service.
  No endpoint target or capability is qualified for production release; see
  the [capability matrix](../requirements.md#measured-release-capability-matrix-cap01-58).
- It is checked, not only written. `go test ./internal/controller -run TestAPIReference`
  fails if a registered route is undocumented, a documented route is not
  registered, or an example below differs from what the handler returns
  ([how it is checked](#how-this-reference-is-checked)).
- Routes marked `executed` were run in-process against their real handlers
  (with PostgreSQL where needed). The last column lists the exact
  statuses each route answered. That is weaker than it sounds for most rows:
  the sweep proves who is refused (`401`, `403`), which documented error
  statuses occur, and for most `GET` routes that a seeded request answers
  `200`. Only the named examples below also compare the full response body
  and message text; every other body is defined by the linked contract
  documents and was not compared field by field.
- `listed` means the route was outside the API sweep. The dashboard has its
  own browser check, and `GET /auth/login` needs a reachable identity provider.
- Telemetry accepted by `POST /v1/telemetry` is a **fixture** held in memory. It
  is not a device measurement. Real evidence arrives only over the mesh
  listener as a signed envelope.
- Authorization, transport admission, device signatures and chain commitments
  stay separate. A `200` or `201` from any route here says the controller
  accepted a request. It does not prove an endpoint's measurements true, and
  no response is a legal, patent or privacy-guarantee statement.

## Listeners

One controller process serves up to three listeners. Reaching a route needs
its listener first.

| Listener | Routes | Reached by | Notes |
| --- | --- | --- | --- |
| `console` | health, readiness, metrics, the fixture API, `/auth/*`, `/admin/*`, `/console/*`, enrollment | Browsers and operators, over HTTPS when a certificate and key are configured | One mux. Enrollment routes refuse a connection without TLS (`403 tls_required`). The unauthenticated fixture API (`/v1/telemetry`, `/v1/devices/{id}`) must stay on loopback and never behind the public proxy. |
| `mesh` | `/v1/evidence`, `/v1/identity/*`, `/v1/federated/updates`, `/v1/diagnostics/*`, `/v1/models/active*` | Enrolled endpoints, over the admitted Tailcat tunnel | Only with `--transport mesh`. A request carries no credentials: the tunnel's peer key is the principal and is looked up in the admission table on every call. Administrator and bootstrap handlers cannot be reached through this mux. |

Routes that depend on a configured service (database, GitHub sign-in, deployment ID, chain
signer, metrics token) are absent otherwise and answer `404` from the mux.
`GET /healthz` reports which services are configured.

## Authentication

| Name | Used by | How it is presented | Rules |
| --- | --- | --- | --- |
| None | `/healthz`, `/readyz`, `/v1/enrollment/discovery`, `/v1/enrollment/agents/{file}`, fixture API, `/auth/login`, `/auth/callback`, `/signed-out`, dashboard shell and console assets | — | Loopback only for the fixture API. |
| Session | `/auth/session`, `/console/*`, `/console/api/*`, `/admin/role-bindings` | Cookie `__Host-device-audit-session` set by GitHub sign-in | Idle and absolute expiry. The stored role must still match; a revoked or changed role ends the session. Roles are `viewer` and `admin`; `admin` also satisfies `viewer`. GitHub sign-in grants `admin` to active members of the configured team and denies everyone else. |
| CSRF and Origin | Every `POST`, `PUT` | Header `Origin` equal to the configured public origin, and `X-CSRF-Token` equal to the `csrf_token` from `GET /auth/session` (form posts may send `_csrf`) | A mismatch is `403 forbidden`. |
| Fresh administrator | Every state-changing console route and the evidence and assessment reads that create records | Session role `admin` authenticated within the last 5 minutes | An older session is `403 forbidden`; sign in again. |
| Bootstrap bearer | `POST /v1/enrollment/challenges`, `POST /v1/enrollment` | `Authorization: Bearer <64 hex digits>`, issued once by `POST /admin/bootstrap-tokens` or `POST /v1/enrollment/installer-tokens` | Expiring and one use. Always over TLS. |
| Installer bearer | `POST /v1/enrollment/installer-tokens`, `GET /v1/enrollment/mesh-delivery`, `GET /v1/enrollment/install.sh` | `Authorization: Bearer <64 hex digits>`, the `installer_key` of an installer config | Expires within 30 days, has a use limit and can be revoked. The controller stores only its SHA-256. Always over TLS. |
| Install code | `GET /i/{code}` | The code in the path, returned once by `POST /admin/enrollment-installers` | Expires after 15 minutes and stops with its installer. Held only in memory. Reads the script, which holds the installer key. |
| Mesh peer | Every `mesh` route | The tunnel's WireGuard peer key, resolved to an enrolled device and deployment | Unknown or revoked peers are refused and disconnected. A body's `device_id`, key or deployment is a claim checked against the peer, never the credential. |
| Metrics bearer | `/metrics` | `Authorization: Bearer <metrics token>` | Route exists only when a token is configured. |
| Notifications bearer | `/v1/notifications` | `Authorization: Bearer <notifications token>` | Route exists only when `--notifications-token-file` is configured (minimum 24 bytes). Never returns serials, raw evidence, or user identities. |

Device Ed25519 signing keys authenticate evidence and results inside bodies. They
are separate from the mesh peer key and from chain commitments.

## Conventions

### Content type and size

Request bodies are `application/json` and must hold exactly one JSON object.
Trailing content, a wrong content type and, for most routes, unknown fields are
`400`. Each route enforces a byte limit (for example 16 KiB for revocation and
retirement, 64 KiB for inventory and diagnostic results, 400 KiB for evidence) and answers
`413` when it is exceeded where the handler can tell. Query strings are refused
on routes that take none.
Responses carry `Cache-Control: no-store`.

### Deployment scope

Console reads take `deployment_id` as a required query parameter and writes take it
as optional. The value must be the controller's own deployment: another
deployment is `403 selected deployment is not available`, a missing, malformed
or repeated one is `400`. Unlisted query keys are `400`.

### Pagination

List routes use keyset pagination, ordered by identifier, with no offsets.
`limit` is an integer from 1 to 100 written without leading zeros (default 50).
`after` is the last identifier already seen. A page returns `next_after`, which is
`null` on the last page. Out-of-range, zero-padded, repeated or unknown parameters are
`400 invalid device query`; an empty page is never used to mean an error.

### Errors

There are two shapes, and clients must handle both.

1. **Plain text.** Console, admin, fixture and most mesh-adjacent handlers use
   `http.Error`: a short lowercase message in a `text/plain` body. The message is
   a diagnostic for people, not a stable code, except where a route lists codes.
2. **JSON rejection bodies.** Enrollment answers
   `{"schema_version":"device-audit.enrollment-error.v1","reason":"<code>"}`.
   Federated, diagnostic and evidence mesh routes answer a receipt with a
   `rejected` status and a `reason` code from the table below. Overload answers
   `{"error":"overloaded","class":"...","cause":"..."}` with `Retry-After`.

| Status | Meaning here |
| --- | --- |
| `400` | Malformed body, unknown field, bad query, bad identifier or rejected contract validation. |
| `401` | No session, or the session ended (`authentication required`). Browser navigations are redirected to `/auth/login` instead. |
| `403` | Wrong role, stale administrator session, CSRF or Origin mismatch, foreign deployment, or (mesh) an unauthorized peer, key or signature. |
| `404` | Unknown device, record or route. |
| `409` | State conflict: replay, expiry, repeated version, revoked or retired device, or a lost optimistic-concurrency check. |
| `413` | Body over the route's limit. |
| `422` | Model artifact digest or purpose refused. |
| `500` | A stored reference failed an integrity check, or an internal fault. |
| `503` | Storage or a dependency is unavailable, or admission refused the request under load. Nothing was committed unless the route says a lost commit is uncertain; repeat the request to confirm. |

Rejection reason codes used by enrollment and mesh routes: `invalid_signature`,
`key_mismatch`, `payload_digest_mismatch`, `replay`, `expired`,
`future_timestamp`, `unknown_device`, `revoked_key`, `deployment_mismatch`,
`bootstrap_invalid`, `challenge_expired`, `challenge_reused`,
`enrollment_conflict`, `unauthorized_peer`, `storage_unavailable` and
`invalid_payload`. `/v1/evidence` maps `unauthorized_peer`, `deployment_mismatch`
and `key_mismatch` to `403`, `invalid_payload` to `400`, `storage_unavailable` to
`503`, and every other reason to `409`. A rejected evidence request still
returns a signed acknowledgement; if that cannot be signed the body is plain
text and the device must keep its signed envelope and retry.

### Version compatibility

- Every JSON body names a `schema_version` such as `device-audit.device-state.v1`.
  The suffix is the major version. A reader accepts only versions it knows and
  refuses the rest. Controllers advertise additive capabilities such as
  `component_part_number`, `installer_token_request_v2` and `installer_device_name_v1` in the
  comma-separated `X-Device-Audit-Capabilities` response header on enrollment
  discovery, enrollment admission, and accepted evidence responses. Their JSON
  bodies stay unchanged for strict existing readers.
- The fixture API accepts `device-audit.v1` only (see `telemetry-invalid`).
  Device telemetry on the wire is `device-audit.telemetry.v2`, inside a signed
  evidence envelope.
- An endpoint names its build in the `X-Device-Audit-Agent-Version` header on
  `POST /v1/evidence`. `device-state.v1` returns the last one as
  `agent_version` and omits it for an agent that never sent one.
- Mesh model download carries its version in the path (`/v1/models/active`).
  Console JSON routes under `/console/api` carry it in the body, not the path.
- A change that removes or retypes a field, changes a unit or changes meaning
  needs a new `schema_version` and new shared fixtures before the handler
  changes (see [contract conformance](../../packages/contracts/conformance-v1.md)).
  Adding a field to a response is not treated as breaking, so clients must
  ignore fields they do not know. Requests are stricter: unknown fields are
  rejected on routes that decode with unknown-field checking.
- Nullable measurements stay `null` with a `missing_reason`, never `0`.
  Units are explicit on every metric.
- The schemas for each body are the Go types and JSON Schemas listed in the
  [contract index](../../packages/contracts/README.md). Wire changes are
  published there first.

## Route reference

Columns: method; path; listener; authentication; success status; error statuses
beyond the shared `401` and `403` rules above; and evidence. `executed:` lists
every status the route answered in the test run, followed by the checked
examples below that cover it. Console pages also answer `302` to an
unauthenticated browser. `listed` means nothing ran the route.

### Health, readiness and metrics

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/healthz` | console | none | 200 JSON; `503` with `status: degraded` when a configured dependency fails | none | executed: 200 · examples: `healthz` |
| GET | `/readyz` | console | none | 200 `{"status":"ready","dependencies":{…}}` | 503 `not_ready` | executed: 200 |
| GET | `/metrics` | console | metrics bearer | 200 `text/plain; version=0.0.4` | 401 with `WWW-Authenticate` | executed: 200 401 |
| GET | `/v1/notifications` | console | notifications bearer | 200 `device-audit.notifications.v1` ordered event page (`after`, `limit`) | 400 invalid query; 401 with `WWW-Authenticate`; 503 | executed: 200 400 401 |
| GET | `/console/api/alerts` | console | viewer | 200 `device-audit.alerts.v1` cursor page (`state`, `severity`, `kind`, `device`, `after`, `limit`); `controller_ops` visible to admins only | 400 invalid query; 403 foreign deployment or viewer requesting `controller_ops`; 503 | executed: 200 400 401 403 |
| POST | `/console/api/alerts/{id}/acknowledge` | console | fresh admin + same-origin CSRF | 200 `device-audit.alert-acknowledge.v1` (idempotent on already-acknowledged open alert) | 400 invalid ID or body; 404 unknown alert; 409 already resolved; 503 | executed: 400 401 403 404 |
| GET | `/console/api/ops/health` | console | admin session | 200 JSON snapshot | 503 | executed: 200 401 403 |

### Fixture API (loopback only, unauthenticated)

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/v1/telemetry` | console | none | 202 | 400 invalid body; 503 device limit | executed: 202 400 503 · examples: `telemetry-accepted`, `telemetry-invalid`, `telemetry-device-limit` |
| GET | `/v1/devices/{id}` | console | none | 200 | 404 | executed: 200 404 · examples: `device-read`, `device-unknown` |

### Sign-in and administration

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/auth/login` | console | none | 302 to the identity provider | 400 `invalid login return path`; 500 | listed |
| GET | `/auth/callback` | console | none (login cookie and `state`) | 303 to the original page | 400 `provider_error`, `missing_state_or_code` and other login rejections | executed: 400 |
| GET | `/auth/session` | console | session | 200 JSON | 401 | executed: 200 401 · examples: `auth-session` |
| POST | `/auth/logout` | console | session, CSRF | 303 to `/signed-out` for forms, 204 for `Accept: application/json` | 401, 403, 503 | executed: 204 303 401 |
| GET | `/signed-out` | console | none | 200 Next app shell | 502 when the Next process is unavailable | listed |
| GET | `/admin/role-bindings` | console | admin session | 200 JSON | 503 | executed: 200 401 403 · examples: `role-bindings`, `role-bindings-forbidden` |

### Console pages and exports

The Next.js app shell is public: it contains no protected data and checks the
session before rendering a view. Its data comes from the `/console/api/views/*`
JSON read models, which require a session, and the existing form posts. A
controller without a configured UI origin answers `503` for the shell.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/console` | console | none (shell); session for its data | 200 Next app shell | 502 when the Next process is unavailable | listed |
| GET | `/console/{path...}` | console | none (shell); session for its data | 200 Next app shell | 502 when the Next process is unavailable | listed |
| GET | `/_next/{path...}` | console | none | 200 compiled Next asset | 404 | listed |
| GET | `/favicon.ico` | console | none | 200 icon | 404 | listed |
| GET | `/console/api/views` | console | viewer | 200 JSON dashboard read model with fleet-wide `Subsystems` and per-row `Condition.Subsystems` | 401 | executed: 200 401 |
| GET | `/console/api/views/devices` | console | viewer | 200 JSON enrolled-device list | 401 | executed: 200 401 |
| GET | `/console/api/views/devices/{device}` | console | viewer | 200 JSON device detail with `Detail.Condition` | 401, 404 | executed: 200 401 |
| GET | `/console/api/views/devices/{device}/history` | console | viewer | 200 JSON history | 401, 404 | executed: 200 401 |
| GET | `/console/api/views/devices/{device}/predictions` | console | viewer | 200 JSON predictions | 401, 404 | executed: 200 401 |
| GET | `/console/api/views/devices/{device}/diagnostics` | console | viewer | 200 JSON diagnostics | 401, 404 | executed: 200 401 |
| GET | `/console/api/views/devices/{device}/lifecycle` | console | admin | 200 JSON lifecycle analysis | 401, 403, 404 | executed: 200 401 403 |
| GET | `/console/api/views/federated` | console | viewer | 200 JSON round list | 401, 503 | executed: 401 503 |
| GET | `/console/api/views/federated/{round}` | console | viewer | 200 JSON round detail | 401, 404, 503 | executed: 401 503 |
| GET | `/console/api/views/fleet` | console | viewer | 200 JSON fleet read model | 401 | executed: 200 401 |
| GET | `/console/api/views/insights` | console | viewer | 200 JSON hardware insights read model | 400 bad filter; 401; 503 | executed: 200 400 401 |
| POST | `/console/api/fleet/reliability` | console | viewer + same-origin CSRF | 200 `device-audit.fleet-reliability.v1` report for a strict `device-audit.fleet-reliability-request.v1` body (4 KiB limit) | 400 invalid request; 401; 403; 409 rollups pending for the window; 422 more than one million device-days or a report over 8 MiB; 503 disabled or unavailable | executed: 401 503 |
| GET | `/console/api/views/workflows` | console | viewer | 200 JSON workflow read model | 401 | executed: 200 401 |
| GET | `/console/api/views/access` | console | admin | 200 JSON role bindings | 401, 403 | executed: 200 401 403 |
| GET | `/console/api/views/audit-manifests` | console | admin | 200 JSON manifest list | 401, 403, 503 | executed: 200 401 403 |
| GET | `/console/api/views/audit-manifests/{manifest}` | console | admin | 200 JSON manifest detail | 401, 403, 404 | executed: 200 401 403 |
| POST | `/console/devices/{device}/diagnostics` | console | fresh admin, form | 303 back to the page | 400 `invalid diagnostic request` | executed: 401 403 |
| POST | `/console/devices/{device}/diagnostics/{assignment}/cancel` | console | fresh admin, form | 303 | 400 | executed: 401 403 |
| POST | `/console/devices/{device}/lifecycle` | console | fresh admin, form | 303 | 400 `invalid lifecycle form` | executed: 401 403 |
| GET | `/console/exports/devices/{device}/lifecycle` | console | admin | 200 bounded JSON attachment | 400 bad query; 403; 404; 500; 503 | executed: 401 403 |
| GET | `/console/exports/audit-manifests` | console | admin | 200 bounded JSON attachment | 400 bad query; 403; 404; 500; 503 | executed: 200 401 403 |

#### Condition fields in the dashboard and device reads

The server grades every condition field with `condition-rules.v1`
(`packages/health/condition.go`); the browser does not apply thresholds.

- Signals. A device's active signals are the degraded or critical findings of
  its latest `condition.v1` block plus latest-sample checks on
  `thermal_throttle_percent` (degraded from 1%, critical from 25%),
  `disk_used_percent`, `temperature_c` and `gpu_temperature_c`, and GPU
  utilization of 90% or more. CPU is flagged only by `thermal_throttle`. RAM is
  flagged only by `corrected_memory_errors` (degraded when any) and
  `uncorrected_memory_errors` (critical when any). `cpu_load` and
  `memory_pressure` are not dashboard signals. They remain sustained-window
  findings in the device predictions view and fleet reliability causes.
- Subsystems. The keys are `battery`, `storage`, `disk`, `ram`, `cpu`,
  `thermal` and `gpu`. `Reported` means the sample has any reading for the
  subsystem. `Checked` means it has the reading the subsystem is graded from:
  the throttle metric for `cpu` and a memory error counter for `ram`. For the
  other keys `Checked` equals `Reported`. `Status` is `critical` or `degraded`
  when a mapped signal is active, `healthy` when the reading was checked and no
  signal is active, and `unknown` otherwise. `TopSignal` is the label of the
  worst active mapped signal.
- `GET /console/api/dashboard/overview` counts `subsystems[]`
  (`reporting`, `checked`, `flagged`, `critical`, `degraded`, `average`) over
  every scanned device, not only the 12 roster rows, and omits subsystems that no
  device reports. Each `rows[]` entry carries `activeSignals`,
  `flaggedSubsystems` and `reportingSubsystems`. These are always arrays, and
  may be empty.
- `GET /console/api/views/devices/{device}` adds `Detail.Condition`: `Reported`,
  `Status`, `BatteryHealth`, `Wear` (worst NVMe percentage used),
  `ActiveSignals[]`, `MemoryErrors` (`WindowHours`, `Corrected`, `Uncorrected`;
  null when the endpoint sent no memory block, and a null count was not
  readable) and `Subsystems[]`. List rows omit it.
- Device `Sensors[]` also list `GPU temperature`, `CPU thermal throttle`,
  `Network received` and `Network sent`. Byte rates keep `Value` in
  `bytes_per_second` and add `Display`, such as `1.53 MB/s`.

Exports are bounded and mark expired evidence; the limits and the browser-free
tests are in [console exports](../validation/console-exports-131.md).

### Device and fleet reads

The dashboard overview uses the console's configured deployment and accepts no
query parameters. Inventory, hardware identity, lifecycle history, and fleet reads accept an
optional `deployment_id` that must match the configured deployment when supplied.
The other device reads require `deployment_id`.


`GET /console/api/hardware-identity?device_id=<id>` returns the latest
`received_at`, `system`, `components`, `incomplete_types` and up to 100
`changes` in reverse observation order. Each change names the component ID,
kind (installed, removed or replaced) and `seen_at` in UTC. The first report
records installed parts. A viewer receives `serials_withheld: true` and no
serial fields. An administrator receives `serials_withheld: false` and the
current serial objects. An unchanged report leaves the timestamp alone.

Only administrators receive the `schedule` object on the part-price status
request. Its `state` is `disabled`, `idle`, `running`, `paused_bad_key`,
`paused_quota`, `budget_exhausted` or `unavailable` (ledger unreadable).
`daily_used` counts scheduled provider attempts across the deployment since
midnight UTC. Ignore that count when the ledger is unavailable. The last run
and reason describe this controller process. Before its first run,
`last_run_at` is null and `last_reason` is empty. A successful run clears
the reason. A stopped run reports a provider reason, `busy`,
`budget_exhausted` or `unavailable`.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/console/api/assistant` | console | viewer | 200 availability flag | 400 query; 401 | executed: 200 401 |
| POST | `/console/api/assistant` | console | viewer + same-origin CSRF | 200 explanation and server-owned source links | 400 input; 401; 403 admin-only surveys; 404 unknown device; 429 busy; 502 provider; 503 disabled or missing data | executed: 401 503 |
| GET | `/console/api/component-library` | console | viewer | 200 current and historical components and trends, with members for a single `id` | 400 bad filter; 401; 404 missing entry; 503 unavailable | executed: 400 401 503 |
| POST | `/console/api/component-library/price` | console | fresh admin + same-origin CSRF | 204 manual price saved | 400 invalid input; 401; 403; 503 unavailable | executed: 400 401 403 |
| POST | `/console/api/component-library/price/remove` | console | fresh admin + same-origin CSRF | 204 manual price removed | 400 invalid input; 401; 403; 503 unavailable | executed: 400 401 403 |
| GET | `/console/api/part-prices` | console | viewer | 200 enabled flag, supported_markets when enabled, plus optional admin provider-health reason (bad_key, quota, network, response_shape) and last_success (RFC3339), plus admin-only schedule (enabled, market, state, daily_used, daily_budget, last_run_at as nullable RFC3339, last_reason) | 400 query; 401 | executed: 200 401 |
| POST | `/console/api/part-prices` | console | viewer + same-origin CSRF | 200 sourced part listings with estimate, expires_at and an optional low, typical and high bracket | 400 JSON reason (`invalid_part`, `unsupported_market` with `supported_markets`); 401; 403; 429 `busy`; 502 admin readiness code (`bad_key`, `quota`, `network`, `response_shape`) or viewer `unavailable`; 503 `disabled` | executed: 401 503 |
| GET | `/console/api/part-prices/fleet` | console | viewer | 200 catalog part numbers with stored market estimates and supported_markets, optionally filtered by device_id; never calls a provider | 400 JSON reason (`invalid_part`, `unsupported_market` with `supported_markets`); 401; 503 `disabled` or `unavailable` | executed: 401 503 |
| POST | `/console/api/part-prices/fleet` | console | admin + same-origin CSRF | 200 parts priced in this batch (at most 6) and parts remaining; accepts optional `device_id` and sends only maker, part number and market | 400 JSON reason (`invalid_part`, `unsupported_market` with `supported_markets`); 401; 403; 429 `busy`; 502 readiness code (`bad_key`, `quota`, `network`, `response_shape`); 503 `disabled` or `unavailable` | executed: 401 403 503 |
| GET | `/console/api/hardware-identity` | console | viewer | 200 system, components and recent changes | 400 invalid query; 401; 403 scope; 404 no snapshot; 503 unavailable | executed: 400 401 404 |
| GET | `/console/api/condition-plan` | console | viewer | 200 condition-plan.v1 actions and wear projections; optional `group_id`, `manufacturer`, `horizon` (date, default: end of the next financial year) and `currency` (`INR`, `USD`, `GBP`, `EUR`, admin only: adds device costs and a budget from saved lifecycle costs and stored part prices) | 400 filter, horizon or currency; 401; 403 currency without admin; 503 unavailable | executed: 401 503 |
| GET | `/console/api/replacement-budget` | console | admin | 200 lifecycle budget estimate | 400 inputs; 401; 403; 422 select cohort; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/replacement-budget` | console | admin + same-origin CSRF | 200 estimate with admin-reviewed quotes | 400 invalid quote; 401; 403; 422 out of scope; 503 unavailable | executed: 400 401 403 |
| GET | `/console/api/peripheral-surveys` | console | admin | 200 survey response counts and condition trends | 400 query; 401; 403; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/peripheral-surveys` | console | fresh admin + same-origin CSRF | 201 `{"cycles":[...]}` scheduled survey cycles | 400 inputs; 401; 403; 422 unavailable device; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/peripheral-surveys/reviews` | console | fresh admin + same-origin CSRF | 201 review recorded; 204 identical repeat | 400 input; 401; 403; 404 no such response; 409 different decision recorded; 422 not a reported problem; 503 unavailable | executed: 401 403 503 |
| GET | `/console/api/performance-feedback` | console | admin | 200 active schedules, 30-day and previous rating summaries, reasons, models and up to 200 devices, lowest rated first | 400 query; 401; 403; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/performance-feedback` | console | fresh admin + same-origin CSRF | 201 `{"id":"..."}`. Send `all_devices` or 1 to 100 `devices`, with `open_hours` (1 to 168) to ask once now or `every_days` (1 to 90) and up to 6 `times` to repeat | 400 inputs; 401; 403; 409 too many schedules; 422 unavailable device; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/performance-feedback/stop` | console | fresh admin + same-origin CSRF | 204 stopped; earlier answers stay | 400 input; 401; 403; 404 unknown schedule; 503 unavailable | executed: 401 403 503 |
| GET | `/console/api/agent-updates` | console | admin | 200 served agent version, policy, counts and up to 200 devices with an older agent | 400 query; 401; 403; 503 unavailable | executed: 401 403 503 |
| PUT | `/console/api/agent-updates` | console | fresh admin + same-origin CSRF | 204 saved. Send `automatic`, and with `automatic: false` optionally the `approve` version. Send `window_utc` separately as `HH:MM-HH:MM` or an empty string to clear | 400 input; 401; 403; 409 version not served; 503 unavailable | executed: 401 403 503 |
| POST | `/console/api/agent-updates/retry` | console | fresh admin + same-origin CSRF | 204 devices that had trouble may try again | 401; 403; 503 unavailable | executed: 401 403 503 |
| GET | `/console/api/dashboard/overview` | console | viewer | 200 dashboard snapshot for this deployment | 400 query; 401; 503 read unavailable | executed: 200 400 401 |
| GET | `/console/api/devices` | console | viewer | 200 page | 400 invalid query; 403 foreign deployment; 503 | executed: 200 400 401 403 · examples: `console-devices-page`, `console-devices-last-page`, `console-unauthenticated`, `console-invalid-query`, `console-foreign-deployment` |
| GET | `/console/api/devices/{id}` | console | viewer | 200 device state | 400; 403; 404 `device not found`; 503 | executed: 200 401 404 · examples: `console-device-detail`, `console-device-unknown` |
| GET | `/console/api/devices/{id}/history` | console | viewer | 200 | 400; 403; 404; 503 | executed: 200 400 401 403 |
| GET | `/console/api/devices/{id}/predictions` | console | viewer | 200 | 400; 403; 404; 500 evidence integrity; 503 | executed: 200 401 |
| GET | `/console/api/devices/{id}/predictions/latest` | console | viewer | 200 | 400; 403; 404; 500; 503 | executed: 200 401 404 |
| GET | `/console/api/devices/{id}/forecast` | console | viewer | 200 | 400; 403; 404; 503 | executed: 200 401 |
| GET | `/console/api/devices/{id}/inventory` | console | viewer | 200 inventory record; optional `revision` | 400; 403; 404; 503 | executed: 200 401 404 |
| PUT | `/console/api/devices/{id}/inventory` | console | fresh admin | 201 record | 400; 404; 409 revision conflict or revoked device; 503 | executed: 400 401 403 |
| PUT | `/console/api/devices/{id}/name` | console | fresh admin | 200 [device name](../../packages/contracts/device-name-v1.md) | 400 invalid name; 404 unknown device; 409 name taken; 503 | executed: 200 400 401 403 404 409 |
| POST | `/console/api/device-groups` | console | fresh admin | 200 changed and unchanged counts | 400; 404 unknown device; 409 revoked device; 503 | executed: 400 401 403 |
| GET | `/console/api/devices/{id}/lifecycle-history` | console | viewer | 200 | 400; 404; 503 | executed: 200 401 404 |
| GET | `/console/api/devices/{id}/forecast-diagnostics` | console | viewer | 200 trace | 400; 403; 404; 503 | executed: 200 401 |
| GET | `/console/api/devices/{id}/diagnostics/assignments` | console | viewer | 200 page | 400; 403; 503 | executed: 200 401 |
| GET | `/console/api/fleet/devices` | console | viewer | 200 page | 400; 403; 503 | executed: 200 401 |
| GET | `/console/api/fleet/diagnostics` | console | viewer | 200 page | 400; 403; 503 | executed: 200 401 |

### Device lifecycle and revocation

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/devices/{id}/revocation` | console | fresh admin | 201 new record; 200 repeat returns the original | 400; 404 `enrolled device not found`; 409 retired or no revocation record; 503 uncertain | executed: 200 201 400 401 403 404 · examples: `revocation-created`, `revocation-repeated`, `revocation-forbidden-viewer`, `revocation-forbidden-csrf`, `revocation-unknown-device` |
| POST | `/console/api/devices/{id}/retirement` | console | fresh admin | 201; 200 repeat | 400; 404; 409 state does not allow; 503 | executed: 400 401 403 |
| POST | `/console/api/devices/{id}/removal` | console | fresh admin | 201; 200 repeat | 400; 404; 409; 503 | executed: 400 401 403 |

The retirement and removal bodies are read by the [device lifecycle contract](../../packages/contracts/device-lifecycle-v1.md): a repeated, differently cased, unknown or null key, or trailing data, is `400` and writes nothing.

### Evidence, assessments and fleet analysis

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/audit-evidence` | console | fresh admin | 201 stored; 200 existing | 400; 403 wrong scope; 404; 409; 413; 500; 503 | executed: 400 401 403 |
| GET | `/console/api/audit-evidence/{id}` | console | viewer | 200 metadata | 400; 404; 503 | executed: 200 401 404 |
| GET | `/console/api/audit-evidence/{id}/content` | console | admin | 200 JSON with a `Repr-Digest` header | 400; 403 wrong scope; 404; 410 once retention expired the content (read the tombstone); 500; 503 | executed: 200 401 403 |
| GET | `/console/api/audit-evidence/{id}/tombstone` | console | viewer | 200 | 404 | executed: 401 404 |
| POST | `/console/api/devices/{id}/lifecycle-recommendations` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | executed: 400 401 403 |
| POST | `/console/api/devices/{id}/sustainability-assessments` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | executed: 400 401 403 |
| POST | `/console/api/devices/{id}/longevity-estimates` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | executed: 400 401 403 |
| POST | `/console/api/fleet/component-cohorts` | console | fresh admin | 200 | 400; 503 | executed: 400 401 403 |
| POST | `/console/api/fleet/component-batch-recommendations` | console | fresh admin | 200 | 400; 503 | executed: 400 401 403 |

### Diagnostics

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/diagnostics/assignments` | console | fresh admin | 201 new; 200 deduplicated | 400; 403; 409; 413; 503 | executed: 400 401 403 |
| POST | `/console/api/diagnostics/assignments/{id}/cancel` | console | fresh admin | 200 | 400 body must be empty or `{}`; 404; 409; 503 | executed: 401 403 404 |
| GET | `/console/api/diagnostics/assignments/{id}` | console | viewer | 200 | 404; 503 | executed: 200 401 404 |
| POST | `/console/api/devices/{id}/forecast-diagnostics` | console | fresh admin | 201 or 200 | 400; 409; 503 | executed: 200 401 403 |

### Model registry

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/models` | console | fresh admin | 201 artifact record | 400; 403 key or signature; 409 version conflict; 413; 422; 503 | executed: 400 401 403 |
| GET | `/console/api/models/{version}` | console | viewer | 200 | 404 | executed: 200 401 404 |
| GET | `/console/api/models/{version}/artifact` | console | admin | 200 `application/octet-stream` | 404 | executed: 200 401 403 |
| POST | `/console/api/models/{version}/evaluation` | console | fresh admin | 201 or 200 | 400; 409; 503 | executed: 401 403 |
| GET | `/console/api/models/{version}/evaluation` | console | viewer | 200 | 404 | executed: 200 401 |
| POST | `/console/api/models/{version}/promotion` | console | fresh admin | 201 or 200 | 409 not approved or not a candidate; 503 | executed: 401 403 |
| GET | `/console/api/models/{version}/promotion` | console | viewer | 200 | 404 | executed: 200 401 |
| GET | `/console/api/models/{version}/forecast-source` | console | viewer | 200 | 404 | executed: 200 401 |
| GET | `/console/api/model-references` | console | viewer | 200 | 503 | executed: 200 401 |
| PUT | `/console/api/model-references/{slot}` | console | fresh admin | 200 or 201 | 400; 409; 503 | executed: 400 401 403 |

### Audit manifests and chain anchors

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/audit-manifests` | console | fresh admin | 201 new; 200 existing | 400; 409; 413; 500; 503 | executed: 400 401 403 |
| GET | `/console/api/audit-manifests/{id}` | console | admin | 200 | 404 `manifest_not_found` | executed: 200 401 403 404 |
| GET | `/console/api/audit-manifests/{id}/verification` | console | admin | 200 report | 404; 409 | executed: 200 401 403 |
| GET | `/console/api/audit-manifests/{id}/commitment` | console | viewer | 200 public commitment | 404 | executed: 200 401 |
| POST | `/console/api/audit-manifests/{id}/anchor` | console | fresh admin | 202 submitted | 400 body not allowed; 409 `anchor_conflict` or refused; 503 retryable | executed: 202 401 403 |
| GET | `/console/api/audit-manifests/{id}/anchor` | console | admin | 200 anchor record | 404 `anchor_not_requested` | executed: 200 401 403 404 |
| GET | `/console/api/audit-manifests/{id}/anchor/verification` | console | admin | 200 verdict | 404; 503 until verification is configured | executed: 401 403 |

An anchor is a commitment record. A `pending` or `submitted` verdict is not
finality, and a `verified` verdict proves integrity of the committed bytes, not
that the endpoint's evidence was true. Release finality is not established:
see [chain evidence limits](../requirements.md#chain-lifecycle-and-service).

### Enrollment

Every enrollment and installer route needs TLS and refuses query strings.
Installer onboarding is described in the
[installer contract](../../packages/contracts/enrollment-installer-v1.md).

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/admin/bootstrap-tokens` | console | fresh admin | 201 token | 400 `invalid_payload`; 403 other rejections including `tls_required`; 409 `enrollment_conflict`; 503 | executed: 400 401 403 |
| POST | `/v1/enrollment/challenges` | console | bootstrap bearer | 200 challenge | 400 `invalid_payload`; 403 `bootstrap_invalid` and other rejections, including a device ID that does not match an installer token's key; 409; 503 | executed: 403 |
| POST | `/v1/enrollment` | console | bootstrap bearer | 201 accepted | 400 `invalid_payload`; 403 including `challenge_expired` and signature failures; 409 `challenge_reused` or `enrollment_conflict`; 503 | executed: 403 |
| GET | `/v1/enrollment/discovery` | console | none | 200 `enrollment-discovery.v1` with the deployment's SHA-256 and `X-Device-Audit-Capabilities` header | 400 query string; 403 `tls_required` | executed: 200 |
| POST | `/v1/enrollment/installer-tokens` | console | installer bearer and signed v2 key proof, or deprecated v1 with bearer only unless disabled | 201 one-use `bootstrap-token.v1` or (v2 only) 200 recovered `enrollment-accepted.v1` | 400 `invalid_payload`, 403 `bootstrap_invalid`, `invalid_signature`, `deployment_mismatch`, `installer_revoked`, `installer_expired` or `installer_exhausted`, 409 `enrollment_conflict` or `device_name_taken`, 503 | executed: 403 |
| GET | `/v1/enrollment/install.sh` | console | installer bearer | 200 `text/x-shellscript`: the Linux and macOS onboarding script with this installer's config, the current controller addresses and CA, and the SHA-256 of each agent the controller serves. Spends no use | 401 no bearer; 403 `bootstrap_invalid`, `installer_revoked`, `installer_expired` or `installer_exhausted`; 409 `enrollment_settings_required`; 503 | executed: 401 |
| GET | `/i/{code}` | console | install code | 200 the same script as `/v1/enrollment/install.sh`, for the `install_code` returned with a new installer. The code works for 15 minutes or until the controller restarts | 403 `installer_revoked` or `installer_expired`; 404 unknown or expired code; 409 `enrollment_settings_required`; 429 after 300 wrong codes in a minute; 503 | executed: 404 |
| GET | `/v1/enrollment/agents/{file}` | console | none | 200 the `endpoint-agent-<os>-<arch>` binary from `--agent-dir` (`linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`); the script checks it against the SHA-256 it was rendered with | 404 a platform the controller does not serve | executed: 404 |
| GET | `/v1/enrollment/mesh-delivery` | console | installer bearer | 200 the `mesh_delivery` object that `enrollment-accepted.v1` carries, for an identity admitted without it. Its address holds the mesh PSK | 403 `bootstrap_invalid`, `installer_revoked` or `installer_expired` (spends no use, so a used-up installer still answers); 404 `mesh_delivery_unavailable` when the controller runs without a mesh server; 503 | executed: 403 |
| GET | `/admin/enrollment-progress` | console | admin | 200 JSON booleans `mesh_configured`, `endpoint_reported`, `deployment_ca_included` | 503 storage unavailable | executed: 200 401 403 |
| GET | `/admin/enrollment-settings` | console | admin | 200 `enrollment-settings.v1` | 404 `enrollment_settings_required` without saved settings or a valid `--public-origin` (default sole origin, null CA) | executed: 401 403 404 |
| PUT | `/admin/enrollment-settings` | console | fresh admin | 200 saved settings | 400 `invalid_payload` or `ca_pem_too_large` (combined CA over 16 KiB); 503 | executed: 400 401 403 |
| GET | `/admin/enrollment-installers` | console | admin | 200 `enrollment-installer-list.v1`, newest first, without keys | 503 | executed: 200 401 403 |
| POST | `/admin/enrollment-installers` | console | fresh admin | 201 `enrollment-installer-issued.v1`; the only response that carries the key. With a private deployment CA it adds `tls_pin_sha256`, the base64 SHA-256 of the controller certificate's public key, which the console's `curl --pinnedpubkey` command pins | 400 `invalid_payload` or `ca_pem_too_large`; 409 `enrollment_settings_required` without saved settings or a valid `--public-origin`; 503 | executed: 400 401 403 |
| POST | `/admin/enrollment-installers/{id}/revocation` | console | fresh admin | 200 revoked installer; repeating keeps the first revocation | 400 malformed ID; 404; 503 | executed: 401 403 404 |
| GET | `/admin/enrollment-setup/windows` | console | admin | 200 `DeviceAuditSetup.exe` (when local file is configured) or 302 redirect to the configured release URL | 404 local file missing | executed: 302 401 403 |

### Device mesh routes

An endpoint with the `hardware_identity_v1` capability advertised by the
controller can post [hardware identity v1](../../packages/contracts/hardware-identity-v1.md)
as `application/json` to `/v1/hardware-identity`. The mesh peer determines the
device. The body is limited to 512 KiB. The route takes no query parameters,
returns no serials, and uses the mesh ingestion admission limit.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/v1/evidence` | mesh | mesh peer, signed envelope | 200 signed acknowledgement | 400; 403; 409 replay or expired; 500 unsigned; 503 | executed: 400 403 |
| POST | `/v1/identity/signing-rotation` | mesh | mesh peer | 200 receipt | 400; 403; 409; 503 | executed: 403 |
| POST | `/v1/identity/network-rotation/challenges` | mesh | mesh peer | 200 | 400; 403; 503 | executed: 403 |
| POST | `/v1/identity/network-rotation` | mesh | mesh peer | 200 receipt | 400; 403; 409; 503 | executed: 400 |
| POST | `/v1/federated/updates` | mesh | mesh peer, signed update | 201 new; 200 repeat | 400; 403; 409 `update_conflict`, `incompatible_update`, `replay`, `expired`; 413; 503 | executed: 400 403 |
| POST | `/v1/hardware-identity` | mesh | mesh peer | 204 accepted or identical snapshot | 400 invalid; 403; 413 oversized; 503 unavailable | executed: 400 403 |
| GET | `/v1/peripheral-survey` | mesh | mesh peer | 200 open survey; 204 none | 400 query; 403; 503 | executed: 204 403 |
| POST | `/v1/peripheral-survey` | mesh | mesh peer | 201 accepted; 204 identical retry | 400 input; 403; 404 unavailable; 409 answered; 503 | executed: 400 403 |
| GET | `/v1/performance-feedback` | mesh | mesh peer | 200 [open questions](../../packages/contracts/performance-feedback-v1.md), possibly none | 400 query; 403; 503 | executed: 200 403 |
| POST | `/v1/performance-feedback` | mesh | mesh peer | 201 accepted; 204 identical retry | 400 input; 403; 404 closed; 409 answered; 503 | executed: 400 403 |
| POST | `/v1/agent-update` | mesh | mesh peer | 200 [offer of a signed release](../../packages/contracts/agent-release-v1.md); 204 nothing to install now | 400 input; 403; 413; 503 | executed: 400 403 |
| GET | `/v1/agent-update/agents/{target}` | mesh | mesh peer | 200 or 206 agent bytes of the signed release | 403; 404 no signed release or target; 416 range; 503 | executed: 403 404 |
| POST | `/v1/diagnostics/poll` | mesh | mesh peer | 200 assignments | 400; 403 `revoked_key`; 413; 503 | executed: 400 403 |
| POST | `/v1/diagnostics/results` | mesh | mesh peer, signed result | 201 new; 200 repeat | 400; 403; 404 `assignment_not_found`; 409; 413; 503 | executed: 400 403 |
| GET | `/v1/models/active` | mesh | mesh peer | 200 metadata | 404; 503 | executed: 200 403 |
| GET | `/v1/models/active/artifact/{sha256}` | mesh | mesh peer | 200 artifact bytes | 404; 503 | executed: 403 404 |

The mesh rows ran through the real mesh mux with a recorded tunnel peer (as
the mesh tests do), not over a Tailcat tunnel. An unadmitted peer is refused,
an admitted peer's malformed body is `400`, and an admitted peer reads the active
model metadata. No signed envelope, update, assignment result or rotation was
accepted, so the success statuses in those rows are read from the code only.
Mesh bodies are the signed contract types in
[envelopes](../../packages/contracts/envelopes-v1.md),
[federated](../../packages/contracts/federated-v1.md),
[diagnostics](../../packages/contracts/diagnostics-v1.md),
[identity rotation](../../packages/contracts/identity-rotation-v1.md) and
[model download](../../packages/contracts/model-download-v1.md). Signing keys
and a tunnel are needed to produce valid ones, so no mesh example is run.

## Examples checked against the handlers

Each block marked `api-example` is compared with the real handler response.
The test normalizes RFC 3339 timestamps and 64-digit hexadecimal digests, so
those values vary between runs. Everything else is exact. Blocks marked
`api-request` are sent unchanged. The console examples run against a test
deployment `deployment:enrollment-test` over PostgreSQL with sessions created
in the test, not through a real identity provider.

### Fixture telemetry

Request `POST /v1/telemetry`:

<!-- api-request: telemetry -->
```json
{"schema_version":"device-audit.v1","device_id":"demo-device","collected_at":"2026-10-13T06:00:00Z","source":"fixture","metrics":{"cpu_percent":12.5}}
```

Response `202`. `health` stays `unknown`; no model produced a forecast.
`evidence_digest` is a SHA-256 of the normalized body, not a signature.

<!-- api-example: telemetry-accepted status=202 -->
```json
{
  "evidence_digest": "14400a6d9119f69f260794ffb658d6a420357b1a54984289ad0ca1e8fa916c20",
  "health": "unknown",
  "received_at": "2026-11-30T12:43:18.459012187Z",
  "telemetry": {
    "collected_at": "2026-10-13T06:00:00Z",
    "device_id": "demo-device",
    "metrics": {
      "cpu_percent": 12.5
    },
    "schema_version": "device-audit.v1",
    "source": "fixture"
  }
}
```

`GET /v1/devices/demo-device` returns `200` with the stored record:

<!-- api-example: device-read status=200 -->
```json
{
  "evidence_digest": "14400a6d9119f69f260794ffb658d6a420357b1a54984289ad0ca1e8fa916c20",
  "health": "unknown",
  "received_at": "2026-11-30T12:43:18.459012187Z",
  "telemetry": {
    "collected_at": "2026-10-13T06:00:00Z",
    "device_id": "demo-device",
    "metrics": {
      "cpu_percent": 12.5
    },
    "schema_version": "device-audit.v1",
    "source": "fixture"
  }
}
```

Errors are plain text. An unknown device, a schema other than `device-audit.v1`
(the version check) and a full in-memory store:

<!-- api-example: device-unknown status=404 -->
```text
device not found
```

<!-- api-example: telemetry-invalid status=400 -->
```text
valid schema_version, device_id and collected_at are required
```

<!-- api-example: telemetry-device-limit status=503 -->
```text
development device limit reached
```

### Health

`GET /healthz` always answers; configured services are reported, not probed,
unless operational health is configured (then `503` and `degraded` replace `ok`
when a dependency fails). `schema_version` here is the database migration
version, not a contract version.

<!-- api-example: healthz status=200 -->
```json
{
  "audit_anchoring": "not_configured",
  "audit_manifests": "not_configured",
  "auth": "not_configured",
  "database": "not_configured",
  "diagnostics": "not_configured",
  "enrollment": "not_configured",
  "mesh": "not_configured",
  "mode": "development",
  "model_registry": "not_configured",
  "sample_storage": "memory",
  "schema_version": 0,
  "status": "ok"
}
```

The example above describes development. Mesh controllers report `mode=production` and `sample_storage=postgresql` and disable unsigned fixture routes. Check `/readyz` for live readiness.

### Session and role bindings

`GET /auth/session` returns the values a browser client needs for state-changing
calls. `csrf_token` goes in `X-CSRF-Token`.

<!-- api-example: auth-session status=200 -->
```json
{
  "csrf_token": "26a66aeeafa128e658875e7cd55956b341a75a8a48b184707d43023c7e8ad129",
  "issuer": "https://id.example.test",
  "role": "viewer",
  "subject": "viewer:test"
}
```

`GET /admin/role-bindings` is admin only:

<!-- api-example: role-bindings status=200 -->
```json
{
  "bindings": [
    {
      "created_at": "2026-10-24T12:00:00Z",
      "issuer": "https://id.example.test",
      "role": "admin",
      "subject": "admin:test",
      "updated_at": "2026-10-24T12:00:00Z"
    },
    {
      "created_at": "2026-10-24T12:00:00Z",
      "issuer": "https://id.example.test",
      "role": "viewer",
      "subject": "viewer:test",
      "updated_at": "2026-10-24T12:00:00Z"
    }
  ],
  "issuer": "https://id.example.test"
}
```

<!-- api-example: role-bindings-forbidden status=403 -->
```text
forbidden
```

### Device state and pagination

`GET /console/api/devices?deployment_id=deployment:enrollment-test&limit=2`
returns the first page. `next_after` is the cursor. `latest` is `null` for a
device with no retained sample (`device:a`). For `device:b`, `gpu_utilization`
is present but `null` with a reason, and the sensors the endpoint did not
report are `not_reported`. Neither is a zero reading. Units are explicit.

<!-- api-example: console-devices-page status=200 -->
```json
{
  "deployment_id": "deployment:enrollment-test",
  "devices": [
    {
      "deployment_id": "deployment:enrollment-test",
      "device_id": "device:a",
      "enrolled_at": "2026-10-24T12:00:00Z",
      "last_sequence": 1,
      "latest": null,
      "revoked_at": null,
      "schema_version": "device-audit.device-state.v1",
      "signing_key_id": "ed25519:f263a35ae3cd404138afbd5bad05cb258a4400dd3b1a1a8862f4f0ff23eb169a"
    },
    {
      "deployment_id": "deployment:enrollment-test",
      "device_id": "device:b",
      "enrolled_at": "2026-10-24T12:00:00Z",
      "last_sequence": 2,
      "latest": {
        "collected_at": "2026-10-24T11:59:00Z",
        "metrics": {
          "cpu_utilization": {
            "unit": "percent",
            "value": 41.5
          },
          "gpu_utilization": {
            "missing_reason": "sensor_unavailable",
            "unit": "percent",
            "value": null
          }
        },
        "received_at": "2026-10-24T12:00:00Z",
        "request_sha256": "abababababababababababababababababababababababababababababababab",
        "sensors": [
          {
            "availability": "available",
            "metric": "cpu_utilization"
          },
          {
            "availability": "missing",
            "metric": "gpu_utilization",
            "missing_reason": "sensor_unavailable"
          },
          {
            "availability": "not_reported",
            "metric": "memory_percent"
          },
          {
            "availability": "not_reported",
            "metric": "disk_used_percent"
          },
          {
            "availability": "not_reported",
            "metric": "battery_percent"
          },
          {
            "availability": "not_reported",
            "metric": "temperature_c"
          },
          {
            "availability": "not_reported",
            "metric": "gpu_temperature_c"
          },
          {
            "availability": "not_reported",
            "metric": "network_latency_ms"
          },
          {
            "availability": "not_reported",
            "metric": "thermal_throttle_percent"
          },
          {
            "availability": "not_reported",
            "metric": "network_received_bytes_per_second"
          },
          {
            "availability": "not_reported",
            "metric": "network_sent_bytes_per_second"
          }
        ],
        "sequence": 2,
        "source": "endpoint"
      },
      "revoked_at": null,
      "schema_version": "device-audit.device-state.v1",
      "signing_key_id": "ed25519:7d439f5da41f7830ff5e6c5817bcb85e015f5183775cd461b72085bd6d633af6"
    }
  ],
  "next_after": "device:b",
  "schema_version": "device-audit.device-state-page.v1"
}
```

The next page, `...&limit=2&after=device:b`, ends with `next_after: null`:

<!-- api-example: console-devices-last-page status=200 -->
```json
{
  "deployment_id": "deployment:enrollment-test",
  "devices": [
    {
      "deployment_id": "deployment:enrollment-test",
      "device_id": "device:c",
      "enrolled_at": "2026-10-24T12:00:00Z",
      "last_sequence": 1,
      "latest": null,
      "revoked_at": null,
      "schema_version": "device-audit.device-state.v1",
      "signing_key_id": "ed25519:17e80a4759c7587f8d9c0f2dcb3ea31d3a98a2d8d625e2dd5d4c8e4d1e6374d5"
    }
  ],
  "next_after": null,
  "schema_version": "device-audit.device-state-page.v1"
}
```

`GET /console/api/devices/device:b?deployment_id=deployment:enrollment-test`:

<!-- api-example: console-device-detail status=200 -->
```json
{
  "deployment_id": "deployment:enrollment-test",
  "device_id": "device:b",
  "enrolled_at": "2026-10-24T12:00:00Z",
  "last_sequence": 2,
  "latest": {
    "collected_at": "2026-10-24T11:59:00Z",
    "metrics": {
      "cpu_utilization": {
        "unit": "percent",
        "value": 41.5
      },
      "gpu_utilization": {
        "missing_reason": "sensor_unavailable",
        "unit": "percent",
        "value": null
      }
    },
    "received_at": "2026-10-24T12:00:00Z",
    "request_sha256": "abababababababababababababababababababababababababababababababab",
    "sensors": [
      {
        "availability": "available",
        "metric": "cpu_utilization"
      },
      {
        "availability": "missing",
        "metric": "gpu_utilization",
        "missing_reason": "sensor_unavailable"
      },
      {
        "availability": "not_reported",
        "metric": "memory_percent"
      },
      {
        "availability": "not_reported",
        "metric": "disk_used_percent"
      },
      {
        "availability": "not_reported",
        "metric": "battery_percent"
      },
      {
        "availability": "not_reported",
        "metric": "temperature_c"
      },
      {
        "availability": "not_reported",
        "metric": "gpu_temperature_c"
      },
      {
        "availability": "not_reported",
        "metric": "network_latency_ms"
      },
      {
        "availability": "not_reported",
        "metric": "thermal_throttle_percent"
      },
      {
        "availability": "not_reported",
        "metric": "network_received_bytes_per_second"
      },
      {
        "availability": "not_reported",
        "metric": "network_sent_bytes_per_second"
      }
    ],
    "sequence": 2,
    "source": "endpoint"
  },
  "revoked_at": null,
  "schema_version": "device-audit.device-state.v1",
  "signing_key_id": "ed25519:7d439f5da41f7830ff5e6c5817bcb85e015f5183775cd461b72085bd6d633af6"
}
```

Error states for the same routes. A request without a session cookie, `limit=101`,
another deployment, and an unknown device:

<!-- api-example: console-unauthenticated status=401 -->
```text
authentication required
```

<!-- api-example: console-invalid-query status=400 -->
```text
invalid device query
```

<!-- api-example: console-foreign-deployment status=403 -->
```text
selected deployment is not available
```

<!-- api-example: console-device-unknown status=404 -->
```text
device not found
```

### Revocation

`POST /console/api/devices/device:c/revocation` needs a fresh administrator
session, the `Origin` and `X-CSRF-Token` headers, and `Content-Type:
application/json`. `reason_reference` is an opaque ticket or incident
reference, never descriptive text or a hardware serial number.

<!-- api-request: revocation -->
```json
{"schema_version":"device-audit.device-revocation-request.v1","device_id":"device:c","reason_reference":"incident:42"}
```

First call, `201`. The actor comes from the session, never from the body.

<!-- api-example: revocation-created status=201 -->
```json
{
  "actor_issuer": "https://id.example.test",
  "actor_subject": "admin:test",
  "deployment_id": "deployment:enrollment-test",
  "device_id": "device:c",
  "enrollment_sha256": "91fb3dd00f366cce01aa0ea0558dd860a8273fffe41cfda869ffebd49e35be03",
  "reason_reference": "incident:42",
  "revoked_at": "2026-10-24T12:00:00Z",
  "schema_version": "device-audit.device-revocation.v1"
}
```

A repeat returns `200` and the original record (the new `incident:43` reason is
ignored and no second record is written):

<!-- api-example: revocation-repeated status=200 -->
```json
{
  "actor_issuer": "https://id.example.test",
  "actor_subject": "admin:test",
  "deployment_id": "deployment:enrollment-test",
  "device_id": "device:c",
  "enrollment_sha256": "91fb3dd00f366cce01aa0ea0558dd860a8273fffe41cfda869ffebd49e35be03",
  "reason_reference": "incident:42",
  "revoked_at": "2026-10-24T12:00:00Z",
  "schema_version": "device-audit.device-revocation.v1"
}
```

Denials, all plain text. A viewer, a wrong CSRF token and an unknown device:

<!-- api-example: revocation-forbidden-viewer status=403 -->
```text
forbidden
```

<!-- api-example: revocation-forbidden-csrf status=403 -->
```text
forbidden
```

<!-- api-example: revocation-unknown-device status=404 -->
```text
enrolled device not found
```

A revocation does not remove evidence, rotate keys or edit the relay admission
file; see [runbook 3](runbooks.md#3-revoke-retire-rotate-and-remove-a-device).

## How this reference is checked

`internal/controller/api_reference_test.go` and `api_reference_sweep_test.go` run
these checks:

1. Every `"METHOD /path"` registered by production code in
   `internal/controller`, `internal/controller/auth`, `apps/web-console` and
   `apps/controller` has a row in the tables above, and every row is
   registered. The two model-download routes are registered from contract
   constants and are added explicitly.
2. Each row names its listener, authentication, statuses and an evidence cell
   starting `executed` or `listed`.
3. The examples above are executed and compared with the handler's body.
4. A sweep runs every route except `GET /auth/login`. From the tables it sends
   each session route an anonymous request, each administrator route a viewer
   request and each fresh-administrator route a stale administrator request,
   and it adds one or more seeded requests per route for success and error
   paths. The set of statuses a route answered must equal the `executed:` list
   in its row, every observed status must appear in the row's success or
   error cells (or be a shared `401`, `403` or `302`), and a `listed` row must
   not have run.

Items 3 and 4 need `TEST_DATABASE_URL` for the console and sweep parts and skip
without it, so the `database` CI job is where they run. The no-database
examples run in every `go test`.

To refresh after a deliberate handler change, run
`API_REFERENCE_DUMP=<dir> go test ./internal/controller -run TestAPIReference`.
It writes each example's body and `observed.txt` (route, statuses) into `<dir>`.
Copy the changes into the matching blocks and cells, and explain them in the
pull request.

Not checked: the body of any response that is not a named example, the real
GitHub redirect (`GET /auth/login`), TLS enforcement, a Tailcat tunnel, accepted
mesh envelopes, updates, results and rotations, admission-limiter overload
bodies, browser downloads and the byte limits named in prose. The success
statuses of the mesh rows and of the `POST` routes that the sweep only drove to
`400` are read from the code and can drift without a test failing.

The read-only assistant accepts a `question`, optional `device_id` and optional
`previous_question` (each question max 2,000 UTF-8 bytes). For a selected
device it can summarize its latest readings, up to 50 samples from the last
30 minutes, hardware category counts, and up to 50 recorded diagnostic statuses.
Partial pages are marked. The response links back to the permitted console
views. Each source carries `kind` (`observed` for recorded data, `estimate`
for the lifecycle recommendation and its administrator-entered costs) and,
when known, `as_of`, the newest time the linked evidence describes. The
controller also returns `missing`, a plain-English list of gaps such as
devices without condition data or an unread inventory; the model cannot
change the links, kinds or gaps. For administrators, a selected device's
lifecycle cost inputs are included as estimates in major currency units. The provider never receives source URLs, device IDs from the selector,
raw logs, inventory model strings or diagnostic arguments. Free-text questions
are sent to the provider, so do not enter sensitive data.

### Component library

`GET /console/api/component-library` accepts `type`, `component_maker`,
`device_maker`, `fails_across_makers=true`, `offset` (default 0), `limit`
(default 50, maximum 100) and `sort` (type, manufacturer, part, devices,
current, previous, trend or across, with an optional minus prefix for descending).
Device maker selects whole entries so cross-maker associations remain visible.
Pass one returned `id` to include device names, installation status and finding flags.
The response includes `total`, `entries`, and two consecutive 30-day windows
ending at UTC midnight today. While `pending` is true only inventory is ready.

Components group by type, normalized maker and part number, falling back
to a normalized model. The library excludes revoked devices and components
without a usable key. It includes currently installed keys and keys with
component-bound observations in either window, even after the last removal.

`devices` counts devices that carry the component today and can be zero.
`members` includes every active device carrying that key now or in a daily
inventory during either window. For a member with `installed: false`, the
maker and model come from the latest day it carried that key. The breakdown
reports current installations in `devices` and former installations in
`removed`. Both groups contribute to the window counts.

Only findings bound to the component in that day's inventory count. Reusing
the same slot for a replacement leaves prior findings with the original key.
These are associations. The rate is affected devices
divided by observed devices, with repeats counted once. Below three observed
devices or 30 observed device-days a window retains counts and a null rate.
Trend is current minus previous share, null unless both rates exist. The flag
requires a reportable current rate and affected devices from two known makers.

For entry detail, add `market=IN`, `US`, `GB` or `DE` to the `id` query.
The response includes currency (INR, USD, GBP or EUR respectively) and the
effective `estimate` when priced. Only admins receive the separate `manual`
record with its optional note. The library never sends a search request.

Fresh administrators can POST JSON to `/console/api/component-library/price`
with the returned `id`, `market`, integer `amount_minor` (1–100000000000)
and optional `note` (up to 500 characters). Repeat to change the unit price.
POST just `id` and `market` to `/console/api/component-library/price/remove`
to remove it. Both routes require the same-origin session and CSRF token.
The controller records the issuer, subject and time of the latest edit.

The fleet price reader works with online lookup disabled. A usable market
bracket less than 30 days old wins. Otherwise the saved manual price remains
effective until removed. Manual brackets use provider and confidence
`manual`, zero listings and the edit time as `checked_at`. A model-only row
has an empty part number and never triggers provider lookup. Device and
replacement parts estimates list manual dates in `ManualDates`. Condition
plan lines use `manual_part_price` with `manual_set_at`. These are parts-only
estimates, separate from reviewed installed quotes and whole-system costs.
