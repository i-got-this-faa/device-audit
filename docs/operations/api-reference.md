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
- Only the routes marked `executed` in the last column were run against a
  handler. The others are `listed`: their route, role, status codes and error
  text were read from the code and are checked for existence only. Their
  bodies are defined by the linked contract documents, not re-verified here.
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

Routes that depend on a configured service (database, OIDC, deployment ID, chain
signer, metrics token) are absent otherwise and answer `404` from the mux.
`GET /healthz` reports which services are configured.

## Authentication

| Name | Used by | How it is presented | Rules |
| --- | --- | --- | --- |
| None | `/healthz`, `/readyz`, fixture API, `/auth/login`, `/auth/callback`, `/signed-out`, console assets | — | Loopback only for the fixture API. |
| Session | `/auth/session`, `/console/*`, `/console/api/*`, `/admin/role-bindings` | Cookie `__Host-device-audit-session` set by OIDC sign-in | Idle and absolute expiry. The stored role must still match; a revoked or changed role ends the session. Roles are `viewer` and `admin`; `admin` also satisfies `viewer`. |
| CSRF and Origin | Every `POST`, `PUT` | Header `Origin` equal to the configured public origin, and `X-CSRF-Token` equal to the `csrf_token` from `GET /auth/session` (form posts may send `_csrf`) | A mismatch is `403 forbidden`. |
| Fresh administrator | Every state-changing console route and the evidence and assessment reads that create records | Session role `admin` authenticated within the last 5 minutes | An older session is `403 forbidden`; sign in again. |
| Bootstrap bearer | `POST /v1/enrollment/challenges`, `POST /v1/enrollment` | `Authorization: Bearer <64 hex digits>`, issued once by `POST /admin/bootstrap-tokens` | Expiring and one use. Always over TLS. |
| Mesh peer | Every `mesh` route | The tunnel's WireGuard peer key, resolved to an enrolled device and deployment | Unknown or revoked peers are refused and disconnected. A body's `device_id`, key or deployment is a claim checked against the peer, never the credential. |
| Metrics bearer | `/metrics` | `Authorization: Bearer <metrics token>` | Route exists only when a token is configured. |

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
  refuses the rest; there is no negotiation header and no implicit upgrade.
- The fixture API accepts `device-audit.v1` only (see `telemetry-invalid`).
  Device telemetry on the wire is `device-audit.telemetry.v2`, inside a signed
  evidence envelope.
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
beyond the shared `401` and `403` rules above; and evidence. `executed` names the
checked examples that follow. `listed` means the route, role and statuses come
from reading the handler and nothing here ran it.

### Health, readiness and metrics

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/healthz` | console | none | 200 JSON; `503` with `status: degraded` when a configured dependency fails | none | executed: `healthz` |
| GET | `/readyz` | console | none | 200 `{"status":"ready","dependencies":{…}}` | 503 `not_ready` | listed |
| GET | `/metrics` | console | metrics bearer | 200 `text/plain; version=0.0.4` | 401 with `WWW-Authenticate` | listed |
| GET | `/console/api/ops/health` | console | admin session | 200 JSON snapshot | 503 | listed |

### Fixture API (loopback only, unauthenticated)

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/v1/telemetry` | console | none | 202 | 400 invalid body; 503 device limit | executed: `telemetry-accepted`, `telemetry-invalid`, `telemetry-device-limit` |
| GET | `/v1/devices/{id}` | console | none | 200 | 404 | executed: `device-read`, `device-unknown` |

### Sign-in and administration

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/auth/login` | console | none | 302 to the identity provider | 400 `invalid login return path`; 500 | listed |
| GET | `/auth/callback` | console | none (login cookie and `state`) | 303 to the original page | 400 `provider_error`, `missing_state_or_code` and other login rejections | listed |
| GET | `/auth/session` | console | session | 200 JSON | 401 | executed: `auth-session` |
| POST | `/auth/logout` | console | session, CSRF | 303 to `/signed-out` | 401, 403, 503 | listed |
| GET | `/signed-out` | console | none | 200 HTML | none | listed |
| GET | `/admin/role-bindings` | console | admin session | 200 JSON | 503 | executed: `role-bindings`, `role-bindings-forbidden` |
| POST | `/admin/role-bindings` | console | fresh admin | 201 JSON binding | 400 `subject and role are required`; 409 `cannot remove the last admin`; 503 | listed |

### Console pages and exports

HTML pages render for a browser session and redirect an unauthenticated
navigation to `/auth/login`. They are not an API contract.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/console` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/devices` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/devices/{device}` | console | viewer | 200 HTML | 401, 404 | listed |
| GET | `/console/devices/{device}/history` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/devices/{device}/predictions` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/devices/{device}/diagnostics` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/devices/{device}/lifecycle` | console | viewer | 200 HTML | 401 | listed |
| POST | `/console/devices/{device}/diagnostics` | console | fresh admin, form | 303 back to the page | 400 `invalid diagnostic request` | listed |
| POST | `/console/devices/{device}/diagnostics/{assignment}/cancel` | console | fresh admin, form | 303 | 400 | listed |
| POST | `/console/devices/{device}/lifecycle` | console | fresh admin, form | 303 | 400 `invalid lifecycle form` | listed |
| GET | `/console/federated` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/federated/{round}` | console | viewer | 200 HTML | 401, 404 | listed |
| GET | `/console/fleet` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/audit-manifests` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/audit-manifests/{manifest}` | console | viewer | 200 HTML | 401, 404 | listed |
| GET | `/console/workflows` | console | viewer | 200 HTML | 401 | listed |
| GET | `/console/access` | console | admin | 200 HTML | 403 | listed |
| GET | `/console/exports/devices/{device}/lifecycle` | console | admin | 200 bounded JSON attachment | 400 bad query; 403; 404; 500; 503 | listed |
| GET | `/console/exports/audit-manifests` | console | admin | 200 bounded JSON attachment | 400 bad query; 403; 404; 500; 503 | listed |
| GET | `/console/assets/{name}` | console | none | 200 static asset | 404 | listed |

Exports are bounded and mark expired evidence; the limits and the browser-free
tests are in [console exports](../validation/console-exports-131.md).

### Device and fleet reads

All use the viewer role and require `deployment_id`.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/console/api/devices` | console | viewer | 200 page | 400 invalid query; 403 foreign deployment; 503 | executed: `console-devices-page`, `console-devices-last-page`, `console-unauthenticated`, `console-invalid-query`, `console-foreign-deployment` |
| GET | `/console/api/devices/{id}` | console | viewer | 200 device state | 400; 403; 404 `device not found`; 503 | executed: `console-device-detail`, `console-device-unknown` |
| GET | `/console/api/devices/{id}/history` | console | viewer | 200 | 400; 403; 404; 503 | listed |
| GET | `/console/api/devices/{id}/predictions` | console | viewer | 200 | 400; 403; 404; 500 evidence integrity; 503 | listed |
| GET | `/console/api/devices/{id}/predictions/latest` | console | viewer | 200 | 400; 403; 404; 500; 503 | listed |
| GET | `/console/api/devices/{id}/forecast` | console | viewer | 200 | 400; 403; 404; 503 | listed |
| GET | `/console/api/devices/{id}/inventory` | console | viewer | 200 inventory record; optional `revision` | 400; 403; 404; 503 | listed |
| PUT | `/console/api/devices/{id}/inventory` | console | fresh admin | 201 record | 400; 404; 409 revision conflict or revoked device; 503 | listed |
| GET | `/console/api/devices/{id}/lifecycle-history` | console | viewer | 200 | 400; 404; 503 | listed |
| GET | `/console/api/devices/{id}/forecast-diagnostics` | console | viewer | 200 trace | 400; 403; 404; 503 | listed |
| GET | `/console/api/devices/{id}/diagnostics/assignments` | console | viewer | 200 page | 400; 403; 503 | listed |
| GET | `/console/api/fleet/devices` | console | viewer | 200 page | 400; 403; 503 | listed |
| GET | `/console/api/fleet/diagnostics` | console | viewer | 200 page | 400; 403; 503 | listed |

### Device lifecycle and revocation

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/devices/{id}/revocation` | console | fresh admin | 201 new record; 200 repeat returns the original | 400; 404 `enrolled device not found`; 409 retired or no revocation record; 503 uncertain | executed: `revocation-created`, `revocation-repeated`, `revocation-forbidden-viewer`, `revocation-forbidden-csrf`, `revocation-unknown-device` |
| POST | `/console/api/devices/{id}/retirement` | console | fresh admin | 201; 200 repeat | 400; 404; 409 state does not allow; 503 | listed |
| POST | `/console/api/devices/{id}/removal` | console | fresh admin | 201; 200 repeat | 400; 404; 409; 503 | listed |

### Evidence, assessments and fleet analysis

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/audit-evidence` | console | fresh admin | 201 stored; 200 existing | 400; 403 wrong scope; 404; 409; 413; 500; 503 | listed |
| GET | `/console/api/audit-evidence/{id}` | console | viewer | 200 metadata | 400; 404; 503 | listed |
| GET | `/console/api/audit-evidence/{id}/content` | console | admin | 200 JSON with a `Repr-Digest` header | 400; 403 wrong scope; 404; 410 once retention expired the content (read the tombstone); 500; 503 | listed |
| GET | `/console/api/audit-evidence/{id}/tombstone` | console | viewer | 200 | 404 | listed |
| POST | `/console/api/devices/{id}/lifecycle-recommendations` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | listed |
| POST | `/console/api/devices/{id}/sustainability-assessments` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | listed |
| POST | `/console/api/devices/{id}/longevity-estimates` | console | fresh admin | 200 or 201 | 400; 404; 409; 503 | listed |
| POST | `/console/api/fleet/component-cohorts` | console | fresh admin | 200 | 400; 503 | listed |
| POST | `/console/api/fleet/component-batch-recommendations` | console | fresh admin | 200 | 400; 503 | listed |

### Diagnostics

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/diagnostics/assignments` | console | fresh admin | 201 new; 200 deduplicated | 400; 403; 409; 413; 503 | listed |
| POST | `/console/api/diagnostics/assignments/{id}/cancel` | console | fresh admin | 200 | 400 body must be empty or `{}`; 404; 409; 503 | listed |
| GET | `/console/api/diagnostics/assignments/{id}` | console | viewer | 200 | 404; 503 | listed |
| POST | `/console/api/devices/{id}/forecast-diagnostics` | console | fresh admin | 201 or 200 | 400; 409; 503 | listed |

### Model registry

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/models` | console | fresh admin | 201 artifact record | 400; 403 key or signature; 409 version conflict; 413; 422; 503 | listed |
| GET | `/console/api/models/{version}` | console | viewer | 200 | 404 | listed |
| GET | `/console/api/models/{version}/artifact` | console | admin | 200 `application/octet-stream` | 404 | listed |
| POST | `/console/api/models/{version}/evaluation` | console | fresh admin | 201 or 200 | 400; 409; 503 | listed |
| GET | `/console/api/models/{version}/evaluation` | console | viewer | 200 | 404 | listed |
| POST | `/console/api/models/{version}/promotion` | console | fresh admin | 201 or 200 | 409 not approved or not a candidate; 503 | listed |
| GET | `/console/api/models/{version}/promotion` | console | viewer | 200 | 404 | listed |
| GET | `/console/api/models/{version}/forecast-source` | console | viewer | 200 | 404 | listed |
| GET | `/console/api/model-references` | console | viewer | 200 | 503 | listed |
| PUT | `/console/api/model-references/{slot}` | console | fresh admin | 200 or 201 | 400; 409; 503 | listed |

### Audit manifests and chain anchors

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/console/api/audit-manifests` | console | fresh admin | 201 new; 200 existing | 400; 409; 413; 500; 503 | listed |
| GET | `/console/api/audit-manifests/{id}` | console | admin | 200 | 404 `manifest_not_found` | listed |
| GET | `/console/api/audit-manifests/{id}/verification` | console | admin | 200 report | 404; 409 | listed |
| GET | `/console/api/audit-manifests/{id}/commitment` | console | viewer | 200 public commitment | 404 | listed |
| POST | `/console/api/audit-manifests/{id}/anchor` | console | fresh admin | 202 submitted | 400 body not allowed; 409 `anchor_conflict` or refused; 503 retryable | listed |
| GET | `/console/api/audit-manifests/{id}/anchor` | console | admin | 200 anchor record | 404 `anchor_not_requested` | listed |
| GET | `/console/api/audit-manifests/{id}/anchor/verification` | console | admin | 200 verdict | 404; 503 until verification is configured | listed |

An anchor is a commitment record. A `pending` or `submitted` verdict is not
finality, and a `verified` verdict proves integrity of the committed bytes, not
that the endpoint's evidence was true. Release finality is not established:
see [chain evidence limits](../requirements.md#chain-lifecycle-and-service).

### Enrollment

All three routes need TLS and refuse query strings.

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/admin/bootstrap-tokens` | console | fresh admin | 201 token | 400 `invalid_payload`; 403 other rejections including `tls_required`; 409 `enrollment_conflict`; 503 | listed |
| POST | `/v1/enrollment/challenges` | console | bootstrap bearer | 200 challenge | 400 `invalid_payload`; 403 `bootstrap_invalid` and other rejections; 409; 503 | listed |
| POST | `/v1/enrollment` | console | bootstrap bearer | 201 accepted | 400 `invalid_payload`; 403 including `challenge_expired` and signature failures; 409 `challenge_reused` or `enrollment_conflict`; 503 | listed |

### Device mesh routes

| Method | Path | Listener | Auth | Success | Errors | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/v1/evidence` | mesh | mesh peer, signed envelope | 200 signed acknowledgement | 400; 403; 409 replay or expired; 500 unsigned; 503 | listed |
| POST | `/v1/identity/signing-rotation` | mesh | mesh peer | 200 receipt | 400; 403; 409; 503 | listed |
| POST | `/v1/identity/network-rotation/challenges` | mesh | mesh peer | 200 | 400; 403; 503 | listed |
| POST | `/v1/identity/network-rotation` | mesh | mesh peer | 200 receipt | 400; 403; 409; 503 | listed |
| POST | `/v1/federated/updates` | mesh | mesh peer, signed update | 201 new; 200 repeat | 400; 403; 409 `update_conflict`, `incompatible_update`, `replay`, `expired`; 413; 503 | listed |
| POST | `/v1/diagnostics/poll` | mesh | mesh peer | 200 assignments | 400; 403 `revoked_key`; 413; 503 | listed |
| POST | `/v1/diagnostics/results` | mesh | mesh peer, signed result | 201 new; 200 repeat | 400; 403; 404 `assignment_not_found`; 409; 413; 503 | listed |
| GET | `/v1/models/active` | mesh | mesh peer | 200 metadata | 404; 503 | listed |
| GET | `/v1/models/active/artifact/{sha256}` | mesh | mesh peer | 200 artifact bytes | 404; 503 | listed |

Mesh bodies are the signed contract types in
[envelopes](../../packages/contracts/envelopes-v1.md),
[federated](../../packages/contracts/federated-v1.md),
[diagnostics](../../packages/contracts/diagnostics-v1.md),
[identity rotation](../../packages/contracts/identity-rotation-v1.md) and
[model download](../../packages/contracts/model-download-v1.md). They need a
tunnel and signing keys, so no example is run here.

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
            "metric": "network_latency_ms"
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
        "metric": "network_latency_ms"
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

`internal/controller/api_reference_test.go` runs three checks:

1. Every `"METHOD /path"` registered by production code in
   `internal/controller`, `internal/controller/auth`, `apps/web-console` and
   `apps/controller` has a row in the tables above, and every row is
   registered. The two model-download routes are registered from contract
   constants and are added explicitly.
2. Each row names its listener, authentication, statuses and an evidence cell
   starting `executed` or `listed`.
3. The examples above are executed. The no-database examples run in every `go test`.
   The console examples need `TEST_DATABASE_URL` and skip without it, so the
   `database` CI job is where they run.

To refresh an example after a deliberate handler change, run
`API_REFERENCE_DUMP=<dir> go test ./internal/controller -run TestAPIReferenceExamples`
and copy the dumped body into the matching block, then explain the change in
the pull request.

Not checked: `listed` routes beyond their existence, the mesh routes, the real
OIDC redirect, TLS behavior, browser downloads, admission-limiter overload
bodies and the byte limits named in prose. Statuses and messages for `listed`
routes were read from the code on the commit this was written against and can
drift without a test failing.
