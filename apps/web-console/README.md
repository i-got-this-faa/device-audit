# Console implementation

## Next.js console

The operator console is a Next.js 16 App Router application in `dashboard/`.
Bun installs and builds it; the controller proxies `/console`, `/console/*`,
`/_next/*` and `/favicon.ico` to the private Next process. Go does not render
HTML pages. It serves the session, authorization, bounded read models and form
handlers the app calls.

The browser checks the session with `GET /auth/session` before rendering a
protected view. The shell contains no protected data. Sidebar links use the Next
router, so moving between views does not reload the document. Device tabs stay
mounted while the next view loads. A direct link still works because each view
reads its own Go endpoint.

Go read models are JSON under `/console/api/views/*`:

- `/console/api/views` is the dashboard overview.
- `/console/api/views/devices` and `/console/api/views/devices/{device}` list
  enrolled devices and show one device.
- The device `history`, `predictions`, `diagnostics` and `lifecycle` views are
  read from the matching subpath.
- `/console/api/views/fleet`, `insights`, `federated`, `federated/{round}`,
  `audit-manifests` and `workflows` back the remaining pages.

Every page is assembled from the official shadcn/ui `dashboard-01` block
(`bunx shadcn add dashboard-01`, `radix-nova` style, stock neutral theme): its
sidebar, site header, section cards, charts and data table. There is no custom
stylesheet; [the console UI spec](dashboard/DESIGN.md)
lists which block part each kind of content uses. The freshness and
component-condition charts show the fleet snapshot.
The subsystem strip, signal list and device tiles read server-graded fields:
CPU status comes only from the endpoint's `thermal_throttle_percent`, RAM status
only from the OS memory error counts in `condition.memory`, and the strip's
counts cover every scanned device, not only the roster. A subsystem whose
graded reading no device reports says "Not reported". The field list is in the
[API reference](../../docs/operations/api-reference.md#condition-fields-in-the-dashboard-and-device-reads).
The device page tiles show CPU and memory utilization, battery health (charge
only when health is not reported), SSD wear, GPU utilization and temperature,
and network receive and send rates. Model hints come from the
endpoint-reported inventory components.
Search accepts a device name or its permanent ID. The overview searches the
scanned fleet when it shows only a subset. Devices and Cohorts filter the
current page. Page actions
such as enrollment, fixture selection, fleet filters and report export live in
the shared workspace header.

From the repo root, build the app and controller with Bun and the Go toolchain
in `go.mod`:

```sh
make controller-dashboard
./bin/controller
```

The controller needs `DEVICE_AUDIT_CONSOLE_UI_ORIGIN` set to the Next server
origin. `make controller-dashboard` builds `bin/controller`; the deployment
image also builds the Next standalone server. For sign-in and enrolled device
data, configure GitHub OAuth, PostgreSQL, the deployment ID and HTTPS as
described in the [deployment guide](../../docs/operations/deployment.md).

Run `make browser-check BROWSER_PATH=/path/to/chromium` to exercise the app,
including sign-in and logout, against the test-only Go fixture.

## Authentication and routes

SRC04 [#74](https://github.com/i-got-this-faa/device-audit/issues/74) and the
Next console migration supersede the earlier Go template decision. SEC06
[#82](https://github.com/i-got-this-faa/device-audit/issues/82) supplies the
session and role policy. WEB01 [#29](https://github.com/i-got-this-faa/device-audit/issues/29),
WEB06 [#99](https://github.com/i-got-this-faa/device-audit/issues/99) and WEB02
[#30](https://github.com/i-got-this-faa/device-audit/issues/30) add the
responsive shell, fixture views and durable freshness reads.

Implemented routes:

- `GET /auth/login` starts the GitHub OAuth web flow with state and PKCE S256.
  The one-use state transaction expires after five minutes.
- `GET /auth/callback` consumes the transaction, exchanges the code, reads
  `GET /user` and the configured team membership, requires GitHub two-factor
  authentication, grants `admin` to an active team member and creates a
  server-side session. Any other account is denied and its open sessions are
  revoked.
- `GET /auth/session` returns the signed-in subject, current role and CSRF
  token. `POST /auth/logout` requires CSRF and Origin checks, revokes the
  session and clears the cookie.
- `GET /console`, `/console/devices`, `/console/devices/{device}` and the device
  subviews are Next routes. Their data comes from the authenticated
  `/console/api/views/*` read models. A missing deployment or read failure is an
  explicit state in the JSON, not fixture data.
- The device `predictions` view adds battery health, drive SMART and NVMe
  counters from the latest sample's `condition.v1` block, and CPU utilization
  averages over the last hour and 24 hours. These are fixed threshold checks
  graded by `condition-rules.v1` in `packages/health`, not a trained forecast,
  and they never change a model-based health verdict.
- `GET /console/access` lists role bindings for administrators. Viewers receive
  an access-denied state with no bindings or account details.
- `GET /admin/role-bindings` lists the bindings sign-in has recorded.
  Admin-only. Roles are changed in GitHub team membership, not here.
- `GET /signed-out` is the public post-logout page.
- With #18 enrollment configured, `POST /admin/bootstrap-tokens` issues a
  device-scoped ten-minute credential. It requires TLS, admin scope, CSRF,
  exact Origin and authentication within five minutes. See the
  [enrollment guide](../../infra/enrollment/README.md).

Sessions use the tables introduced in PostgreSQL schema version 2; the current
controller migrates to schema version 8. The session browser state
is the opaque `__Host-device-audit-session` cookie: `Secure`, `HttpOnly`,
`Path=/`, no `Domain`, `SameSite=Lax`; the short-lived login transaction uses a
second `__Host-` cookie. Idle expiry is 15 minutes and absolute expiry is
eight hours. The controller does not create accounts or provide a public signup
or password bypass. The only role source is membership of the configured GitHub
team, re-read at every sign-in. Session subjects are numeric GitHub user IDs.

The loopback fixture API (`POST /v1/telemetry` and `GET /v1/devices/{id}`) is
separate. It has no administrator authentication and must not be exposed by the
public proxy as a console substitute.

## Enrolled devices and freshness

With a deployment configured (`--deployment-id`), `/console/devices` lists
enrolled devices 50 at a time, ordered by device ID, with a `Next page` link
(`?after=<device-id>`). The page reads the same PostgreSQL repository as the
[device state API](../../internal/controller/inventory.md#device-list-and-latest-state-api01-28).
Without a deployment, the page says the inventory is not configured and links
to the fixture examples. It never substitutes fixtures for enrolled devices.

In **Admin → Onboarding**, the device prefix previews names like `lab-a-001`
and `lab-a-front-desk`. Windows Setup and the Linux and macOS terminal prompt
accept a custom ID. Leaving it empty requests the next number. The optional
group field controls membership separately.

An administrator can select the pencil beside a device on the dashboard,
in Devices or in Cohorts, or choose **Rename** on the device page. For a
device without a name, choose **Set name**. Enter a unique name of 1 to 64
lowercase letters, digits and interior hyphens, then choose **Save name**.
The device ID stays visible on the detail page and its URL and history stay
the same. The controller requires a sign-in within the last five minutes for
`PUT /console/api/devices/{id}/name`.

Freshness uses the latest sample's observed time (`collected_at`), not its
receipt time, so a drained spool backlog does not look current. The controller
clock evaluates it at render time:

| Observed age | Freshness |
| --- | --- |
| under 3 minutes | Current |
| 3 minutes up to 15 minutes | Stale |
| 15 minutes or more | Offline |
| no retained sample | No sample |

These are provisional display thresholds sized for the 60-second default emit
interval and 60-second maximum retry backoff. The controller does not know each
endpoint's configured cadence, so a slower custom cadence shows as stale. A
stale or offline detail page labels its values historical. Revocation is shown
separately from freshness.

Each metric keeps its unit. A null metric shows `Unknown` with its missing
reason, an omitted metric shows `Not reported in this sample`, and zero stays a
measurement. A sample whose signed payload declares `source: fixture` carries a
`Fixture source` badge. A read failure returns HTTP 503 with no device rows,
freshness or values; an unknown device returns 404; a malformed cursor or an
unknown query parameter returns 400. All times display in UTC. Component
inventory metadata is not shown; read it with the inventory API.

## Telemetry and error history

`/console/devices/{id}/history` pages through one enrolled device's durable
signed samples, oldest first, 50 at a time. It reads the same repository as the
[history API](../../packages/contracts/telemetry-history-v1.md) and has no
fixture mode. With no query it shows the last 24 hours ending now; `from` and `to`
(RFC 3339, UTC) select a window of at most 31 days, start inclusive and end
exclusive. `Next page` links pin both ends, so a page never shifts as time passes.

Each sample shows observed and received times, source, sequence, request
SHA-256, every metric with its unit, and the error-evidence references the
sample carried (ID, size, window, digest). Log text is never stored or shown.
Failure states stay distinct: an empty window (200, "No samples", not evidence of
health), a store failure (503, alert, no rows), an unknown device (404) and a
bad window, cursor or parameter (400). A sensor whose collection was denied
(`permission_denied`) is marked `Collection denied` and stays unknown, never zero.
Console access to history needs the viewer role; the console reads its own
deployment, so there is no cross-deployment denial path on this page.
History is retained in PostgreSQL, so it survives refresh and controller restart.

## Health predictions and evidence

`/console/devices/{id}/predictions` (WEB03 [#39](https://github.com/i-got-this-faa/device-audit/issues/39)) shows a device's current health and its persisted assessments from the
[prediction history](../../packages/contracts/prediction-history-v1.md) (ML11 #107), oldest first, 50 at a time,
over a default window of seven days (at most 31). It has no fixture mode and needs the viewer role.

Each assessment shows failure risk with its horizon, the model version, digests and promotion policy, the feature
window and fault-baseline explanation, any per-category forecasts, and the exact telemetry sample it rests on,
with a link to that sample in telemetry history. Failure states stay distinct:

| State | Display |
| --- | --- |
| Null risk (unknown health) | `Unknown` with the reason; never `0%`. A genuine zero probability is shown as a measurement. |
| Expired or `stale_evidence` | Marked stale/expired; the current-health panel shows unknown with no risk value. |
| Evidence or model reference failed verification | HTTP 502 "Evidence denied"; no risk value from the window is shown. |
| No assessment, empty window | "No assessment" with collection guidance, or "No assessments" with a wider window suggestion. |
| Read failure, unknown device, bad window | 503, 404, 400 with no values. |

Real telemetry v2 omits SMART counters and the baseline model failed its gates, so current deployments are expected
to show unknown health. See the [WEB03 validation record](../../docs/validation/console-predictions-39.md).

## Diagnostics

`/console/devices/{id}/diagnostics` (WEB08 [#111](https://github.com/i-got-this-faa/device-audit/issues/111)) lists one
device's diagnostic assignments, oldest first, 50 at a time, from the same PostgreSQL store and signing key as the
[diagnostics API](../../docs/validation/diagnostic-dispatch-109.md). It has no fixture mode. Viewers follow status;
only administrators see the forms, and the server enforces that on every action.

- `POST /console/devices/{id}/diagnostics` requests one probe. It needs a fresh administrator session (five minutes),
  exact Origin and the form CSRF token. Only `storage_health.v1` (a component ID) and `system_errors.v1` (one of the
  offered windows and event limits) are accepted. Unknown, repeated or unoffered fields are refused. Budgets (30 s,
  64 KiB or 256 KiB) and the one-hour lifetime are fixed by the console, never taken from the browser. Nothing typed
  becomes a command.
- The form carries a server-generated `console:` assignment ID, so a double submission or replay queues one
  assignment ("already submitted"). Changing a replayed form's fields is a 409 conflict.
- `POST /console/devices/{id}/diagnostics/{assignment}/cancel` cancels a pending assignment at once, or asks a running
  one to stop at the device's next poll. Finished or expired work is refused (409) with a notice, never shown as
  cancelled. Another device's assignment is not found (404).
- Success answers `303 See Other` back to the page with a fixed notice, so reloading never repeats an action.

The page shows each assignment's probe and bounds, requester, issue and expiry times, deliveries, status history and the
device-signed result with its evidence references. A failed probe is labelled as a probe failure, not a device finding.
An expired assignment says no result is used. A result received after the deadline, for example after the device
reconnected, is marked `Reported after deadline` and kept. Read failures (503), unknown devices (404) and bad
parameters (400) show no rows and no forms. The page needs the controller's `--diagnostic-signing-key-file`;
otherwise it says diagnostics are not configured. See the [WEB08 validation record](../../docs/validation/console-diagnostics-111.md).

## Device fixtures

Open `/console/devices?fixture=live` after sign-in. The `live` scenario includes
live, offline, unknown and empty-component samples. Scenario links select
`?fixture=live|offline|unknown|empty-inventory|loading|error|empty` on list and
detail pages. These values select local examples, never a database or endpoint.
The read-error scenario returns HTTP 503; unknown devices, unknown scenarios and
repeated `fixture` parameters return 404. Recovery links open the ready fixture.
Loading is a static preview with no pending network request or automatic retry.

The renderer and browser checks share [`fixtures/devices.json`](fixtures/devices.json).
Its fixed reference clock is `2026-10-19T12:30:00Z`. Connection labels are explicit
scenario metadata, not heartbeat thresholds or a claim that data is current.
The empty-component sample reproduces TST02's existing replay telemetry payload;
a Go test detects drift. Other samples use the unchanged telemetry v2 contract.
No shared wire contract or signed fixture is modified by this console work.

A fixture banner appears on every device page, with fixture badges on list rows.
A compact fixture label stays visible while scrolling through measurements.
Detail pages show sample timestamps, explicit units, absent metrics and each
nullable metric's missing reason. Zero remains a measurement. Offline values
are historical; unknown inventory differs from an empty component list.
Missing group, segment and model identities stay unknown. No health score,
prediction, network admission or signature verification is inferred by the UI.
Fixture pages do not call the unsigned fixture API or the inventory repository.

Device detail paths whose ID matches the opaque device ID pattern extend the
exact login-return allowlist. Query strings are still excluded, so login after
expiry on a fixture page returns to the enrolled-device detail path. Every list and detail request checks the existing viewer role and
session store before rendering. A store outage shows the public auth error,
never fixture device data. Device browsing, scenario selection and recovery
links also work without JavaScript.

The [WEB06 validation record](../../docs/validation/console-fixtures-99.md)
records local evidence and remaining qualification work.

## Configure authentication

Register a GitHub OAuth app with the callback URL
`https://<public origin>/auth/callback`. All of these are required when auth is
enabled:

```sh
DEVICE_AUDIT_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit?sslmode=disable' \
DEVICE_AUDIT_GITHUB_CLIENT_ID='OAUTH_APP_CLIENT_ID' \
DEVICE_AUDIT_GITHUB_CLIENT_SECRET='OPERATOR_SUPPLIED_SECRET' \
DEVICE_AUDIT_GITHUB_ORG='i-got-this-faa' \
DEVICE_AUDIT_GITHUB_ADMIN_TEAM='device-audit-admins' \
DEVICE_AUDIT_GITHUB_REDIRECT_URL='https://audit.example.test/auth/callback' \
DEVICE_AUDIT_PUBLIC_ORIGIN='https://audit.example.test' \
go run ./apps/controller
```

`DEVICE_AUDIT_GITHUB_REQUIRE_2FA` defaults to `true`; `false` admits team
members without GitHub two-factor authentication. `DEVICE_AUDIT_GITHUB_WEB_URL`
and `DEVICE_AUDIT_GITHUB_API_URL` default to github.com and exist for tests.
Prefer environment variables over the matching flags because command-line
arguments are visible in process listings. The redirect URL and public origin
must match the deployed HTTPS values; the controller trusts no forwarded
identity headers. The [deployment guide](../../docs/operations/deployment.md#console-sign-in)
covers the organization's OAuth app approval and the fresh-administrator limit.

## Reproduce the local build

Use the exact Go toolchain declared by `go.mod`, currently 1.27.4. From a clean
checkout, install the pinned Python schema-test dependencies in an isolated
environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r models/test-requirements.txt
go version
go mod verify
make check cross-build
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/controller ./apps/controller
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' make database-check
```

The auth HTTP tests use a temporary TLS fake GitHub, not github.com. The
database test creates isolated databases. These commands do not assert
bit-identical builds or a hosted CI result.

## Acceptance matrix status

The proxy must expose the intended console routes, embedded assets and auth
routes. Enrollment and the [inventory API](../../internal/controller/inventory.md)
need their own explicit exposure policy. Keep the unsigned fixture API private.
This table records local evidence; it does not qualify a production IdP.

| Request or state | Status |
| --- | --- |
| Anonymous `GET /console` or protected HTML | Implemented: redirect to `/auth/login` with allowlisted return path |
| Anonymous JSON, export or mutation | Implemented for current JSON/admin routes: 401 without protected data |
| `/auth/login` | Implemented with bounded one-use state/nonce/PKCE transaction |
| Valid callback with viewer/admin and MFA | Implemented against fake TLS issuer; real IdP not run |
| Missing, expired or reused state, mismatched nonce, invalid token signature, issuer, audience or expiry | Rejected by library/service paths; not every case has a separate browser test |
| Unknown identity, wrong issuer or missing local binding | Implemented: 403, no account creation |
| Forged email, group, organization, proxy identity or device header | Implemented: no header is read for roles; forged-header test passes |
| Viewer reads fleet/device/findings/exports | Enrolled device list/detail implemented; workflow destination is an unavailable state; findings and exports remain absent |
| Viewer performs admin action | Implemented for role bindings: 403 with no mutation |
| Admin performs an allowlisted action | Role-binding management, device revocation and console diagnostic request/cancel require authentication within five minutes. Device revocation appends a durable audit record (#90); other actions have no durable audit event. No console page calls the revocation API yet |
| Missing/invalid CSRF, foreign Origin or mutation over GET | Implemented and tested |
| Exactly 15 minutes idle or eight hours since login | Implemented in memory-store HTTP tests; server, not cookie, controls it |
| Role removed or identity revoked | Implemented: next request denied; server-side session is not authority |
| Session/role store unavailable | Implemented: 503 with a public recovery page, no memory fallback |
| Valid CSRF-protected `POST /auth/logout` | Implemented: server session revoked, cookie expired |
| Replayed cookie after logout or expired session | Implemented in tests; server state rejects reuse |
| Browser Back or shared-cache replay after logout | Chromium test passes: protected responses send `no-store`; Back revalidates and shows no cached account data after logout |
| Device signing, mesh or chain credential as admin identity | Not an accepted admin path; no end-to-end test |
| IdP unavailable | New login fails closed; existing local sessions remain until expiry/revocation |

## Run the browser checks

The test-only dependency is pinned `playwright-core` 1.64.1, Apache-2.0, with no
transitive packages or installation scripts. It provides browser actions and
assertions without adding a frontend runtime or downloading a browser during
`npm ci`. The [Playwright launch reference](https://playwright.dev/docs/api/class-browsertype#browser-type-launch)
describes the explicit executable path used by these tests.

```sh
npm ci --prefix apps/web-console --ignore-scripts
BROWSER_PATH=/absolute/path/to/chromium make browser-check
```

The Go test starts the actual auth service and embedded console against a
test-only identity provider and in-memory test sessions. The provider stands in
for GitHub so the suite can still drive viewer pages, a role GitHub sign-in never
grants. Test control routes exist
only in `_test.go`, and no authentication bypass is compiled into the controller.
The browser ignores certificates only for this disposable loopback test. CI
installs Chromium selected by the pinned Playwright package and runs this target.
The local validation used system Chromium 155.0.8059.84 instead. Remote CI has not
been observed in this change.

The suite covers anonymous direct navigation, allowlisted return paths, the
sign-in callback, viewer denial, admin navigation, logout with the browser's
actual Origin, expired sessions, browser Back after logout, auth-store outages,
keyboard focus, the skip link, 320-pixel navigation, horizontal overflow and
login/navigation/logout without JavaScript. Screenshots are written to
`artifacts/console/` and uploaded by CI. These are test screenshots, not real
fleet data or physical-device evidence.

With JavaScript enabled, the shell conceals content on page exit or when the tab
is hidden. A restored or newly visible tab reloads through session middleware.
A conservative per-page timer also conceals content at that page's session
expiry. Activity in another tab may extend the server session; reload to
revalidate. Without JavaScript, navigation and logout still work, and the server
checks every protected request. The additional concealment and local timer
require JavaScript. No service worker or browser storage contains protected data.

Rendered HTML uses `Referrer-Policy: strict-origin`: paths and queries are
omitted, while same-origin form POSTs retain the Origin needed by CSRF checks.
`no-referrer` caused real Chromium logout forms to send `Origin: null` and fail
closed. CSP permits only same-origin styles/scripts and form actions; inline
scripts, framing and base URL changes are denied.

For a manual synthetic preview, set `CONSOLE_PREVIEW_FILE` to a temporary file
and run the preview test:

```sh
CONSOLE_PREVIEW_FILE=/tmp/device-audit-preview-url \
  go test -count=1 -v -timeout=12m -run '^TestConsolePreview$' ./internal/controller/auth
```

The test writes its loopback HTTPS URL, stays alive
for ten minutes and then exits. The issuer automatically signs in the synthetic
viewer. Use a disposable browser profile that trusts the test certificate.

## Remaining qualification work

- Run the matrix against the selected real IdP, including issuer discovery,
  client authentication method and provider-specific `amr`/`acr` claims.
- Apply the fresh-authentication rule to future sensitive administrator actions.
- Add durable audit events beyond device revocation, login rate limiting and expired session/login-row
  cleanup; qualify IdP single logout or back-channel revocation if required.
- Add evidence pages and bounded exports with server-side resource and action
  authorization. Device pages read enrolled devices; fixtures need `?fixture=`.
- Qualify the freshness thresholds against physical endpoints and per-device cadence.
- Run current and previous stable desktop Chrome, Edge and Firefox checks,
  including keyboard operation, visible focus, 200% zoom and the tested viewport.
- Deploy behind the HTTPS proxy with operator-owned TLS, client secret and
  database credentials. No production browser or identity claim is established
  by this scaffold.

## Lifecycle & audit manifest routes, WEB09 #125

- `GET /console/devices/{device}/lifecycle`: administrator workspace
  rendering saved `cost_age` inputs, sustainability scenario inputs,
  evidence bindings, longevity lookback windows, and live `VerifyAuditManifest`
  provenance. `POST /console/devices/{device}/lifecycle` requires fresh
  administrator authentication (`RequireFreshAdmin`, 5-minute `auth_time`
  window) and enforces non-leaking device-scoped evidence binding (`SEC04 #55`,
  [validation](../../docs/validation/access-policy-55.md)).
- `GET /console/audit-manifests` and `GET /console/audit-manifests/{manifest}`:
  administrator-only inspection of signed audit manifests, basis metadata, and
  live verification checks (`integrity_only`, `endpoint_truthfulness =
  not_established`). Non-admin viewer requests render `403 Forbidden` access
  denied views; cleared/missing metrics never coerce `null` outputs to zero.

## Fleet hierarchy, component trends & diagnostic history, WEB05 #53

- `GET /console/fleet` (viewer or admin): renders enterprise, `group`,
  `network_segment`, and `device` scopes with bounded keyset pagination, explicit
  empty-group states, missing durable inventory/group/segment/component-model
  accounting, deduplicated fleet diagnostic history, and progressive client sync
  against `GET /console/api/fleet/devices`, `GET /console/api/fleet/diagnostics`,
  `POST /console/api/fleet/component-cohorts`, and
  `POST /console/api/fleet/component-batch-recommendations`.
- Cohort and batch recommendation panels require administrator authentication;
  viewer sessions receive an explicit access-denied panel (`403` on the POST
  endpoints).
- `/console/devices/{device}` inspects `DeviceInventoryReader` when wired to
  surface durable `inventory_revisions`, missing-model flags, and links into
  scoped fleet, diagnostic history, and lifecycle report pages.

## Hardware insights (#358)

- The endpoint detects its own maker, model, year and device type at
  enrollment from SMBIOS, the internal panel's EDID and the battery date, and
  signs them into the admission. Admission records them as inventory revision
  1 with endpoint provenance. Nobody types them in.
- `GET /console/insights` (viewer or admin) compares issue rates by maker,
  model, model and year, or component maker and model. Filters are
  `manufacturer`, `model` (requires `manufacturer`), `year` or the range
  `min_year`/`max_year`, `class` (device type), `component_type`,
  `component_maker`, `component_model`, `group`, `segment`, `group_by`
  (`maker`, `model`, `model_year`, `component`) and either `days` (30, 90, 180
  or 365) or an inclusive `from`/`to` range of closed UTC days (YYYY-MM-DD, up
  to 3,660 days). `baseline=previous` compares each group with the equally long
  period before the window instead of the rest of the fleet. Maker, model and
  year options come from each device's latest inventory revision; the other
  filters are typed. Component makers and models come only from inventory
  revisions that list components. The report comes from the fleet reliability
  rollups and shows a pending state until the rollups cover the period.
- The group table shows each group's rate with its 95% interval, the ratio
  to the fleet and to devices of the same type and manufacture year, and the
  observed devices and device-days behind it. A monthly trend chart plots the
  five most observed ranked groups; a month that misses the gates is a gap.
- `POST /console/api/fleet/reliability` (viewer, same-origin CSRF) takes a
  strict `device-audit.fleet-reliability-request.v1` body and returns the
  `device-audit.fleet-reliability.v1` report, for scripts and procurement
  exports. Drill down by narrowing the filters to one group; each group
  carries its monthly trends, top failure modes and breakdown. It answers 409
  while rollups are pending and 422 above one million device-days or an 8 MiB
  report.
- A group is ranked once it has 3 observed devices and 30 observed
  device-days. Rates are issue days per 1,000 observed device-days with a 95%
  interval. The fleet comparison flag is exploratory.
- **Failing hardware** ranks parts (battery, storage, memory, CPU, GPU,
  cooling, network) by issue days. **Why it fails** lists the checks behind
  each part with the rule that fired. **Replacement outlook** and the
  per-group table project months until batteries reach 60% of design capacity
  and SSDs use all rated endurance, at each device's own wear rate in the
  period. CPU, memory and cooling have no wear gauge, so they show causes only.
- `/console/devices/{device}` shows the recorded hardware and links to the
  insights page filtered to that maker and model.
- The browser acceptance fixture `internal/controller/auth/testdata/fleet-100.json`
  is derived from a synthetic 100-node dataset (`measured: false`). Each node is
  one snapshot; the fixture backcasts its history from lifetime totals (one
  charge cycle a day; 8 or, for rack servers, 24 power-on hours a day). It is
  not device evidence.
