# Decisions retained from the handoff

The user explicitly requested a new organization repository and selected reuse
of Shepherd networking. The attached `chat_handoff_full_transcript.md` ends with
Turns 15–17 describing the current direction. Earlier security and fleet-manager
discussion can drift and does not automatically become product scope.

| Decision | Evidence | Treatment |
| --- | --- | --- |
| New repository under i-got-this-faa | Current user request, handoff 15–17 | Dedicated `device-audit`; Shepherd remains separate |
| Go controller | Handoff 15/17 | Selected |
| Go endpoint agent | Handoff 17 | Selected |
| Tailcat / userspace WireGuard / DERP | Current request, handoff 15/17, Shepherd spec 14 | Pinned admitted application adapter; deployed qualification remains open |
| Bespoke prediction model, no Jev | Explicit user statement in handoff 17 | Selected. #33 packages a standard-library L2 logistic baseline on the ML01 study. A larger architecture and endpoint qualification remain open. The artifact is not an ML05 pass. |
| Local training + central aggregation | Handoff 15–17; supplied claims 1/4/8, pp.26-28; [0059]-[0061], pp.13-14 | Core product capability; source references are mapped in SRC05 #72. Two-endpoint training, validated aggregation and evaluated forecast generation remain implementation work. |
| Smart contracts + cryptographic verification | Explicit user statement in handoff 17; description [0078], p.19 and FIG.2, p.31 | Base Mainnet policy selected under #47; contract/deployment implementation open. Claims 1-10 do not expressly specify blockchain or smart contracts. |
| Python + PyTorch | Assistant marked proposed in handoff 17 | #33 uses the standard library for logistic fitting and inference. #103 uses NumPy in the offline evaluator for device-clustered uncertainty and metrics. |
| PostgreSQL | Proposed in handoff; provisional decision in #73 below | Selected provisionally for durable storage; pgx connection and migrations implemented in #19; #83 adds a separate transactional signed-device repository, with HTTP integration pending |
| Windows-first | On 19 October 2026 the owner explicitly requested completion of #14 and confirmed only the existing Windows laptop is available | Select Windows 11 Home Single Language 25H2 x64, build family 26200 with initial baseline 26200.9711, on the available HP Victus 15-fb0xxx/Ryzen 5 5600H/16 GB/AMD plus RTX 3050 laptop configuration as the qualified and tested target. Installs are allowed on x64 Windows 10 1809 (build 17763) and later, and on x64 Windows 11. Other allowed builds are unqualified. Select LocalService with a per-service state SID and default privileges for service implementation. This engineering decision takes effect through review/merge of the #14 decision PR; it is not prior owner approval of every detail or release qualification. Exact boundaries, evidence and remaining gates are in [release scope](roadmap/release-scope.md). |
| Additional endpoint platforms | #14 decision task, 19 October 2026; no additional real endpoint is available | Allow installs on x64 Windows 10 1809 (build 17763) and later, and on x64 Windows 11. Keep other Windows editions/versions/architectures/hardware unqualified and excluded from V1 endpoint support claims, along with Linux, macOS, Android, iOS/iPadOS, ChromeOS, BSD and all other OS/device combinations. Keep portability checks and Linux development/controller/relay hosting separate. No planned task is removed. See the exhaustive [platform matrix](roadmap/release-scope.md#endpoint-platform-matrix). |
| Asset-system integration | Supplied specification [0022] page 4, [00109] page 25, and Figure 2 page 31; explicit blocked disposition recorded by #14 | Blocked because no external system/vendor, adapter contract, fields, credentials, retention or acceptance evidence is selected. Internal inventory remains a subset. #138 retains the block; later selection requires an approved owned, dependency-linked rebaseline. See [release scope](roadmap/release-scope.md#conditional-scope-decisions). |
| Independent network observation | SRC05 finds no defined observer/source/trust boundary in [0051], p.10, [0074], p.18, [0078], p.19 or FIG.2, p.31; #14 records an explicit block | Blocked because the source, permissions, trust boundary, retention and acceptance evidence are unselected. Endpoint telemetry, network identity and chain verification imply no independent observer. #138 owns resolution and any approved rebaseline. See [release scope](roadmap/release-scope.md#conditional-scope-decisions). |
| ML01 dataset/labels/partitions (#22) | Pinned Backblaze 2013 source, custom publisher terms and reproducible manifest | Select a historical HDD recorded-event study with a seven-day horizon, disjoint device cohorts and purged chronological evidence intervals. CPU/GPU/other component labels and matching endpoint SMART telemetry are absent; endpoint failure-prediction claims remain blocked. See the [decision and reproduction commands](../models/datasets/backblaze-2013/README.md). |
| ML05 evaluation and resource thresholds (#86) | Declared 17 November 2026 before any fit; pins the ML01 policy and manifest | Numerical baseline, false-positive, calibration and horizon gates, a once-only device-clustered held-out procedure, and endpoint inference/training budgets tied to the measured laptop. Missing labels or measurements block rather than relax a threshold. See [ML05 thresholds](../models/evaluation/README.md). |
| Frontend | SRC04 #74 and the Next console migration below | One Next.js App Router console built with Bun and shadcn/ui; Go serves sessions, authorization, JSON read models and form handlers. |
| LLM explanations | Optional in handoff | Future optional component; prediction and aggregation do not depend on it |

Scaffold choices made here: private repository by default, stdlib-only local
demo, Go 1.27.1 aligned with Shepherd/Tailcat, an ephemeral bounded sample store,
strict versioned inputs, and explicit errors for unavailable mesh transport.
These choices do not settle production hosting, tenancy, identity, model
runtime, chain or collector cadence.

## Provisional hosting, persistence and tenancy, #73

[Issue #73](https://github.com/i-got-this-faa/device-audit/issues/73) requires
hosting and access boundaries. As of 2026-10-15, its dependency
[#14](https://github.com/i-got-this-faa/device-audit/issues/14) remains open
without a recorded release-platform decision. The following choices are
provisional and reversible, made here for implementation planning rather than
inherited as approved handoff decisions.

- Use one organization per deployment, with a dedicated controller, database,
  mesh identities and secrets. Shared multi-tenant hosting is deferred. The
  candidate schema has no tenant boundary, so request-supplied organization IDs
  cannot authorize access or turn this into a shared service.
- Start with one controller service and one PostgreSQL service on a private
  host, with a persistent database volume. Put the self-hosted DERP service on
  a separate public host without database access or application credentials.
  Expose authenticated bootstrap and administrator access through an HTTPS
  proxy to the private controller. Steady-state device traffic uses the mesh.
- Select PostgreSQL provisionally for durable controller records because a
  relational schema candidate already exists. A controller restart must retain
  committed records, enrollment and revocation state. Database unavailability
  must fail writes rather than acknowledge volatile storage. Restart and backup
  assumptions are in [the database plan](../infra/database/README.md).
- The deployment operator owns server configuration, TLS, database and backup
  secrets. Endpoints own their local private keys. Mesh credentials, device
  signing keys and any future chain signer remain separate. Exposure and
  allowed/denied request cases are in [the networking plan](../infra/networking/README.md).

The current loopback fixture still loses samples on restart. The controller can
connect to PostgreSQL, apply the #19 migrations and host the #82 administrative
OIDC/session surface. #83 adds signed enrollment/evidence repository operations,
and #18 now adds TLS bootstrap admission. Signed telemetry HTTP integration,
relay deployment and the remaining access rules are not implemented. No
production capability or patent verification is established.
SRC05 #72 has reconciled the supplied PDF and recorded its provenance in
[the source map](source/patent-map.md). This does not establish implementation
or patent coverage.

The later [#14 decision](roadmap/release-scope.md) defines one Windows endpoint
qualification target and excludes additional endpoint support claims. Its Linux
endpoint exclusion does not exclude Linux controller or relay hosting. Asset
integration and independent observation have explicit blocked dispositions for
#138. Those blocks do not create a reverse dependency from #14 to #138.
Provider, deployment host OS, sizing, availability and recovery objectives remain
open in the hosting work. Source reconciliation #72 does not settle those choices.
Acceptance evidence still needs database
restart/restore results, authenticated access denials, secret rotation/revocation
checks and direct/relay connectivity on the selected release machines.

## Durable database binding and migrations, DB01 #19

The controller now binds the provisional PostgreSQL decision with
`github.com/jackc/pgx/v5` through `database/sql`. `DEVICE_AUDIT_DATABASE_URL` or
`--database-url` selects the database. Startup pings the database, applies
embedded forward-only migrations and reports the applied `schema_version` from
`/healthz`; a connection or migration failure aborts before the HTTP listener
binds. An empty URL keeps the explicit memory development mode and reports
`database=not_configured`.

`schema_migrations` records each applied version. One PostgreSQL advisory lock
serializes concurrent controllers, each migration runs in its own transaction,
and a failed migration leaves the previous version without dropping or
recreating tables. These are implementation choices under #19, not a retention,
backup, recovery-objective, TLS, least-privilege or production-schema decision.
The candidate `001_initial.sql` and `002_console_auth.sql` tables are applied.
Console role bindings, login transactions and sessions are durable. #83 adds
a separate durable signed-device repository, described below. The fixture API
continues to use memory. #18, #24 and #89 now provide authorized admission,
evidence verification and signed acknowledgements; #90 adds revocation authority. #14 still bounds the deployment
target; no production persistence is claimed.

## Provisional telemetry/inventory contract v2

Task #15 adds a separately named `device-audit.telemetry.v2` proposal alongside
v1. The metric set and explicit units are CPU/GPU utilization, memory/disk/
battery percent, Celsius temperature, and millisecond network latency. Null
metrics require one of `sensor_unavailable`, `not_applicable`,
`permission_denied`, or `collection_error`; known metrics cannot include a
missing reason, and at least one metric must be known. Inventory supports
opaque group/network-segment IDs and up to 64 component records. Telemetry
supports up to 8 bounded log references with opaque IDs, SHA-256, at most 10
MiB per reference, and a time window; raw logs are excluded. These choices are
provisional and platform-neutral; #14's [target matrix](roadmap/release-scope.md)
does not settle provider/feature definitions (#21/#32/#85). SRC05 #72 records metric gaps:
disk space, battery charge and latency cannot stand in for disk health/I/O,
battery health/life and throughput. PDF provenance and claim reconciliation are in
[the source inventory](source/patent-map.md). They do not settle enrollment,
network identity, signature, or chain policies.

## Provisional federated contracts v1, #77

[The federated contract](../packages/contracts/federated-v1.md) binds rounds to
exact base artifacts, features and participant/key eligibility. Complete bounded
binary64 model weights, sample counts and digests are device-signed with #75's
framing; local observations are excluded. Explicit promotion/rejection records
retain candidate/evaluation/policy provenance. Quorum, finite values and exact
compatibility are contract checks, not a training or promotion service. Durable
admission, evaluated aggregation and privacy defenses remain future work.

## Provisional prediction contract v2

Task #16 proposes a separate `device-audit.prediction.v2` contract and leaves
v1 types and fixture behavior intact. Predictions bind an opaque device ID,
model version plus artifact SHA-256 when a model is available, evidence digest,
telemetry schema version, generated/expiry timestamps, health state, and bounded
fault forecasts. Evidence must reference `device-audit.telemetry.v2` in this
proposal. `healthy`, `degraded`, and `critical` states carry a numeric probability
from 0 through 1, the explicit `probability` unit, and a positive horizon in
hours; they also require model and evidence references. `unknown` carries null
probability and horizon plus `insufficient_evidence`, `model_unavailable`, or
`stale_evidence`; a null model reference is required for `model_unavailable`.
Unknown predictions may not carry fault forecasts. Other unknown reasons may
retain a selected model reference as provenance.

Forecasts are limited to eight entries from the provisional set
`cpu`, `gpu`, `memory`, `storage`, `battery`, `thermal`, and `network`. Each has
its own probability unit and positive horizon; a category may recur at
different horizons. These fields do not claim
calibration: no health thresholds, probability relationships, or sum-to-one
constraint are selected. Expiry is stale at the exact `expires_at` instant;
`IsStale(now)` takes its clock explicitly. Timestamp ordering and Go's zero-time
instant check are semantic Go validation rules because JSON Schema checks only
date-time syntax. Shared prediction vectors are validated by Go and Python.
These are provisional contracts; #14's target selection does not establish endpoint model qualification.
SRC05 #72 records the source's warning/degraded terminology difference and
assigns the versioned health policy to #86/#35. #22 selected a historical HDD
dataset study; the source PDF and claim reconciliation are indexed. These contracts provide neither patent
compliance evidence nor a production model capability.

## Provisional diagnostic contracts v1, #76

[The diagnostic contract](../packages/contracts/diagnostics-v1.md) selects two
read-only probe names, explicit typed arguments and bounded wall/output budgets.
Controller-signed single-device assignments and device-signed terminal results
reuse #75's framing with separate version namespaces. SHA-256 correlation binds
the exact signed assignment. Durable first-terminal-wins, duplicate receipts,
reboot interruption and cancellation authority are consumer requirements, not
implemented state. All examples are synthetic; execution, authorization and
restart/race qualification remain future work.

## Typed read-only probe catalog, DIA01 #36

On 18 November 2026 `packages/workflows` gained the endpoint catalog for the
two CT06 probes. One exported check, `DiagnosticArgumentsV1.ValidateFor`, now
serves both assignment validation and the catalog, so the allowlist cannot
drift. There is no generic executor: each probe ID maps to one Go function.

`storage_health.v1` resolves `component_id` only in the form
`storage:disk-<n>`, the OS disk number from 0 to 63. It does not use a serial
number or path. The disk is opened with no access rights and read through
`IOCTL_STORAGE_QUERY_PROPERTY`, including the NVMe health log page. That works
for a standard user, so no privilege is requested. Removable, USB, SD/MMC and
virtual disks are not eligible. A non-NVMe disk reports `not_applicable`
instead of guessing at SMART. Mapping inventory component IDs (#97) to these
local IDs is not done.

`system_errors.v1` reuses the TEL07 reader with the assignment's lookback and
per-log entry limit. It never moves the `--collect-errors` read positions.
Event messages are reduced to a SHA-256 digest. Any process can log under an
arbitrary unregistered source name, so a provider name is kept only when its
publisher is registered and the name is publisher-shaped. Otherwise it is reduced
to its digest. A denied log or disk is a `permission_denied` failure without
retry, elevation or state change. Each OS call is abandoned at the wall budget,
and any outcome observed after it is `budget_exhausted`. Evidence larger than
`max_output_bytes` is never returned. Catalog evidence is in
[probe-catalog-36.md](validation/probe-catalog-36.md).

## Provisional lifecycle contract v2

Issue #78 adds a separate `device-audit.lifecycle.v2` report proposal without
changing v1 or the lifecycle evaluator interface. It binds batch recommendations
and component fault-rate comparisons to cohort, baseline/current windows, and
off-chain evidence. Actionable recommendations require v2 telemetry/prediction
references, age in months, and per-device repair/upgrade/replacement costs in a
declared currency's major units. Missing inputs remain explicit null and force
`insufficient_evidence`; independent analyses can also remain unavailable.

The only supported sustainability proposal is `carbon-reduction.v1`: compare
replacement-baseline and recommended-scenario batch totals over a declared
month horizon, subtract carbon in kg CO2e and e-waste in kg, and score the
nonnegative percent reduction in baseline carbon. It makes no overall
environmental-quality claim. Zero baseline carbon cannot yield a complete score.
Longevity uses months and a confidence probability with ordered bounds.
Component fault rates use percent and changes use percentage points. The
contract README defines the assumptions and semantic validation boundaries.

These are provisional contract choices for review, not a production evaluator,
validated sustainability methodology, calibrated longevity model, fleet trend
service, or patent verification. No raw logs or device IDs are chain payloads;
network identity, device signatures, and future commitments remain separate.
## Provisional enrollment, evidence and acknowledgements, #75

[The envelope specification](../packages/contracts/envelopes-v1.md) builds on
#73's single-organization deployment boundary and #15's telemetry v2 proposal.
Enrollment, evidence and controller acknowledgements have separate v1 namespaces.
Pure Ed25519 from Go's standard library and SHA-256 key fingerprints are selected
provisionally, with a fixed application domain separator and length-prefixed
signing fields. Evidence binds the digest of exact telemetry JSON bytes, avoiding
an unselected cross-language JSON number canonicalization scheme.
[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) and
[Go's Ed25519 documentation](https://pkg.go.dev/crypto/ed25519) support the
algorithm choice; neither establishes a patent requirement, production key
storage, release-machine suitability, or an approved organizational policy.

Sequences are scoped to deployment/device across restarts and keys. Enrollment
starts at 1, evidence at 2, gaps are allowed, and accepted responses require an
atomic durable commit with the high-water mark. Rejection never advances it.
A replay rejection provides no proof of receipt. TEL09 #96 adds exact-request
receipt recovery in the mesh controller without changing this wire contract.
`enrollment_conflict` provisionally describes a binding admission conflict;
`replay` describes a consumed sequence at freshness checking. The pure helpers
cannot decide admission or challenge state, and the schemas only carry outcomes.
Whole-second UTC timestamps, a five-minute future-skew allowance and maximum
lifetimes of ten minutes for enrollment and 24 hours for evidence are provisional
contract bounds. Nullable telemetry values and their explicit units are retained.

Application signing keys, mesh/network credentials, bootstrap authorization and
future chain signing remain separate. No secret bootstrap or mesh credential is
placed in the envelopes. Another owner must review sequence, lost-response,
restart and restore semantics before consumer implementation. #83 now implements
durable challenge storage, atomic consumption and signed
identity/evidence persistence with isolated crash/restart tests. The later #18
implementation below adds authorized challenge issuance and bootstrap admission.
Rotation/revocation authority, protected endpoint key storage and backup-restore
qualification remain open. #17 is not changed by #75.
The #80 shared conformance command below now runs the envelope fixtures.
#14's target selection does not qualify enrollment, service permissions or
endpoint runtime; SRC05 #72
records source reconciliation without establishing implementation or legal coverage.


## Provisional audit commitment contracts v1, #79

[The audit format](../packages/contracts/audit-v1.md) keeps signed evidence and
lifecycle manifest references off-chain. Only a random opaque ID and blinded
SHA-256 commitment are public, under a separate version namespace. Policy,
application signing identity and nonce remain inside the signed private manifest.
Receipt finality and evidence integrity are separate states; missing/expired
evidence differs from digest mismatch. This selects an encoding, not a chain,
finality threshold, resolver, production key store or anchoring implementation.

## Source reconciliation and retained scope, SRC05 #72

The [claim map and disposition register](source/patent-map.md) separate all ten
printed claims from broader description and figure material. Current product
work maps read-only health-specific diagnostics, local training, evaluated
aggregation/forecast workflows, recommendations and methodology-based lifecycle
analysis. This mapping is engineering traceability, not proof of implementation
or legal coverage. It uses the handoff decisions recorded above; the original
transcript was not reread in the Windows source review.

OS tuning, CPU throttling and self-repair in [0062], p.14, [0077], p.19 and FIG.2
stage 208, p.31 conflict with the retained read-only/no-remediation boundary.
That exclusion remains in force. General executable-agent replacement,
hierarchical controllers, gamification, vendor marketplaces and particular
ML/XAI algorithms have unmatched or unselected details. SRC02 #14/CAP02 #138
must explicitly disposition any proposed expansion and approve owned,
dependency-linked rebaseline work. No existing release task is removed here.


## Console and administrator identity, SRC04 #74

**Superseded for rendering on 2026-12-05 by the Next console migration below.**
The session, role and CSRF decisions remain in force.

Select server-rendered Go `html/template` pages, plain CSS and small JavaScript
ES modules for progressive enhancement. Embed templates and static files with
`go:embed` in the controller binary. Fleet tables, filters, evidence detail and
report downloads must work as ordinary authenticated page requests; charts may
add JavaScript while retaining accessible tabular values. This fits the existing
Go service and avoids a second runtime or asset package manager for the initial
console. A separate React application would add client state management
and a Node build without a demonstrated interaction requirement. Revisit that
choice if measured console needs justify it. Templates are trusted source;
evidence strings are untrusted data and must retain contextual escaping. See
[Go's template security model](https://go.dev/pkg/html/template/#hdr-Security_Model).

Target the latest and immediately previous stable desktop Chrome, Edge and
Firefox releases on supported vendor OSes at release qualification. Record exact
versions when tested. Safari, mobile browsers and Internet Explorer are outside
this initial console test target; this does not select endpoint OS support.
Keyboard operation, visible focus, 200% zoom and a 1280-pixel viewport are required
qualification cases. No browser is qualified by this documentation change.

### Next console migration

The console is one Next.js 16 App Router application built by Bun with
shadcn/ui. Go no longer renders console HTML. It proxies `/console`,
`/console/*`, `/_next/*` and `/favicon.ico` to a private Next standalone process
and keeps authentication, authorization, CSRF, durable reads, bounded exports
and form validation in Go. Protected views read JSON from
`/console/api/views/*`; the app shell holds no protected data and checks the
session before rendering. The Next router replaces the old full-document
navigation, and charts follow the shadcn chart primitives. This keeps one UI
runtime and removes the parallel template implementation. See
[console build and browser checks](../apps/web-console/README.md#nextjs-console).

Use one operator-configured OpenID Connect issuer and confidential client per
organization deployment. Select Authorization Code flow with PKCE S256 and a
server-side callback, exact HTTPS redirect URI, state and nonce checks. Validate
issuer, audience, signature, expiry and nonce using a maintained OIDC library
selected during implementation. Never discover an issuer from a request, email
suffix or tenant header. Identify people by the pair of issuer and subject;
operator-managed local role bindings authorize them. Email and IdP group claims
do not automatically grant roles. The operator preprovisions the first admin's
binding in deployment configuration, without a public first-user signup route.
Require MFA at the IdP and reject login if configured MFA policy is not met;
provider-specific `acr`/`amr` mapping must be qualified before deployment.
These are application choices based on
[OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth).
The #82 implementation below records the currently delivered subset.

The controller keeps tokens and session state server-side, in the deployment's
durable store. The browser receives only a random 256-bit opaque session cookie,
`__Host-device-audit-session`, with `Secure`, `HttpOnly`, `Path=/`, no Domain and
`SameSite=Lax` for the top-level OIDC return. Store a digest of the session ID;
never log the cookie, authorization code, tokens or PKCE verifier. Use a separate
one-use login transaction with five-minute expiry. Rotate the session after
login and privilege changes. Enforce a 15-minute idle timeout and eight-hour
absolute lifetime on every request using the server clock; expiry is inclusive.
No silent refresh extends those limits. Revoked users and removed role bindings
lose access on their next request. An unavailable session/authorization store
fails closed with 503, never with fixture or in-memory fallback. These bounds are
provisional policy choices. The
[OWASP session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
explains server-side expiry and cookie protections.

`POST /auth/logout` requires CSRF validation, invalidates the local session and
clears the cookie. GET cannot log out or mutate application state. Local logout
does not promise IdP single logout; another sign-in may reuse the IdP session.
Require explicit IdP reauthentication with `max_age=0` and validated `auth_time`
within five minutes for role changes, enrollment authorization, key revocation
and model promotion. Every state-changing browser request requires an
unpredictable session-bound CSRF token and an allowed Origin. SameSite alone is
insufficient. Login return targets are allowlisted local paths. Protected HTML,
JSON and exports use `Cache-Control: no-store`; expired pages must not reveal
cached evidence through back navigation. No bearer tokens in browser storage.

The single-organization deployment from #73 is the authorization boundary.
`viewer` may inspect device/fleet health, findings, provenance and receipts, and
request bounded report exports. `admin` additionally authorizes enrollment,
revokes devices, creates/cancels allowlisted diagnostic assignments, manages
federated rounds and approves evaluated model promotion, and manages console
role bindings. Admin inherits viewer access. All actions require server-side
resource and action authorization and an audit event; hiding a control is not
authorization. Nobody may request shell execution, remediation or package rollout.
The one exception is the Device Audit agent itself: see
[agent updates](#agents-update-themselves-to-approved-releases-23-december-2026).
Operator-only infrastructure secrets, issuer configuration and chain signer
custody are outside browser roles. Device signing, mesh admission and future
chain credentials cannot create console sessions or grant administrator access.

The [console plan](../apps/web-console/README.md) records local build steps and
the required denied-request matrix. SEC06 #82 now delivers the minimal console,
OIDC adapter, PostgreSQL sessions, role store and protected admin routes
described below. Fleet pages, exports and most administrator actions remain
absent, and the matrix has not been run against a real configured IdP or a
browser. This choice is provisional and reversible; it does not approve
unresolved release scope under #14.

## Administrative authentication implementation, SEC06 #82

[Issue #82](https://github.com/i-got-this-faa/device-audit/issues/82) implements
the minimal console identity boundary selected by #74. It is an application
scaffold, not production identity federation.

- The controller accepts one operator-configured OIDC issuer and confidential
  client. Authorization Code flow uses PKCE S256, state, nonce, an exact
  callback URL and `github.com/coreos/go-oidc/v3` plus `golang.org/x/oauth2`.
  Issuer, audience, signature, expiry and nonce are verified. The issuer is
  never taken from a request, email suffix, tenant header or proxy header.
- Discovery is lazy. An IdP outage fails new logins closed while existing local
  sessions remain usable until expiry or revocation. There is no development
  login bypass.
- A one-use login transaction is stored server-side with five-minute expiry.
  The browser-bound login cookie carries a digest of the state. The callback
  consumes the transaction before exchanging the code, then verifies the
  returned ID token and configured MFA `amr` value. The default required value
  is `mfa`; an empty value relies on the issuer policy. Provider-specific
  `amr`/`acr` mapping is not qualified.
- PostgreSQL `002_console_auth.sql` stores role bindings, login transactions
  and server-side sessions. Sessions use a random opaque cookie
  (`__Host-device-audit-session`), store only the SHA-256 digest, use `Secure`,
  `HttpOnly`, `Path=/`, no `Domain` and `SameSite=Lax`, and enforce 15-minute
  idle and eight-hour absolute expiry with exact boundaries. Session and login
  store failures return 503 rather than using memory fallback.
- Role bindings are keyed by the configured issuer and subject. `viewer` may
  read the minimal console; `admin` may also list and change role bindings.
  Admin inherits viewer. There is no public signup and no role inferred from
  email, group or tenant claims. `--bootstrap-admin` creates a missing first
  admin binding; it never overwrites an existing role. The PostgreSQL store and
  the in-memory test store reject a role change that would leave no admin.
- Changing a binding to a different role revokes the subject's existing local
  sessions. An existing session whose stored role differs from the current
  binding is also denied and revoked, so a failed or incomplete revocation
  cannot grant new authority. Removing a binding or revoking a session denies
  the next request. A previously issued cookie cannot retain removed authority.
- `/console`, `/auth/session`, `POST /auth/logout` and
  `/admin/role-bindings` are protected. Anonymous safe GETs for HTML redirect
  to login; anonymous JSON and mutations return 401 without protected data.
  Unsafe browser requests require an exact `Origin` match and a session-bound
  CSRF token. Wrong-scope requests return 403. Protected responses use
  `Cache-Control: no-store` plus content, referrer and frame protections; console
  pages add a restrictive content security policy.
- Login, logout, allowed requests, denied requests and role changes emit
  metadata-only logs. Cookies, authorization codes, tokens, PKCE verifiers and
  client secrets are not logged. Provider exchange errors are reduced to their
  error type before logging.
- The existing `/v1/telemetry` and `/v1/devices/{id}` fixture routes are not
  administrator surfaces and remain unauthenticated loopback development
  routes. A deployment proxy must not expose them as a substitute for protected
  console or enrollment routes.

Tests use a temporary TLS OIDC issuer and temporary PostgreSQL databases. They
cover login, PKCE exchange, state/nonce rejection, one-use and expired login
transactions, MFA rejection, unknown identities, forged headers, role scope,
CSRF and Origin rejection, logout replay, idle and absolute expiry, role-change
revocation, last-admin rejection, store outage, IdP outage and secret-free logs.
The PostgreSQL lifecycle test covers bindings, login consumption, session touch
and revocation, subject-session revocation and closed-store failure.

Every login requests `max_age=0` and validates signed `auth_time` against the
login transaction and a five-minute window. Role changes require that verified
authentication to be no older than five minutes, plus admin scope and CSRF.
Role updates and session revocation commit in one transaction.

Important gaps remain. Audit events are process logs, not durable records.
A real IdP, provider-specific MFA mapping, browser matrix, IdP single logout or
back-channel revocation, login rate limiting, expired-row cleanup, session
rotation on privilege change by re-login, and production secret custody remain
unimplemented or unqualified. The fixture API still has no device
authentication. This section does not claim production admission, release
qualification, durable telemetry or patent conformance.

## Shared contract conformance, CT05 #80

[The conformance catalogue](../packages/contracts/conformance-v1.md) unifies
existing fixture readers under `make contract-check`. JSON Schema shape,
Go semantic/signature checks and the test-only Python readers have separately
declared expectations. Exact raw-wire cases pin incompatible schema, null,
canonicalization and pure replay/expiry outcomes. Python does not authenticate
signatures, and schema validity cannot establish semantic validity. Hashes and
classifications are retained as CI artifacts. Both owners' fixture review remains
required before dependent implementations merge; no runtime capability is added.

## Transactional device repository, DB02 #83

The owner confirmed repository-only scope on 23 October 2026, including durable
challenge storage/consumption and writer-kill plus PostgreSQL-restart evidence.
Migration 003 adds a database deployment binding and separate trusted signed
identity/evidence tables. Candidate device rows remain unchanged and gain no
trust. Signing enrollment requires no mesh key.

The [repository boundary](../internal/controller/repository.md) verifies existing
v1 envelopes, preserves exact v2 telemetry bytes and signed provenance, and
atomically commits challenge consumption/initial sequence or evidence/updated
sequence. PostgreSQL row locks serialize concurrent writers per device. The
stored mark is independent of sample retention and must be shared by future
diagnostic/federated consumers. Transaction-local synchronous commit overrides
an asynchronous session default; host durability remains a deployment concern.

[PR validation evidence](https://github.com/i-got-this-faa/device-audit/pull/186#issuecomment-6359146745) records real PostgreSQL 17.11
integration, rollback, contention, writer termination and abrupt database
recovery checks. The controller's unsigned fixture route remains in memory.
The later #18 implementation below adds authorized bootstrap admission. Signed
responses, revocation authority/races, authenticated reconciliation, retention and backup-restore qualification remain
follow-on work. No new wire contract, production capability or chain payload is
claimed. Both owners' contract/integration review and a reviewed PR remain
required before merging dependent work.

## One-use bootstrap admission, SEC01 #18

The owner requested completion of #18 on 24 October 2026 after its dependencies
#73, #80, #82 and #83 closed. [Bootstrap admission v1](../packages/contracts/bootstrap-v1.md)
adds a separate wrapper around unchanged signing enrollment v1. Token issuance
requires the existing administrator session, Origin/CSRF checks and verified
OIDC authentication within five minutes. The fresh-admin middleware is shared
with role changes.

Tokens contain 256 random bits, authorize one device in the configured deployment
and expire after ten minutes. Only their SHA-256 digests and issuance provenance
are stored. Challenge creation binds one signing/network key tuple to the token.
A NaCl anonymous sealed box encrypts a fresh 32-byte proof to the endpoint's
canonical X25519 public key. The endpoint signs its recovered proof, network key
and original enrollment fingerprint using the separate Ed25519 key. This proves
possession of both keys without importing Tailcat into the application module.
The implementation uses pinned `golang.org/x/crypto/nacl/box` v0.58.0. Its
required `x/sys`, `x/sync` and `x/text` module versions are recorded in go.mod.

Migration 004 adds bootstrap-token, network-challenge and network-binding tables.
Final admission locks token then challenge and atomically commits both consumed
marks, the signing identity, initial sequence and unique network binding. The
internal signing-only repository path remains separate and grants no network
admission. Both token and envelope expiry are rechecked after possible lock waits.
Network proof plaintext is never persisted; the binding retains public metadata
and the complete signed request fingerprint. Lost COMMIT responses remain
uncertain and retries never fabricate success.

Enrollment is enabled only with a configured deployment ID, PostgreSQL,
administrator authentication, TLS certificate/key files and HTTPS public origin.
The loopback listener uses TLS 1.3 and public proxies must verify TLS upstream.
Forwarded scheme/identity headers cannot bypass these checks. HTTP 201 returns
a TLS-authenticated admission result after commit, not a signed evidence receipt.
The [operator guide](../infra/enrollment/README.md) records configuration,
credential delivery, route exposure and reproduction commands.

Real PostgreSQL/TLS tests cover authorization denials, proof mismatch, expiry,
concurrent start and redemption across independent repositories, key conflicts,
every admission-write rollback and deferred COMMIT failure. An isolated abrupt
PostgreSQL restart preserves both bindings and token/challenge consumption.
These checks use synthetic endpoint keys and precreated local sessions. They do
not qualify a real IdP, browser flow, deployed proxy, physical endpoint, mesh
transport or endpoint key storage. Early bootstrap-token revocation, rate limits,
cleanup, device revocation, key rotation/recovery, authenticated receipt lookup
and off-host backup restore remain separate work. Shared contract/integration
owner review and reviewed PR merges remain required to close #18.

## Inventory assertions, API03 #97

The 27 October 2026 implementation reuses telemetry v2's component/group/segment
shape in separately versioned administrator assertions. Schema version 5 stores
complete inventory revisions tied to signed enrollment, with source references,
observation/recording times and session-derived issuer/subject provenance.
Updates require fresh administrator authentication and optimistic revision
checks; viewer reads support latest and exact historical revisions. Unknown
component identities remain absent, and omitted memberships remain unknown.
This adds neither automatic cohorts nor network authorization. See the
[contract](../packages/contracts/inventory-v1.md) and
[API/storage boundary](../internal/controller/inventory.md).

## Device list and latest state, API01 #28

The controller serves a keyset-paginated, viewer-scoped device list and detail
over the durable repository. Latest state is the evidence row at the device's
committed `last_sequence`, so nothing is cached and a restart changes nothing.
The tenant is the single configured deployment; the client must name it and a
mismatch fails with 403 rather than returning an empty page. Page size is
capped at 100 and an excess is rejected. Sensor availability distinguishes a
reported null (`missing`) from an omitted metric (`not_reported`). See the
[contract](../packages/contracts/device-state-v1.md) and
[API boundary](../internal/controller/inventory.md). Not covered: filtering,
sorting other than device ID, health verdicts, and the web console device view.

## Telemetry and evidence history, API02 #98

History is a per-device, time-windowed read of `device_evidence`, ordered by
`(collected_at, sequence)` with a keyset cursor so equal timestamps page
deterministically. Both window ends are required, the window is capped at 31 days
and the page at 100; excess is rejected rather than clamped. Samples return their
source, receive time, request digest, unit-bearing nullable metrics and
`log_references` (digests only). No new table, so history survives restarts and
the reads reuse the #28 deployment scope. See the
[contract](../packages/contracts/telemetry-history-v1.md) and
[API boundary](../internal/controller/inventory.md). Not covered: retention,
aggregation, export and the web console history view.

## Protected console navigation, WEB01 #29

The 27 October 2026 implementation keeps the SRC04 template/ES-module choice.
`apps/web-console` now owns embedded templates and assets. The existing auth
service authorizes the workspace, device/workflow destinations and administrator
access listing before rendering. Device browsing and workflow execution remain
explicitly unavailable; the shell displays no fixture fleet or fabricated health.

Anonymous navigation preserves only exact allowlisted destinations through OIDC.
Role denials and auth-store outages render public pages without protected account
content. The shell adds responsive navigation, keyboard focus, a skip link and
CSRF-protected form logout that also works without JavaScript. Optional JavaScript
conceals background/history content until the server revalidates the session and
ends the local view at its conservative per-page expiry. Server expiry remains
authoritative. No token is stored in browser storage.

Browser testing found that `no-referrer` caused Chromium logout forms to send
`Origin: null`. Rendered pages now use `strict-origin`, preserving the real
Origin while omitting paths and queries. Authentication and CSRF checks are
unchanged. The [console guide](../apps/web-console/README.md) records the
repeatable browser target, test dependency, evidence and qualification limits.


## Fixture device browsing, WEB06 #99

The console renders named local fixture scenarios through the existing protected
viewer routes. List and detail views share one catalogue under
`apps/web-console/fixtures`, including the unchanged TST02 replay telemetry
payload. Existing telemetry v2 types retain nullable values, missing reasons and
explicit units. No new wire contract, fixture endpoint, database integration or
signing claim is introduced. Shared contract-owner review remains a merge gate
if a later change touches shared fixtures or contracts.

Live and offline are scripted example states under a displayed fixed clock.
Every device page identifies its data as synthetic. Loading and error examples
are explicit previews; authentication failures still fail closed before fixture
rendering. See the [console guide](../apps/web-console/README.md#device-fixtures)
and [local validation](validation/console-fixtures-99.md). Production device reads,
real telemetry freshness rules and health assessments remain separate work.

## Enrolled device freshness in the console, WEB02 #30

`/console/devices` now reads enrolled devices from the durable repository that
serves the device state API. Fixtures moved behind an explicit `?fixture=`
selector, so an unconfigured or failing inventory is never replaced by
synthetic devices. The console receives the repository through `auth.Config`
as a narrow `DeviceReader` interface. The controller maps repository not-found
and invalid-query errors to the console's errors.

Freshness is console display policy, not a wire field. It classifies the
latest sample's observed time against the controller clock: stale at three
minutes, offline at fifteen. Both thresholds are inclusive. Receipt time is
not used, because a drained spool backlog would otherwise look current. The
thresholds are provisional and sized for the 60-second default emit interval;
qualifying them against physical endpoints and per-device cadence remains open.
The device state v1 contract is unchanged.

## Console telemetry and error history, WEB07 #100

`/console/devices/{id}/history` renders the #98 history read through the same
`DeviceReader` seam as the inventory, so it needs no new endpoint or table. The
default window is the last 24 hours; a next-page link pins both window ends
because a cursor is only valid for the window that produced it. Failure classes
map to distinct statuses and copy: empty window (200), store failure (503),
unknown device (404), invalid window, cursor or parameter (400). A
`permission_denied` metric is shown as denied collection, never as zero. Error
evidence is shown only as the sample's digest, size and window. Not covered:
retention, aggregation, charts, export and filtering by error type.

## Admitted mesh application transport, NET02 #25

The 13 November 2026 implementation promotes the NET01 Tailcat pin into the
application module. The independent lab remains separately versioned. Endpoints
import their existing protected, admitted X25519 key. The controller provisions
persistent node/PSK state and startup never generates replacement identities.
An explicit local self-hosted DERP region and a separately delivered server key
pin replace public relay discovery defaults. PSK-bearing addresses use private
files, and unsafe address-debug logging is rejected.

On 16 November 2026 the controller store gained a Windows ACL path beside the
Unix owner/mode path. Both use the same JSON node and PSK fields. Windows
protection is a protected DACL for the current user or an enabled per-service
SID, plus an exclusive lock and reparse/link rejection. It is the permission
equivalent of mode 0700/0600, not DPAPI encryption of controller mesh state.
LocalService without a per-service SID fails closed. A GitHub-hosted Windows
test account can exercise that store; that account is not the selected physical
laptop and is not a LocalService qualification. Power-loss durability remains
unclaimed. Unix still fsyncs the state file and its directory; Windows flushes
the state file and has no directory fsync.

New connections resolve the actual tunnel peer against committed, active
PostgreSQL admission. Each evidence request rechecks admission and scope before
the existing repository independently verifies CT04 signatures, sequence,
freshness and revocation in its transaction. Only signed evidence ingestion is
on the application mesh. Bootstrap, OIDC, inventory and administrator APIs stay
on their separate HTTPS boundary. Unsigned fixture routes are excluded there
when mesh mode is selected. No device key is reused as a chain signing key.

#89 replaced the empty HTTP 204 response with signed acknowledgements; see the
SEC08 decision below. Uncertain commits never become success; callers retain
their original signed envelope. See
the [adapter guide](../networking/mesh/README.md) for commands, failure handling,
restart/direct test scope and unqualified physical/deployed paths. Local
implementation does not complete reviewer/merge or release qualification gates.

## Signed evidence acknowledgements and replay, SEC08 #89

The mesh evidence handler answers with controller-signed CT04 acknowledgements.
A separate PKCS#8 Ed25519 key from `--ack-key-file` signs them. Endpoints pin
its public half with `--controller-ack-key-file`, just as they pin the mesh
server key. We chose operator pinning over adding the key to the bootstrap
response. Operator pinning needs no wire change and keeps the receipt key
separate from the mesh, TLS, device and chain keys. Key rotation is not
implemented.

SEC08 signs `accepted` with the stored receive time after COMMIT. The
PostgreSQL device row lock serializes writers and the mark survives a
controller restart. Signed rejections are limited to correlatable requests
that name the admitted peer's own device. A failed or uncertain COMMIT returns
an unsigned 503. See the [SEC08 validation](validation/replay-acknowledgements-89.md).

## Authenticated spool drain, TEL09 #96

Recover a lost receipt through the same mesh POST. Under the device row lock,
after peer authorization, revocation and signature checks, an exact match
against the stored request digest returns the original receive time. The
controller regenerates the original signed `accepted` with the same pinned
key. This works after expiry and a later commit while the original row is
retained. A different request digest or an absent row at a consumed sequence
stays rejected. A replay rejection cannot authorize retirement. This needs
the existing CT04 acknowledgement and PostgreSQL columns only.

The opt-in service worker retries only the queue head and keeps sampling
during outages. It retires the head through the spool's existing durable
acknowledgement operation. A signed rejection, invalid acknowledgement or
HTTP admission denial logs a stopped delivery state without retiring the
head. Confirmed revocation depends on an authenticated rejection reaching
the endpoint. See the [TEL09 validation](validation/spool-drain-96.md).

## Device revocation authority, SEC09 #90

A fresh console administrator revokes a device with
`POST /console/api/devices/{id}/revocation` and a
`device-audit.device-revocation-request.v1` body. The body carries an opaque
`reason_reference`, never free text. The controller answers with the stored
`device-audit.device-revocation.v1` record: 201 when it revoked the device, or
200 with the original record when the device was already revoked. Actor,
deployment, receive time and enrollment digest come from the server.

We chose to reuse `device_enrollments.revoked_at` as the only admission flag,
because tunnel admission, per-request peer checks and locked ingestion already
read it. Migration 006 adds `device_revocation_events` as the durable audit
record. It holds one row per enrollment and is written in the same transaction
as the flag. Revocation is permanent. NET06 #130 rotates the keys of a device
that is still admitted; it does not clear `revoked_at` or reinstate one.

Revocation takes the device row lock that `AcceptEvidence` takes. We rely on
that lock rather than an application mutex or a stricter isolation level. A
sample already holding the lock is admitted before the revocation. A sample
waiting behind it is rejected. An established tunnel is not cut when the
revocation commits. Its next request fails the peer check and is disconnected.
That request gets an unsigned 403, as an unknown peer does. A sample already
queued on the lock gets a signed `revoked_key`.

Unauthorized attempts are denied by the existing session middleware and logged
as security events. They are not written to the audit table. The relay
admission file stays static, so a revoked peer can still reach the relay until
an operator edits it. The controller still denies that peer. Evidence and
remaining gaps are in [device-revocation-90](validation/device-revocation-90.md).

## Release chain and writer policy, CHAIN01 #47

On 13 November 2026, select Base Mainnet, EVM chain ID 8453, for asynchronous
CT09 blinded audit commitments. Base Sepolia is development-only. Prefer its
expected rollup write-cost advantage over direct Ethereum L1 execution while
accepting sequencer, rollup governance/derivation and Ethereum consensus risk.
This expected cost advantage is an inference, not a measured contract quote.

Use a non-upgradeable registry, a dedicated limited chain writer and a 2-of-3
hardware-backed administrator multisig. Controller audit/device/mesh/OIDC keys
remain separate. A dedicated non-exportable signer service has no plaintext
fallback. Pin network, contract/code, roles and deployment history through a
reviewed descriptor; the committed example is disabled with absent addresses.

Require verified canonical inclusion at or below Base's L1-derived finalized
head, independently cross-checked. Inclusion, `safe`, elapsed time and fixed L2
confirmation counts cannot grant finality. Preserve pending/finalized/reverted
CT09 observations and clear current finality after a proven reorg. Outages or
inconsistent sources make current verification unavailable, not successful or
proven reverted. Keep signed manifests durably off-chain and expose anchoring
as pending/unverified. The [policy](../contracts/release-policy.md) records exact
role limits, fee ceilings, nonce reconciliation, retry and incident behavior,
official protocol sources and follow-on runtime/release gates. No funds, chain
accounts, contract or signer service have been provisioned by this decision.

On 16 November 2026 the same decision gained machine-checked descriptor and
observation fixtures. `contracts/policy` accepts the disabled Base Mainnet
descriptor and rejects incomplete enabled descriptors, zero addresses, null
`enabled`, and local descriptors that use chain IDs 1, 8453, or 84532. Parse,
not the JSON Schema wei pattern, rejects raised fee ceilings. Reference checks
reject listed key and device-identity words and do not prove a name contains
no secret. Observation fixtures require one
finality claim, preserve history, and keep outages and source disagreement
distinct from reverts. Draft 2020-12 schema validation covers the same
descriptor vectors. `ReleaseDeploymentObserved` stays false. No RPC query,
transaction, deployment, measured gas quote, or signer-custody check was added.
The legacy Anchorer interface remains unimplemented.

## Collector permission and cadence harness, TEL04 #85

On 16 November 2026 the telemetry package gained a planning permission catalog,
a 15-second and 60-second cadence scheduler, and an in-process sampler. The
catalog is the minimum read set for the selected sources. It rejects
administrator, LocalSystem, SeDebug, a broad event-log group, WMI ACL changes
and Security-log access. Planning and denied profiles are unattested capability
sets. Native token attestation returns an error, including on Windows, until a
measured LocalService token and a separately provisioned denied token exist.

The sampler preserves nulls on denial, timeout and collection failure, continues
to later sources, and does not insert catch-up sweeps. Its report schema is
`device-audit.collector-budget.harness.v1`. It is not telemetry v1 or v2 and it
carries no device identifier. Process CPU and RSS describe the sampler process
only. The 16 November Linux measurements and the exact remaining physical
Windows steps are in [collector-budget-85.md](validation/collector-budget-85.md).
Those measurements do not approve a production cadence, memory budget or
service-permission claim. The production collector interface still returns
`ErrNotImplemented`.

`AttestNativeToken` still returns an error. A separate manual workflow,
`service-budget.yml`, can install the probe and synthetic harness as Windows
services on a GitHub-hosted `windows-2025` runner under `NT AUTHORITY\LocalService`
and a distinct low-privilege account. Its attestation schema is
`device-audit.service-token-attestation.v1`. That runner is a hosted VM. It
does not satisfy the two-physical-machine gate, and the workflow does not
change sensor, WMI or event-log ACLs or grant administrator rights. The 16
November 2026 run 43859814735 recorded both tokens and the 15s/60s measurements;
the numbers are in [collector-budget-85.md](validation/collector-budget-85.md).
They do not approve a production budget.

## Nullable battery, thermal and GPU collectors, TEL06 #92

On 17 November 2026 `packages/telemetry` gained a `SensorCollector` with four
independently bounded sources: `battery`, `thermal`, `gpu_engine` and
`gpu_vendor`. On Windows they call `GetSystemPowerStatus`, the PDH
`\Thermal Zone Information(*)\Temperature` and `\GPU Engine(*)\Utilization
Percentage` counters, and the already-installed System32 `nvidia-smi.exe` with
fixed arguments. No PowerShell, COM/WMI session, shell, PATH search, driver or
tool install is used. These Go providers replace the probe's CIM classes for
the collector only; the PowerShell probe and the #85 planning catalog are
unchanged, and each source still maps to one catalog capability.

Every reading carries metric, unit, provider and a source-local index label.
Nulls use exactly the telemetry v2 reasons plus a fixed detail word: no system
battery is `not_applicable`; an absent thermal object, no thermal zones or an
unreadable Kelvin value is `sensor_unavailable`; a PDH or vendor access denial
is `permission_denied`; timeouts, panics and unknown errors are
`collection_error`. Provider error text is never exported. Zero GPU engine
instances are `sensor_unavailable`, not `not_applicable`, because the hosted
denied service account in #85 saw zero instances on a VM with an adapter. A
failing source never stops later sources.

`SensorSample.MetricsV2` fills the existing v2 fields without a contract
change: `battery_percent` is the system charge, `temperature_c` is the highest
ACPI zone, and `gpu_utilization` is the highest adapter or NVIDIA utilization.
The NVIDIA GPU temperature never fills `temperature_c`. These aggregations are
provisional and are not health inputs. Provider names stay in the collector and
availability report because v2 has no provider field; adding one needs a
separate contract PR. The endpoint agent's `Collector` still returns
`ErrNotImplemented` until #91 lands CPU, memory, disk and network. Linux and
macOS sources return `sensor_unavailable` (`platform_not_selected`); #14
selects no non-Windows endpoint. Evidence and the remaining two-physical-target
gate are in [sensors-92.md](validation/sensors-92.md).

## CPU, memory, disk and network collectors, TEL05 #91

On 17 November 2026 `SensorCollector` gained `cpu`, `memory`, `disk` and
`network` sources instead of a second collector, so they share the #92
per-source deadline, panic isolation, v2 missing reasons, observation time and
`endpoint_sensor` provenance. On Windows they call `GetSystemTimes`,
`GlobalMemoryStatusEx`, `GetDiskSpaceInformationW` (volume-wide units, so a disk quota cannot skew usage) for each fixed volume and
`GetIfTable2Ex` for hardware, non-filter interfaces. CPU and network rates come
from two counter reads 250 ms apart inside one source read. A counter that moved
backwards is `collection_error` / `counter_reset`; a down, removed or absent
interface is `sensor_unavailable`; a denied volume is `permission_denied` for
that volume only. No rate is negative and no unavailable value becomes zero.

`MetricsV2` now fills `cpu_utilization`, `memory_percent` and
`disk_used_percent` (the fullest fixed volume) without a contract change. v2 has
no network-rate field, so rates stay in the collector sample and availability
report until a separate contract PR. `EndpointTelemetryV2` and
`endpoint-agent --collect-telemetry --device-id` produce a validated
`source = endpoint` payload that `--sign-evidence` accepts for the admitted
device. This replaces the `ErrNotImplemented` collector boundary noted in the
#85 and #92 entries; `UnimplementedCollector` had no caller and was removed.
The HP Victus run, the open second-target and service-token gates are in
[telemetry-91.md](validation/telemetry-91.md).

## Structured Windows error evidence, TEL07 #93

On 17 November 2026 `packages/telemetry` gained `ErrorCollector` for Critical
and Error events (levels 1 and 2) of the System and Application logs only. It
calls `wevtapi.dll` directly. Each record keeps log, record ID, provider, event
ID, level, creation time and a message bounded to 2,048 bytes with an explicit
status (`complete`, `truncated`, `malformed`, `oversized`, `unavailable`). At
most 256 records per log per poll are returned. Computer name, user SID, event
data and XML are not copied. Records are off-chain.

A read position is the last examined record ID plus its creation time. Each poll
classifies the saved record as `continued`, `rollover` (overwritten) or `reset`
(cleared or replaced) and queries `EventRecordID` above the position, so a
repeated poll cannot return a collected record. The endpoint agent saves the
positions in its private state directory with a checksum, and only after the
batch is written; damaged state fails closed. Delivery is at least once: a crash
between output and save can repeat records. Consumers deduplicate on log, record
ID and creation time, because a cleared or replaced log restarts record IDs.
Permission denial, an absent log and timeouts are per-log
outcomes that keep the saved position. Evidence, including an observed Security
log denial on the Victus, is in [error-evidence-93.md](validation/error-evidence-93.md).

## Bounded configurable sampling, TEL08 #94

On 17 November 2026 `packages/telemetry` gained a `Scheduler` driven by a strict
`device-audit.sampling-config.v1` document. Each listed source has its own
start-to-start interval (5–300 s) and deadline (at most 30 s and at most its
interval); unlisted sources are not sampled. Every source runs on its own
goroutine without catch-up. A provider still blocked from its previous read is
not started again, so a hung provider holds one goroutine and records
`collection_error` / `provider_busy` instead of delaying other sources. Emitted
snapshots use each source's latest result; a missing or stale result is a null
(`not_yet_sampled`, `stale_result`), never a reused value. Missing reasons from
providers pass through unchanged.

The configuration declares a sampling budget: process CPU as percent of one
core over the run and peak RSS. The built-in default samples every source at the
15-second TEL04 candidate, the NVIDIA tool at 60 seconds, emits every 60 seconds
and declares 2 % of one core and 64 MiB. The run report compares measured cost
with that declaration; `endpoint-agent --sample` exits non-zero when it is
exceeded. Process CPU excludes child processes such as `nvidia-smi`. The
declaration is the configured ceiling for this measurement, not an approved
production budget.

Synthetic telemetry is no longer the agent's default. The loopback fixture
needs `--fixture` and prints `provenance=fixture`; with no mode the agent
exits with an error. Measurements are in [sampling-94.md](validation/sampling-94.md).

## Predeclared evaluation and resource thresholds, ML05 #86

On 17 November 2026, before any model was fitted, `models/evaluation/ml05-policy.json`
fixed the evaluation gates for the ML01 Backblaze 2013 study. It pins the
partition policy's canonical SHA-256 and the exact `partitions.json` bytes, and
it keeps the 168-hour horizon. Any change to those inputs or to a threshold
changes the policy digest and blocks earlier reports.

The model trains on `train` only. Validation has four positive events, which is
below the 30-event minimum, so only validation negative scores set the 0.5%
(`degraded`) and 0.1% (`critical`) false-positive operating points. Test is
scored once per candidate with no subsampling. Uncertainty comes from a
2,000-replicate device-clustered bootstrap with seed 86. Pass needs average
precision above both the prevalence and SMART-rule baselines at the lower
bound, ROC AUC lower bound ≥ 0.70, test window FPR upper bounds ≤ 1% and ≤ 0.2%,
≤ 10% of never-positive devices alerted, positive Brier skill, observed/expected
0.67–1.5, calibration slope 0.7–1.3, event recall ≥ 0.30 (lower bound ≥ 0.15)
and a median first-alert lead time ≥ 2 days. Fewer than 30 test events or any
other missing count, label class or metric gives `blocked`, never a relaxed
pass.

`degraded` is the interpretation of the source's "warning" health term. Model
health applies only after a pass. Otherwise the result is `unknown`. #35 still
owns combining this with fault history.

Endpoint inference on the selected HP Victus (Ryzen 5 5600H, 12 logical
processors, 15.34 GiB visible, build family 26200) is limited to a 16 MiB
artifact, a 64 MiB working set, p95 200 ms and max 1 s latency, a 2 s timeout,
250 ms CPU per prediction, one prediction per hour and at most 1 s delay to a
concurrent 60 s telemetry sweep. Endpoint training is limited to 256 MiB, one
logical processor, 600 s, once a day, on AC power. Central training is limited
to 30 minutes, 4 GiB and four cores on the hosted Ubuntu runner. A resource
report from a VM or another CPU is blocked. These are budgets, not
measurements of a model. #103, #33 and #104 must produce the reports. The
[ML05 record](../models/evaluation/README.md) and
[validation notes](validation/model-thresholds-86.md) list the commands and
limits.

ML06 #103 evaluated the frozen ML02 model once on the ML01 held-out test
partition. The average-precision improvement bound and three calibration
gates failed. The result keeps this artifact ineligible for model health
classification. The [ML06 evidence](../models/evaluation/README.md#ml06-held-out-result)
records the counts, intervals and operating points.

## Scoped relay and production fallback settings, NET05 #88

On 17 November 2026 the pinned upstream DERP server became a deployable relay,
`apps/relay`, rather than a lab-only handler. Each organization runs one relay
host (#73). The operator chooses a DNS hostname, a certificate chain that must
cover it, a TCP port (443 by convention), a persisted relay key and an
admission file of admitted mesh network keys. STUN, the HTTP/ACME listener,
debug pages and mesh forwarding are off. Certificate issuance and renewal stay
outside the process; a renewed certificate needs a restart.

Relay admission is defense in depth. It sits beside controller admission and
does not replace it. Relay access never grants controller access, and device
signatures and chain keys are not involved. The pinned server supports
admission only through a URL, so the relay serves its allowlist on a loopback
listener with fail-open disabled and re-reads the file for every client. The
file is static until a controller export exists. Revocation is enforced first
by controller admission.

The mesh region file stays the only source of relay configuration.
`relay --print-region` writes a region that the adapter accepts. Production nodes
never use `InsecureForTests`. They may pin the dial IPv4 address and the
certificate (`CertName`, including `sha256-raw:`). Because Tailcat discovers the
controller through the relay, `mesh.CheckRelay` runs before a session starts.
The endpoint refuses to send evidence when that check fails. The controller logs
the failure and keeps its HTTPS boundary running. Neither falls back to public
relays, plaintext or weaker TLS. Evidence and remaining gaps are in
[relay-fallback-88.md](validation/relay-fallback-88.md).

## Windows service host, TEL02 #26

On 18 November 2026 the endpoint gained `--service`, hosted by the Windows
service control manager as `NT AUTHORITY\LocalService` with an unrestricted
per-service SID (`NT SERVICE\DeviceAuditEndpoint`). The installer restricts
the token to `SeChangeNotifyPrivilege`. The service itself refuses any other
account or privilege, an elevated token or a missing service SID, so a
misconfigured install fails with a reason instead of running wider. A
LocalService token alone is not accepted: SEC02 storage binds keys to the
service SID.

SEC02 keys are bound to the service SID and the LocalService DPAPI profile, so
they cannot be provisioned interactively and handed over. The service enrolls
under its own token on first start. The administrator places a one-use
`bootstrap.json` in a directory that only SYSTEM, Administrators and the
service SID can reach. The service deletes it once admission is confirmed, or at
once when it is invalid or expired. After a failed enrollment, such as an
unreachable controller, it stays for the SCM retry; the controller rejects a
consumed token and the token expires in ten minutes. A bootstrap file left beside
an admitted identity is deleted unused. The TLS settings are validated before the
credential is read.

The hosted pipeline is the TEL08 scheduler. Every snapshot with a known metric
is signed with the SEC07 sequence and appended to a synced, size-capped local
file. That file is local evidence, not a spool. On start, a torn final line is
truncated, leaving a sequence gap. At the cap the service stops with an error;
it does not rotate or drop evidence. Delivery and the bounded retrying spool
stay with #27/#95. A non-zero service exit code triggers the SCM recovery
actions (`failureflag 1`). The installer replaces each state DACL instead of adding grants. The service refuses evidence storage open to anyone but SYSTEM, Administrators and itself, because signed telemetry is private device data. Run 3 showed that a non-zero exit is restarted without a reboot. `tools/service` is a development install, not the
#57 package. Evidence is in
[windows-service-26.md](validation/windows-service-26.md).

## Frozen feature version, CT03 #32

On 18 November 2026 the [feature contract](../packages/contracts/features-v1.md)
froze `hdd-smart-7d.v1`, the only feature version. It takes three ML01 SMART
counters, `smart_5_raw`, `smart_9_raw` and `smart_197_raw`, in that order.
`smart_187_raw` and `smart_198_raw` are left out because every one of the
5,091,501 Backblaze 2013 rows has them null. Telemetry v2 metrics and error
events are left out because the selected study has no labels for them, so no
model could be fitted or judged against ML05 on them.

The window is the seven UTC days ending on the `as_of` day. Samples after
`as_of` or before the window are ignored. Each day's value is that counter's
latest non-null reading of the day; no other noise filter, clip or fitted
scaler exists. A counter needs a value on all seven days, otherwise both of its
features are null with `no_observation` or `incomplete_history` and the vector
is `incomplete`. Only a `complete` vector may reach a model. Each counter
yields `log1p(final)` and the signed `log1p` of `final − first`; decreases stay
negative.

Go and Python reference implementations agree within `1e-12` absolute plus
`1e-12` relative on 41 shared vectors, which `make contract-check` runs.
Readers reject any other feature version as `unsupported_feature_version`.

No endpoint collector reads SMART counters, so the endpoint and controller
produce `incomplete` vectors and `unknown` predictions under this version.
This is a planning gap: #102 and #105 can implement the pipeline, but a known
endpoint prediction needs a SMART collector, its Windows permission model and
a decision on NVMe drives, none of which has an issue. The
[validation notes](validation/features-32.md) record the checks.

## Real-device acceptance deferred for #31, #54 and #32 (23 November 2026)

The project owner descoped the items that need hardware or a second approver so
that #31, #54 and #32 can close. This is a scope decision, not a result.

- **Deferred, not met:** two Windows machines enrolling over direct and
  forced-DERP paths (#31); real target-machine LAN/WAN and forced-DERP timings
  (#54); other-owner approval of the shared feature vectors (#32). These need a
  second physical machine, a deployed relay and controller (#73), and a second
  reviewer. None exists.
- **What stands:** same-host Linux evidence in
  [integration-gate-31.md](validation/integration-gate-31.md),
  [recovery-54.md](validation/recovery-54.md) and
  [features-32.md](validation/features-32.md). It does not qualify Windows.
- **Consequence:** the first two target-window gates stay open. No production,
  patent, prediction or privacy claim follows. Anyone merging #101, #102 or #105
  must get the shared-vector approval first.

## Feature preprocessing pipelines, ML07 #102 (23 November 2026)

Training and endpoint preprocessing now build the CT03 input window from their
own data and call the frozen references. They add no rule and no fitted state.

- **Training:** `training_features.training_vectors` gives each ML01 example its
  vector. A Backblaze daily row is one sample at 00:00:00Z. ML01 requires seven
  daily rows but not non-null counters, so a kept example can still be
  `incomplete`; `model_input` refuses it. The policy history must equal the
  seven-day feature window or the stream stops.
- **Endpoint:** `health.Preprocess` keeps each counter's latest reading per UTC
  day before it builds the window. A 15 s sampler yields 40,320 readings a week
  against the contract's 10,080-sample cap, and the reduction is exactly the
  daily value rule, so the vector is unchanged. Readings after `as_of` are never
  read, at sub-second resolution. `endpoint-agent --features` runs it over
  `--sample` output.
- **Shared cases:** nine daily-row cases with hand-written expected vectors cover
  a sparse window, a null sensor, a null first day, a counter reset, a remapped
  SMART 197, rows after the anchor and rows before the window. Go and Python
  match them within `1e-12`.

The endpoint still reads no SMART counter, so every endpoint vector is
`incomplete` with `no_observation` and no known prediction follows. A SMART
collector, its Windows permission model and the NVMe mapping have no issue. The
Backblaze archive was not downloaded; the training stream ran on artificial
frames in its column layout. The [validation notes](validation/preprocessing-102.md)
record the checks. Another owner's review of the shared vectors is still required
before #105 merges.
## Model artifact manifest v1, CT10 #101 (23 November 2026)

[`device-audit.model-manifest.v1`](../packages/contracts/model-manifest-v1.md)
freezes what a model artifact declares and what an activating process checks
before it loads the artifact for inference or as a training base. One publisher
Ed25519 signature binds the artifact SHA-256, architecture, parameter count,
exact runtime name and version, the frozen feature version with its feature
order, and the inference/training purposes. The publisher key is configured on
the activating process; it is separate from device, network and chain keys.

Runtime match is exact, with no range or fallback. The feature list is checked
against the order the feature version freezes, not trusted from the manifest.
An unknown manifest version, an unsupported feature version, an unsupported
architecture, a runtime mismatch, a missing purpose and a digest mismatch each
refuse with their own code before anything is loaded. Go and Python read the
same 25 signed vectors. Python checks everything except the signature, because
`models` has no cryptography dependency.

The manifest contract leaves architecture an opaque ID. Its fixture artifact is
synthetic, and no active-manifest, rollback, expiry or revocation state exists.
The [validation notes](validation/model-manifest-101.md) record the checks.
Another owner's review of the vectors is still required before a consumer
merges. #33's logistic baseline is a separate unsigned artifact; it is not one
of these fixtures and it cannot activate through this manifest.

## Logistic baseline artifact, ML02 #33 (23 November 2026)

Central training fits one L2-regularized logistic regression on the frozen
`hdd-smart-7d.v1` features. The declared spec is
[`models/baseline/training-spec.json`](../models/baseline/training-spec.json):
15 Newton steps from a zero start, L2 of 1 on the standardized weights only,
balanced class weights, population standard deviation from the fit rows, and
no negative subsampling. The penalty is `(l2/2) * ||weights||^2`, so each
Newton step adds `l2 * weight` to the gradient and `l2` to the Hessian
diagonal. The intercept is unpenalized. The seed is 33. The optimizer draws
no random numbers; example order is the ML01 anchor-then-device order. These
choices were written down before the fit and were not revised after seeing
coefficients. The first packaged coefficients omitted the gradient term and
were replaced; the spec file did not change. Validation and test rows are
refused. There is no split argument that can select them.

The learned parameters are the artifact. Provenance stores the dataset digest,
the three split digests, the seed, the feature version, the spec and the
artifact digest. A rerun must match the artifact bytes or stay inside absolute
tolerance `1e-8` and relative tolerance `1e-7`. The run uses the pinned
Backblaze 2013 archive, not a synthetic substitute and not Jev. It does not
sign a CT10 manifest, assign health, pass ML05, or write anything to a chain.
Endpoint qualification and a larger architecture stay open. Details and the
reproduction command are in the [baseline note](../models/baseline/README.md).

## Controller feature extraction, ML09 #105 (23 November 2026)

`BuildDeviceFeatures` gives the controller the same CT03 vector the endpoint
builds. It reads one device's persisted sample references for the seven UTC days
ending on the day of `as_of`, stops at `as_of`, and calls `health.Preprocess`.
There is no second implementation, so the endpoint, training and controller
share one set of rules and one tolerance.

- **Provenance.** The vector names the feature version and its window dates. The
  result adds the deployment, the device, the number of samples read and the
  highest evidence sequence read, so a caller can say which evidence a vector
  held. It is an internal Go type, not a wire contract. No route serves it, and
  a consumer that needs one must freeze a contract first.
- **Time axis.** The window is bound on `collected_at`, as the frozen rules
  require. `received_at` is not read. A late-arriving sample that was collected
  inside the window therefore enters a vector computed after it arrived, and a
  vector computed earlier would not have held it. Reproducing an old vector from
  later storage needs a received-at rule that no issue asks for.
- **Cost.** `PostgresRepository.FeatureEvidence` reads only `sequence` and
  `collected_at` in one query and decodes no payload, because no payload holds a
  counter. A first version reused the paged history read: on 37,441 samples (a
  15 s sampler's week) it took 6.4 to 8.2 s and allocated 450 MB, because every
  page re-checked the device and decoded every payload. The single query takes
  about 0.24 s and allocates 11 MB on the same window. When a SMART counter
  exists, the reference must gain it, and a per-day latest-reading query is the
  next step if that cost matters.
- **Not done.** Telemetry v2 carries no SMART counter, so every controller vector
  is `incomplete` with `no_observation` and no known prediction follows. A stored
  payload cannot carry a known value, so the shared golden cases run through the
  controller's window with a test-supplied reading function. The historical
  type, count and recurrence comparisons and the health thresholds are #106.

The [validation notes](validation/controller-features-105.md) record the checks.
Another owner's review of the shared vectors is still required before this
merges.

## Fault history comparison, ML10 #106 (24 November 2026)

`health.CompareFaultHistory` compares fault reports in the current seven UTC
days ending at `as_of` with the 21 days before them.
`PostgresRepository.DeviceFaultHistory` reads those 28 days from persisted
evidence.

- **Windows.** The current window is the CT03 feature days, so a fault result
  and a feature vector built at one `as_of` cover the same week. 28 days fit the
  31-day history read bound. Both windows use `collected_at`, like #105.
- **Coverage.** A UTC day with at least one persisted sample is sampled. A
  window is sufficient when two thirds of its days are sampled. Missing days
  are unobserved, never fault-free, so an empty fault list does not mean a
  healthy baseline unless both windows are sufficient.
- **Classes.** `recurrent`: reports on two or more current days, or in both
  windows. `isolated`: one current report day, no baseline report, both windows
  sufficient. `baseline_only`: no current report in a sufficient current window.
  Everything else is `insufficient_history`. A burst on one day is counted but
  is not recurrence.
- **Duplicates.** A report is keyed by its evidence digest. The same digest in a
  later sample is a duplicate, counted separately and never a second fault; one
  digest under two types is an error.
- **Count change.** Reports per day in each window, compared exactly. It is
  `unknown` unless both windows are sufficient.
- **Fault type.** Telemetry v2 log references have no type, so every persisted
  report is `unclassified`. A typed fault needs a contract change and a
  classifier; neither has an issue yet.

The result is an internal Go type with no route and no health state. #35 owns
health rules and must not treat "no report" as "no fault": an empty
`log_references` list does not show that error collection ran. The thresholds
are provisional. The [validation notes](validation/fault-history-106.md) record
the checks.

## Model artifact registry, FED07 #112 (24 November 2026)

The controller stores signed model artifacts in PostgreSQL (migration 007) and
serves them through fresh-admin console routes
([contract](../packages/contracts/model-registry-v1.md),
[routes](../internal/controller/model-registry.md)).

- **Trust.** An upload must verify against the publisher key named by
  `--model-publisher-key-file`, a key separate from device, mesh, TLS,
  acknowledgement and chain keys. The artifact is hashed after the manifest is
  authenticated. A console session authorizes the upload; it does not make an
  unsigned artifact trusted.
- **Storage.** Bytes live in a `bytea` column up to the 16 MiB ML05 inference
  budget, so the registry needs no second store and commits bytes and metadata
  together. Artifacts and approvals are immutable by trigger. A version names
  one digest and a digest names one version.
- **References.** `active` and `candidate` are rows. The active row has a
  foreign key to an approval of the same digest, so the database refuses an
  unapproved active model even if a code path forgets to check. Only an
  artifact that declares `inference` can be active.
- **Approval.** An administrator records it with an evaluation digest and a
  policy version. FED10 #115 replaced this with an evaluation-gated promotion:
  there is no approval route and the database refuses an approval without a
  stored passing evaluation.

Not done: publisher-key issuance and rotation, artifact revocation, reference
history, endpoint download over the mesh and #55's access matrix. The
[validation notes](validation/model-registry-112.md) record the checks.

## Durable federated round state, FED01 #40 (26 November 2026)

The controller records each round, its participant snapshot and its transitions
in PostgreSQL (migration 008) behind `federated.Coordinator`
([lifecycle](../internal/controller/federated-rounds.md)).

- **States.** `open`, then `closed` at the exclusive deadline or `cancelled` by
  an administrator. There is no `aggregating` or `promoted` state: those belong
  to FED10 #115 and would claim work nothing does. A trigger refuses any other
  change, so a closed or cancelled round never reopens.
- **Registered base.** A round names a stored artifact by version and digest
  through a foreign key, and the controller checks training purpose, feature
  version and parameter count against its manifest. It does not require the
  base to be approved or active: the digest is what the round fixes.
- **Eligibility.** The snapshot is stored as given and each participant must be
  an enrolled device with that key. Revocation is read again at admission under
  the lock `RevokeDevice` takes, so the snapshot cannot override it.
- **Idempotence.** An identical `OpenRound` returns the stored round at any
  status; different content under the same round or candidate ID is a conflict.
  An admitted participant is returned unchanged after close; that is a record,
  not a new transition.
- **Closing is lazy.** Nothing runs at the deadline. The next call closes the
  round and records it once; `CloseExpiredRounds` is there for a scheduler.
- **Replaced tables.** Migration 001 held unused `federated_rounds` and
  `model_updates` candidates. 008 drops them, and fails first if either has a
  row. FED03 #43 adds its own update table.

Not done: HTTP routes, participant selection, update admission, quorum
assessment, promotion and a scheduler. The
[validation notes](validation/federated-rounds-40.md) record the checks.


## Conditional release scope, CAP02 #138

The [V1 disposition matrix](roadmap/release-scope.md#conditional-scope-decisions)
reconciles the [SRC05 source register](source/patent-map.md#broader-embodiments-unmatched-passages-and-retained-exclusions)
with the SRC02 platform decision, SRC03 single-organization deployment,
SRC04 console and identity choice, CHAIN01 blinded Base commitment policy
and ML06 held-out failure. It keeps external asset integration and independent
observation blocked and classifies unmatched broader embodiments explicitly.
Release gates continue to require measured evidence. MDM, automatic
remediation and arbitrary deployment remain excluded. Any later expansion
requires an approved rebaseline with an owner, dependencies and acceptance
evidence.

## Evaluated controller inference and health assignment, ML04 #35

The controller scores complete CT03 feature vectors only with a registry
artifact whose signed manifest targets `ControllerInferenceRuntime()`
(`device-audit-controller-go` version `1.0.0`, architecture
`logistic-baseline.v1`) for purpose `inference` and whose permanent approval
cites a verified passing ML05 evaluation report under policy `ml05.v1`.
`VerifyEvaluationReport` pins `ML05PolicySHA256`, `ML01PartitionManifestSHA256`,
the 168-hour horizon, minimum cohort counts, device-clustered bootstrap
parameters, all 14 gate thresholds recomputed directly from the metric
intervals, and finite ordered logit operating points
(`degraded_logit <= critical_logit`). The real ML06 baseline evaluation
(`models/evaluation/results/logistic-baseline.backblaze-2013.v1.json`) failed
precision and calibration gates and is rejected alongside forged pass
statuses.

`AssessHealth` (`health-rules.v1`, `packages/health/rules.go`) and
`PostgresRepository.EvaluateDeviceHealth` (`internal/controller/health.go`) read
enrollment state, latest persisted `device_evidence` up to `asOf`, `active`
model registry references, CT03 features (`FeatureEvidence`), and 28-day ML10
fault history (`DeviceFaultHistory`) inside one `REPEATABLE READ READ ONLY`
transaction snapshot. The repository excludes telemetry collected after
`asOf`. The health rules reject future samples and enforce a default
one-hour freshness window. Known predictions expire with the source evidence.
Missing or failed
models, mismatched policy/runtime/digest, incomplete CT03 vectors (including
all real `device-audit.telemetry.v2` samples, which carry no SMART counters),
or insufficient fault windows fail closed to `unknown` (`model_unavailable` or
`insufficient_evidence`) with null probability, null horizon, and empty
forecasts instead of inventing numerical failure risk. With a valid evaluated
model, complete CT03 vector, fresh telemetry, and sufficient current fault
window: critical model -> `critical`; degraded model + `recurrent` fault with
`increased` count change -> `critical`, else `degraded`; healthy model +
`recurrent` fault -> `degraded`; healthy model requires a sufficient 21-day
baseline and no `insufficient_history` fault to report `healthy`, otherwise yielding `unknown` (`insufficient_evidence`).

## Prediction history persistence and queries, ML11 #107

Migration `009_prediction_history.sql` adds append-only `device_predictions` to
persist `EvaluateDeviceHealth` assessments with full provenance: `rules_version`,
`rule_reason`, nullable health (`probability`, `probability_unit`, `horizon_hours`,
`unknown_reason`), `model_status`/`model_error`, evaluated model and ML05 approval
digests, referenced `device_evidence` sequence/timestamps/digests/source/schema,
CT03 feature summary and vector, and ML10 7-day/21-day fault baseline metadata
plus the validated `PredictionV2` payload (`prediction` and `expires_at` remain
`NULL` only when no telemetry existed at or before `as_of`). Foreign keys and
database triggers reject missing/mismatched evidence or model approvals on insert
and refuse updates or deletes. `PostgresRepository.EvaluateAndRecordDeviceHealth`
evaluates and records atomically inside a `REPEATABLE READ` synchronous-commit
transaction; `PredictionHistory` (`GET /console/api/devices/{id}/predictions`)
uses `(as_of, id)` keyset pagination over a max 31-day window and max 100-row
page; `LatestDevicePrediction` (`GET /console/api/devices/{id}/predictions/latest`)
derives `current_health` fail-closed to `unknown` (`stale_evidence`) once
`expires_at` passes. Every read re-verifies referenced `device_evidence` byte
digests and `model_approvals`, failing closed with `ErrPredictionEvidenceBroken`
(HTTP 500) rather than presenting a broken risk value. Console UI rendering
remains scoped to WEB03 `#39`.

## Validating signed federated updates, FED09 #114

Migration `010_federated_updates.sql` adds append-only `federated_updates`
keyed by `(deployment_id, round_id, device_id)` with
`UNIQUE (deployment_id, device_id, sequence)` and foreign keys to
`federated_rounds`, `federated_round_participants`, `device_enrollments`, and
`model_artifacts`, plus triggers enforcing immutability, open-round/window
checks, matching candidate/base/feature/parameter counts, verified
`sha256(weights_bytes) = update_sha256`, finite IEEE754 binary64 weights, and
unrevoked eligible participant keys. `PostgresRepository.AcceptUpdate` and the
admitted mesh route `POST /v1/federated/updates` (capped at 64 KiB for HTTP bodies
and 4096 parameters) acquire locks in `federated_rounds ->
federated_round_participants -> device_enrollments` order to avoid deadlocks with
`AcceptParticipant`, `AcceptEvidence`, and `RevokeDevice`, authenticate the
device key and Ed25519 signature before checking retries, treat identical retries
as idempotent while rejecting different updates (`ErrUpdateConflict`), auto-admit
eligible snapshot participants on first valid update if not already admitted, and
advance `device_enrollments.last_sequence` atomically so telemetry and updates
share one replay high-water mark. Aggregation (`FED03 #43`) and candidate
promotion (`FED10 #115`) remain separate downstream steps.

## Candidate aggregation, FED03 #43

Migration `011_federated_aggregation.sql` adds immutable `federated_aggregations`
recording each closed round's aggregation under the declared
`sample-count-weighted.v1` policy (`packages/federated/aggregation.go` and
`models/src/device_audit_models/federated.py`, using matching Shewchuk binary64
summation and canonical SHA-256 input/artifact commitments).
`PostgresRepository.AggregateRound` reads only persisted `federated_updates` rows
for the round after closing expired rounds at their deadline, persists failed
outcomes (`no_updates`, `insufficient_participants`, `cancelled`, or
`aggregation_failed`) without creating a candidate artifact or touching
`model_references.active`, and on quorum success stores one reproducible signed
candidate artifact in `model_artifacts` (updating `model_references.candidate`
without approval or activation). Retrying a completed aggregation returns the
stored record unchanged, preserving candidate identity across retries and
restarts. Held-out evaluation and promotion remain scoped to `FED10 #115`.

## Signed diagnostic assignments and terminal ingestion, DIA05 #109

Migration `012_diagnostic_assignments.sql` adds `diagnostic_controller_sequences`,
`diagnostic_assignments`, `diagnostic_results`, and append-only
`diagnostic_assignment_events`. Controller-signed `DiagnosticAssignmentV1`
messages use `--diagnostic-signing-key-file` (an Ed25519 key separate from mesh,
TLS, CT04 acknowledgement, publisher, and chain keys) and monotonic
per-(deployment, device) sequences. Fresh console administrators request and
cancel assignments (`POST /console/api/diagnostics/assignments`, `.../cancel`),
viewers query status/pages (`GET /console/api/diagnostics/assignments/{id}`,
`/console/api/devices/{id}/diagnostics/assignments`), and authenticated mesh
peers poll/submit (`POST /v1/diagnostics/poll`, `/v1/diagnostics/results`)
under `device_enrollments -> diagnostic_controller_sequences ->
diagnostic_assignments` lock order. Triggers and controller logic guarantee
at most one terminal state (`succeeded`, `failed`, `cancelled`, `expired`,
`rebooted`, or `rejected`), refuse creation/dispatch/results for revoked
devices, expire overdue leases/deadlines once, keep pending cancellations
queryable across restarts, and advance `device_enrollments.last_sequence`
atomically on result ingestion. Endpoint offline spool/reboot recovery remains
scoped to `DIA06 #110` and forecast-driven triggers to `FED06 #70`.

## Evaluation-gated candidate promotion, FED10 #115 (28 November 2026)

A candidate becomes the active model only through a promotion that reads a
stored held-out evaluation. Migration `013_model_promotion.sql` adds immutable
`model_evaluations` and `model_promotions`, and a trigger that refuses a
`model_approvals` row without a stored passing evaluation of the same artifact.
The active slot references an approval, so no unevaluated or failing model can
be active, even by direct SQL. The manual approval route and `ApproveModel`
are removed.

- **Evidence.** The model publisher signs the ML05 report (a key already
  trusted for manifests, still separate from device, mesh, TLS, chain and
  diagnostic keys). The controller reads every metric itself through
  `health.AssessEvaluationReport` and ignores the verdict inside the report.
  Missing or inconsistent evidence, an interrupted run, a reused held-out set
  or too little data is `blocked`: it cannot pass, and it is not a failed
  model. A candidate has one evaluation because ML05 scores the test partition
  once per candidate; a retry needs a new model version.
- **Frozen gates.** The ML05 thresholds are unchanged. FED10 adds six
  regression gates against the model active at decision time (`fed10.v1`,
  `models/evaluation/promotion-policy.json`). They compare point estimates on
  identical held-out examples, because with a few dozen events an interval
  overlap cannot show a candidate is no worse. Average precision may not fall
  at all; ROC AUC, horizon event recall, both window false-positive rates and
  the device false-alarm fraction have small absolute tolerances. The numbers
  were declared on 28 November 2026 before any federated candidate was
  evaluated, from the scale of the ML05 thresholds and not from model output.
  They are a conservative first policy, not a result. A Go test checks the
  constants against the JSON file, and shared vectors keep the Go controller
  and `device_audit_models.promotion` in agreement.
- **First model.** With no active model only the ML05 gates apply. An active
  model with no stored evaluation, such as one approved before FED10, or one
  scored on other examples cannot be compared, so the candidate is rejected
  (`baseline_not_comparable`) and the active model stays.
- **Decision.** One immutable record per candidate: outcome, reasons, baseline,
  each check, time and actor. `promoted` writes the approval and the `active`
  slot in one transaction under a per-deployment advisory lock that
  `SetModelReference` also takes. `rejected` writes only the record. Both
  clear the candidate slot.

Not done: producing a held-out report for a federated candidate. The offline
runner (`device_audit_models.held_out`) accepts a train-only logistic fit with
its provenance and has no aggregation provenance input, so a candidate report
must still be produced and signed outside this change. No publisher signing
tool or key issuance exists. The recorded ML06 report for the ML02 baseline
fails four ML05 gates, so no model can be promoted on current evidence. Console
views are `WEB04 #49`.

## Endpoint diagnostic assignment execution, DIA03 #38

The existing `--run-assigned-probe` command uses the CT06 contracts published
in #76 and the bounded worker from DIA04 #108. The locally pinned diagnostic
authority signs assignments. The enrolled device key signs results with
sequences reserved by the same allocator used for telemetry. The mesh key
continues to identify the network peer.

Under the identity lock, the endpoint reserves a result sequence and commits
the controller sequence high-water mark for the pinned signing key and the
immutable assignment claim before starting the worker. This
orders acceptance by controller sequence and keeps assignment IDs consumed
across restarts and controller key changes. A crash between durable writes
can leave a sequence gap or a claimed assignment with no result. The result
carries the Windows boot identifier and the digest of the signed assignment.
Before signing a result that references evidence, the endpoint saves the
corresponding bytes in the private identity directory. The standalone command
relies on the operator to retain its result. The service uses the DIA06
outbox below. The wire schema and fixtures carry over from CT06.

See [the validation record](validation/diagnostic-execution-38.md).

## Approved endpoint model staging, FED04 #44

The controller serves active model downloads through the admitted device mesh.
Each request resolves the deployment from network admission. A digest-pinned
artifact request checks the active slot again, and a single registry query
binds the bytes to the exact active version, approval, passing evaluation and
promotion. An old approval without a FED10 promotion cannot authorize this
download. The controller asserts approval over the authenticated mesh. The
publisher's separate Ed25519 key signs the manifest and binds the bytes.

The endpoint downloads the bounded artifact in memory and starts from fresh
registry metadata on retry. Only after checking the publisher signature, CT10
compatibility, size, digest and logistic layout does it publish a single
private staging file under the identity lock. The service's active model files
and evaluation configuration stay outside staging. The bundle records the
approved evaluation digest for handoff. Activation requires its own evaluation
evidence and authorization checks.

See [FED04 validation](validation/model-staging-44.md).

## Managed diagnostic recovery, DIA06 #110

The opt-in service reuses CT06 assignments and results, the admitted device
signature, and the TEL09 mesh connection. It serializes delivery across the
telemetry queue and a one-job diagnostic outbox because the controller uses a
shared device sequence. The outbox durably records claim, start, and signed
terminal envelope. A matching receipt from the pinned controller mesh peer
retires the outbox. Exact retries of a committed result return the original
receipt. CT04 signed telemetry acknowledgements continue to govern telemetry.

Dispatch maintains one live lease per device so a running probe can poll for
cancellation. The controller retains already-dispatched jobs through a
reporting window of 24 hours after the signed deadline and accepts valid
result envelopes within that window. An unfinished claim resolves to
`cancelled` if cancellation is observed, `rebooted` if it had started, or
`rejected` if it had only been claimed. A committed signed outcome retains
its original evidence references across retries and subsequent cancellation.
Raw evidence stays in the private endpoint directory. CT06 wire formats and
fixtures carry over.

See [DIA06 validation](validation/diagnostic-recovery-110.md).

## Atomic staged model activation, FED11 #116

The service activates staged downloads at startup when an administrator
provisions the registry's exact evaluation report. The endpoint rechecks the
deployment, CT10 signature, runtime, features, artifact bytes, and the approved
evaluation digest and gates. It runs the existing isolated worker against a
complete synthetic CT03 feature window and checks the result's model reference
and health fields. The probe runs in the inference goroutine so telemetry
sampling, signing, and spooling can continue.

The identity store holds an activation journal and three rotating snapshot
slots for manifest, artifact, and evaluation. A pending attempt names the
staged input and preserves existing slot references. Activation writes only
to an unreferenced slot and commits the active and last-working references
in one atomic journal replacement. The provisioned baseline is snapshotted
and checked on the first switch. Rejection keeps the active slot selected.
Recovery records an interrupted pending attempt and keeps the active slot.
A fresh staging request can retry the same artifact after an operator
corrects an issue. Inference uses the configured publisher trust root and
rechecks the selected snapshot whenever it scores.

See [FED11 validation](validation/model-activation-116.md).

## Federated round failure containment, FED05 #50

The round pipeline has regression coverage at the PostgreSQL and HTTP
boundaries. Only accepted updates count toward quorum and advance the signing
sequence. A below-quorum deadline closure preserves the registry, and a reported
held-out regression keeps the candidate off the approved download route.
Finite outliers with large declared sample counts can influence the aggregate.
The [validation record](validation/federated-containment-50.md) documents the
fixtures, checks, and residual poisoning cases.

## PKG01 #57 Windows clean install and release provenance

Build the Windows x64 ZIP from the exact reviewed commit using the pinned Go
patch toolchain and fixed archive metadata. Sign the archive digest and source
provenance with a pinned distribution certificate using detached CMS. Keep
release signing and the model publisher, mesh, evidence signing and anchoring
trust roles separate. The runtime is compiled into the agent. The optional
model-bearing package requires the deployment's publisher pin and preflight of
the CT10 model, artifact and passing evaluation. The failed evaluated baseline
remains ineligible for an approved release.

Use the TEL02 service permission model. First start runs with manual startup
and recovery deferred until the service queues a signed Windows sample and
clears the staged bootstrap credential. Rollback discards the new local
installation. If the controller already admitted the identity, the operator
handles that remote state before retrying. The selected hardware and platform
matrix remains the release gate. See the
[Windows package runbook](../packaging/windows/README.md) and
[PKG01 evidence](validation/windows-package-57.md).


## PKG03 uses one live endpoint state across image cutover and recovery

The Windows updater treats the unmarked PKG01 layout as state version 1 and
records that version beside service configuration. The release manifest
declares the candidate version from the exact packaged Go source. An
unsupported declaration or installed marker fails preflight.

An administrator-owned recovery record precedes any SCM changes. The
updater stages the image side by side, stops the service and starts the
candidate with the same LocalService account, per-service SID and
configuration. A trial readiness signal confirms that the candidate can
open the admitted identity and spool, check the reservation mark and run
the retained models. The SCM registration becomes Automatic after trial
readiness. Failure and interrupted-update recovery restore the prior
image registration against the same live data. Copying back ProgramData
could rewind sequence reservations after a trial had signed or delivered
records. The updater therefore preserves the live files throughout.
Release signing, mesh admission, device signatures and controller
acknowledgements retain their separate trust roles.

## Forecast-driven diagnostics read the FED13 verdict and link each job, FED06 #70

Diagnostics launch only when `DeviceForecast` reports `available`. A stale,
superseded, expired or unevaluated forecast launches nothing and returns its
stable reason. Current models emit no per-category fault forecasts, so the
drive-failure model's degraded or critical health assessment is the storage
forecast. A forecast does not name a disk and the storage probe reads
`storage:disk-0`.

Deduplication is stored, not cached. The job ID is derived from the forecast,
an immutable link table is unique per device, assessment time and category,
and an unfinished job for the same probe blocks a newer forecast. A caller
posts to launch; no scheduler is added, so the controller never runs
diagnostics on a timer. The link records the model and evaluation digests but
not result bytes. The trace reads the result through the assignment.

## The controller signs canonical audit manifests over stored evidence, AUD02 #45

The controller builds every manifest itself, from evidence it already stores and
re-verifies (AUD01). The caller names the manifest ID, policy, expiry and
evidence, and never supplies a digest, size, nonce or creation time. The
commitment ID and blinding nonce are 256-bit values from the system random
generator, chosen once and stored with the manifest. Evidence is ordered by
reference ID, so the same request in any order is the same request.

A manifest ID names one manifest forever. A repeat of the identical request
returns the stored manifest, even after its evidence has expired. Any other
request for that ID is a conflict and nothing is replaced. The same evidence
under a new ID gets a new nonce and an unrelated commitment. Each reference
records the model and methodology version that produced it, read from the
stored bytes and their durable source, and no manifest outlives its evidence.

Audit manifests use their own Ed25519 key (`--audit-signing-key-file`), which
the controller refuses to share with the diagnostic key. The manifest holds the
nonce, so reading it needs the administrator role. Only the public commitment is
visible to viewers. The diagnostic result schema joins the manifest's
supported references.

## Verification recomputes from raw rows and claims integrity only, AUD03 #120

Verification never reads a stored digest, status or flag as proof. It loads the
raw manifest and evidence rows, recomputes the signature, commitment, digests,
sizes and device signatures, and compares the evidence with the digests the
manifest signed. A store whose rows were rewritten to look consistent is caught
because the signed manifest holds the original digest. Nothing is written.

Results keep failure kinds apart: an edited record, a missing record, ended
retention, a record of another schema, model or methodology version, a bad
signature and an unenrolled signer are different statuses, and manifest-level
failures decide before any reference, as in CT09. Every report states
`integrity_only` and `not_established`: a valid signature never shows that an
endpoint was truthful. Tombstones wait for the retention work in #132.

## CHAIN07 #123 domain-binds CT09 commitments without rewriting manifests

Use the [EVM v1 encoding](../contracts/commitment-v1.md) to hash the existing
blinded signed-manifest commitment with a fixed version prefix, uint256 chain
ID, 20-byte registry and opaque replay ID. Preserve CT09 ID/B semantics in
stored manifests and receipts; registry state/events carry ID/C instead.
This additive layer avoids changing signed records or publishing private nonce
material. Base native receipts resolve through pinned deployment records and
opaque local references, with CHAIN01 finality rules. Shared fixtures are
specification evidence only. Review and actual EVM/adapter integration remain
consumer merge gates; no live deployment is claimed.

## CHAIN02 #48 enforces append-only commitments and separates chain roles

The non-upgradeable registry takes an explicit administrator and starts with
zero authorized writers. An administrator grants and revokes writers and can
transfer administration through nomination and acceptance. Version zero marks
an unused ID, so all version 1 entries are immutable, including entries with a
zero digest. The writer passes the CHAIN07 digest C and the registry stores and
emits only version, ID and C as audit data. Verifiers independently recompute C
using off-chain evidence and the pinned deployment domain.

The [local EVM verification](../contracts/README.md#local-verification) checks
the shared vectors, exact anchor event and observed failures. Base deployment,
signer custody and native receipt resolution remain separate release evidence.

## LIF01 #46 recommends only from stored, fresh, corroborated evidence

Recommendations are computed per device by a pure policy,
[`lifecycle-policy.v1`](../packages/contracts/lifecycle-recommendations-v1.md),
over records the caller cites from the audit evidence store. The controller
reads those bytes itself, so scope, retention and digest checks apply and the
output cites each record's SHA-256. An at-risk prediction alone never yields
repair, upgrade or replacement: a succeeded device-signed diagnostic result
must also be cited. Stale, unknown or unbound predictions and missing cost or
age inputs give `insufficient_evidence`; invalid inputs are refused. The
output embeds lifecycle v2 so later batch reports can reuse it unchanged.

Thresholds (retain below 0.2 risk, replace at 60 months or when repair costs
half a replacement) are provisional review choices, not calibrated economics.
Sustainability and longevity stay `insufficient_evidence` until LIF02 #121 and
LIF03 #122 supply factors and an estimator. Recommendations are not stored or
anchored and authorize no repair or configuration change.

## WEB08 #111 requests and cancels diagnostics through server-rendered forms

The console requests and cancels diagnostics with plain HTML forms handled by
the console service, matching SRC04's progressive enhancement: they work
without JavaScript, use the existing session, fresh-administrator, Origin and
form CSRF checks, and answer with `303 See Other` so a reload never repeats an
action. The handlers call the same repository operations and diagnostic
signing key as the JSON diagnostics API. The form offers only the two
allowlisted probes, a component ID or fixed window/limit choices, and the
console fixes budgets and lifetime. A server-generated assignment ID makes a
duplicate submission idempotent. Cancelling finished or expired work is refused
rather than reported as cancelled. The browser suite uses an in-memory store
with the same state rules; the PostgreSQL path is tested through the real
handlers in `internal/controller`.

## CHAIN03 #52 submits through one durable request per commitment

The Anchorer is a submission adapter, not a receipt resolver. Each adapter and
CT09 commitment ID has exactly one stored request with a random retry ID; it
must name a stored manifest's public commitment. One EIP-1559 `anchor(1,id,C)`
transaction is signed per request and committed to PostgreSQL before broadcast,
so a restart rebroadcasts the same bytes and nonce instead of signing again.
A per-adapter advisory lock serializes nonce and fee allocation across
controller processes. Deployment identity, writer authorization, the registry
entry for the ID and the fee ceiling and rolling budget are checked before
signing; refusals are appended as fixed outcomes and never produce a receipt.

The writer key stays in a separate service reached by `eth_signTransaction`.
The controller decodes the returned envelope and requires every signed field to
equal the approved call. It cannot recover the sender without secp256k1, so
writer authorization at inclusion stays a receipt check. Fee reservations are
held until receipt reconciliation (#126) releases them, which errs toward
refusing writes. Submission reports `unverified` or `pending` only; finality,
reverts and replacements belong to #126 and verification to #127. The legacy
`Commit`/`Verify` interface was replaced by `Submit`/`Resume` because nothing
implemented it and a receipt with a `Finalized` flag invited a false claim.
[Validation](validation/chain-anchorer-52.md).

## INT03 #41 keeps the prediction and diagnostic gate open

The gate verdict is computed, not written by hand.
`tools/prediction-diagnostic-gate.sh` runs the named feature-parity, health,
diagnostic and console tests (failing on any skip), then reads the stored ML06
report and an optional physical ML05 resource report. It prints `closed` only
when the held-out gate passes, a resource report passes and the browser suite
ran. On 29 November the held-out report fails four checks and no physical
resource run exists, so the gate is open; the software paths pass. A SMART
collector, an eligible model and Windows-target runs are still needed before
any prediction claim. [Record](validation/prediction-diagnostic-gate-41.md).

## WEB04 #49 shows federated rounds stage by stage

The console reads federated rounds directly from the repository, using the
same server-side, role-checked pattern as the prediction pages. It does not add
a JSON API. Each stage (round, participants, aggregation, held-out evaluation,
promotion) has its own state, so a successful aggregation can never read as a
promotion. Only a stored promotion record can show "Promoted". If any stored
stage fails its digest check, or a later stage names a different artifact or
evaluation than the one before it, the whole round is denied rather than shown
in part. Only administrators get the candidate artifact link, and the
download route already requires the admin role.
[Validation](validation/console-federated-49.md).

## LIF02 #121 computes sustainability only from recorded factors

Methodology `device-sustainability.v1` compares one device scenario with
replacing the device now. It uses the same baseline as lifecycle v2
`carbon-reduction.v1`. Every factor (device and part embodied carbon, device
and part mass, grid intensity) comes from an operator file. Each factor has a
fixed unit, a low/point/high range and a cited source. The repository ships no
real factors, only a synthetic fixture. Any missing factor or input, or an
incompatible methodology, gives `insufficient_evidence` with null outputs and
a named reason; no default or nearest factor is used.

Bounds come from interval arithmetic that treats baseline and scenario as
independent. They are conservative ranges, not confidence intervals. A joint
calculation would have to know which factors the two scenarios share, and a
wider range does not overstate savings. Sustainability is a separate,
read-only endpoint, and lifecycle recommendations still say
`sustainability_not_assessed`. Embedding it would need new request fields
(class, grid region, horizon, energy) in the lifecycle recommendation
contract, which is a separate contract change.
[Methodology](../packages/contracts/sustainability-v1.md),
[validation](validation/sustainability-121.md).

## LIF03 #122 extrapolates the stored hazard trend only as far as it was observed

Methodology `device-longevity.v1` turns each stored known-health prediction
into a constant hazard over its horizon, fits a linear hazard trend and solves
the cumulative hazard for the 10%, 50% and 90% failure quantiles, with two
standard errors on each fitted parameter for the bounds. No calibrated
remaining-life model or labelled failure data exists, so the coverage (0.8) is
nominal under the model's assumptions and is labelled as such.

The active health model forecasts 168 hours ahead. A trend extrapolated far
beyond what was observed would claim a precision the evidence does not have,
so the supported horizon is the trend span plus the newest prediction's
horizon. Past it only a lower bound is reported (`horizon_limited`); no output
is a calendar date. Predictions from different models are not combined into
one trend, and a trend whose residual spread exceeds its mean hazard is
treated as contradictory. As in lifecycle-policy.v1, an at-risk or rising
hazard needs a succeeded bounded diagnostic in the window; probe content is
not interpreted. Usage enters only through the health model's telemetry
features: a separate usage factor would be an uncalibrated guess.
Longevity is a separate read-only endpoint, and lifecycle recommendations
still say `longevity_not_assessed`.
[Methodology](../packages/contracts/longevity-v1.md),
[validation](validation/longevity-122.md).


## CHAIN05 #126 finalizes a receipt only on two agreeing nodes at the finalized head

A `ReceiptTracker` observes each stored signed anchor transaction and appends a
receipt row (migration 018, immutable) whenever its state, reason or inclusion
block changes. It follows the CHAIN01 algorithm: the trusted node must show a
successful receipt in the canonical block, exactly the intended registry call
and `Anchored` event, a writer authorized at that block and the stored
commitment, and the block must be at or below its `finalized` head. An
independent node (`DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL`) must then agree on
the block and have finalized it too. Without one, or while it is down, the
transaction stays `pending` (`independent_source_unavailable`); disagreement or
a receipt that is not the intended call is `unverified`. A node outage is
`unverified` (`chain_unavailable`), never `reverted`, and a missing receipt is
`pending` until a consumed nonce proves otherwise. `reverted` is only
`transaction_failed` (mined with status 0), `reorganized` (it had been
included, then lost its canonical block) or `commitment_absent` (nonce consumed
elsewhere and the registry has no entry). The finality time is the local
verification time, not a block time.

A finalized or failed transaction replaces its worst-case fee reservation with
the settled fee, and an absent commitment releases it; every other state keeps
the reservation, so the rolling budget stays conservative. A reorganized
transaction is not rebroadcast or replaced automatically: the policy requires
nonce reconciliation and review first, so that stays an operator step.
[Validation](validation/chain-receipts-126.md).

## CHAIN06 #127 verifies a receipt by recomputing, not by reading stored success

`GET /console/api/audit-manifests/{id}/anchor/verification` (administrators,
read-only, never written to the database) answers one question freshly: does
the chain show exactly the commitment this stored manifest's evidence yields?
It runs the AUD03 manifest verification first (signature, commitment, every
evidence digest, size, version and device signature), then derives the chain
commitment C in the controller's pinned domain from the recomputed CT09
commitment, and compares it with the stored request before asking the chain.
The chain step is the CHAIN05 `Observe` algorithm applied to the recomputed
values, so the stored `anchor_state`, receipt rows and request flags are never
trusted: a stored `finalized` does not make a pending chain verified.

The verdict is one of `verified`, `wrong_digest` (edited evidence, a stored
commitment or chain commitment that differs from the recomputed one, or a
registry holding another commitment under the ID), `wrong_chain` (a request
stored for another chain or registry, or a node that is not the pinned
deployment), `reverted` (`transaction_failed`, `reorganized`,
`commitment_absent`), `evidence_missing`, `evidence_expired`,
`evidence_invalid` (signature), `pending` or `unverified` (outage,
disagreement, no anchor request). Evidence is judged before the chain: when it
cannot be recomputed the chain result is not reported. `verified` states
`scope: integrity_only` and `endpoint_truthfulness: not_established`; its
finality time is the local verification time.

A request stored for another domain is read without the submission-path
domain filter so it is reported as `wrong_chain` rather than hidden. The route
answers 503 until the receipt tracker and the audit public key are configured.
[Validation](validation/chain-receipt-verification-127.md).


## FLEET01 #71 aggregates deduplicated component failure cohorts from durable inventory

Component failure cohort aggregation joins enrolled devices with point-in-time
`inventory_revisions` observed strictly before the requested window cutoff,
reading durable `(component_type, component_model)` and optional `group_id` or
`network_segment_id` without falling back to list indices or device IDs.
Corroborated failure observations come from forecast-triggered diagnostics,
diagnostic assignments corroborated by `degraded` or `critical` predictions,
and elevated fault predictions; failed diagnostic probes (`state != succeeded`)
are excluded and counted separately so probe outages never appear as hardware
failures.

Reports deduplicate repeated deliveries on `(window, device_id, component_id,
evidence_sha256)` while merging `manifest_id`, `assignment_id`, and
`prediction_id` provenance across collapsed duplicates. Cohort rate calculations
keep numerators and denominators inspectable, classify single-device failures as
`isolated_incident` rather than `shared_failure`, require at least
`min_cohort_devices` (default 2) before emitting failure percentages or
percentage-point deltas, and tally missing inventory, missing group/segment,
missing model, unmatched component, and ambiguous multi-component reports
explicitly in `denominators`.
[Methodology](../packages/contracts/component-cohorts-v1.md),
[validation](validation/component-cohorts-71.md).


## FLEET02 #128 recommends evidence-backed batch maintenance or replacement

The administrator-only `POST /console/api/fleet/component-batch-recommendations`
consumes server-derived component cohorts and stored `device_evidence` sample
days. It emits `component-batch-recommendations.v1` with exact windows,
thresholds, denominators, evidence citations, and uncertainty. Maintenance
requires a shared current failure and at least two-thirds per-device UTC-day
coverage in the current window. Replacement also requires at least two failure
days and two affected devices in both windows, a non-decreasing current rate,
and sufficient baseline coverage. An empty failure window yields `no_action`
only when sampling coverage is sufficient. Isolated, undersized, or under-
sampled cohorts return `insufficient_evidence`.

The coverage rule follows the provisional ML10 #106 rule; recurrence and rate
thresholds are descriptive, not fleet-calibrated. Recommendations require
operator review and never execute diagnostics, repairs, or package deployment.
Opaque evidence citations omit device IDs and raw evidence. No release, legal,
or measured fleet-accuracy claim follows from this contract.
[Contract](../packages/contracts/component-batch-recommendations-v1.md),
[validation](validation/component-batch-recommendations-128.md).


## WEB09 #125 inspects audit manifests live and persists validated lifecycle inputs

The console adds administrator-only lifecycle editing and audit manifest
inspection at `/console/devices/{device}/lifecycle`,
`/console/audit-manifests`, and `/console/audit-manifests/{manifest}`. Validated
per-device cost, age, sustainability scenario, and audit evidence selections
persist in PostgreSQL (`device_lifecycle_inputs`, migration
`019_lifecycle_inputs.sql`) via CSRF- and Origin-checked `POST -> 303 See Other`
redirects so refreshes and controller restarts preserve saved inputs.

Invalid submissions return `400 Bad Request`, preserve the operator's submitted
form strings for correction, and leave previously saved inputs untouched. When
required inputs, operator sustainability factors, or longevity trend points are
absent or contradicted, pages display explicit `insufficient_evidence`, `Not
assessed`, `Insufficient evidence`, or `horizon_limited` states with methodology
versions and conservative/nominal (`0.8`) interval notices, never coercing `null`
outputs into zero values. Every audit manifest load runs live
`VerifyAuditManifest` verification without caching verdicts, separating
`integrity_only` verification from `endpoint_truthfulness = not_established`,
and rendering `403 Forbidden` denied views for non-administrator sessions.
[Validation](validation/console-audit-lifecycle-125.md).


## OPS01 #56 packages a single-host Compose deployment

`infra/deploy` starts the controller, PostgreSQL and the DERP relay from images
pinned by digest. Compose has no default for any secret, address or identity,
and the database has no published port or route out. The controller applies its
embedded forward-only migrations before it binds a listener and aborts visibly
on a migration, database, key, descriptor or chain-address error.

The controller now binds a non-loopback literal IP only with the mesh transport,
TLS and a deployment ID, the mode that excludes the fixture routes. A
container's published port needs this; every other mode keeps the loopback-only
rule. The package does not select a signer service, an OIDC provider or a
production chain, and it does not claim availability, key rotation or
reproducibility across hosts.
[Guide](operations/deployment.md), [validation](validation/deployment-56.md).


## SEC04 #55 applies consistent admin, device and tenant access policies

Query-parameter parsing (`parseScopedQuery`), non-cacheable headers (`no-store`,
`nosniff`), fresh-administrator step-up checks (`RequireFreshAdmin`), and
cross-device indirect-reference isolation now apply consistently across
history, diagnostic jobs, lifecycle and cohort reports, model artifacts, and
audit evidence/manifest/anchor loaders and handlers. Cross-device evidence or
assignment references fail without leaking foreign device identifiers or record
kinds, `manifestBasis` binds evidence lookups by device ID, and `packages/audit`
verifiers enforce deployment, device, adapter, writer, and request bindings.
The routes remain scoped to the SEC06 synthetic OIDC role model until a real
identity provider is integrated. [Validation](validation/access-policy-55.md).


## WEB05 #53 completes fleet hierarchy component trends and diagnostic history views

Adds `/console/fleet` (`GET /console/fleet`) plus authenticated PostgreSQL-backed
hierarchy and diagnostic history endpoints (`GET /console/api/fleet/devices` and
`GET /console/api/fleet/diagnostics`), wired alongside the admin-only
component cohort and batch recommendation APIs (`FLEET01 #71`, `FLEET02 #128`),
and enriches `/console/devices/{device}` via optional `DeviceInventoryReader`
(`inventory_revisions`) links. Both SSR HTML and progressive JS query
authenticated routes with bounded keyset pagination, explicit missing metadata
and empty-group reporting, deduplicated diagnostic evidence without
double-counting, and direct links to device diagnostic history, lifecycle
reports, and audit manifests. [Validation](validation/console-fleet-hierarchy-53.md).


## WEB10 #129 shows finality-aware chain verification in the audit manifest console

The administrator-only audit manifest page calls the existing receipt
verification route (`GET /console/api/audit-manifests/{id}/anchor/verification`)
live from the browser and renders each CHAIN06 verdict with its own label,
state and explanation. A missing or unmounted verifier is reported as an error,
never as a verdict, and only report fields are rendered, so raw evidence and
signer keys cannot reach the page. [Validation](validation/console-chain-verification-129.md).


## SEC10 #132 purges expired audit evidence behind explicit tombstones

Raw `audit_evidence` bytes are deleted at exactly their `retention_expires_at`,
by a scheduled controller run (default hourly, `--audit-retention-interval`),
and only together with an immutable tombstone in one transaction; the database
refuses other deletes. Manifests and their references are kept, so the manifest
reference is no longer a foreign key to the evidence (migration 020 checks
existence at insert instead). Verification reports tombstoned evidence as
`expired`, never `verified`, because a tombstone cannot show what the bytes were.
Backup, WAL and replica erasure remain out of scope. [Validation](validation/audit-retention-132.md).


## OPS04 #135 reports readiness from live checks and exports bounded alerts

`/readyz` and `/healthz` check the database, relay and chain live, so a failed
dependency reports not ready instead of the startup status. `/metrics` is
served only behind a bearer token and uses fixed names and labels with no
identifiers. Eight alerts have documented, provisional thresholds and are also
exported as `device_audit_alert_firing`. Series that need the database are
omitted, not zeroed, during an outage. [Validation](validation/ops-health-135.md).

## WEB11 #131 exports reuse the browser view models and are refused, not truncated, when too large

Administrators export a device lifecycle report or a fleet audit report as a
JSON download at `/console/exports/...`. The export is built from the same view
builders as the pages, so figures, uncertainty text, verification status and
receipt state match what the browser shows. Selections are bounded (25
devices, 50 manifests, 2 MiB): a manifest overflow is flagged `truncated`, an
oversized document is refused with 413 and never cut. Exports carry evidence
IDs and digests only, never evidence bytes, keys or raw logs, and evidence past
retention is marked `expired`. When devices are selected, references and device
IDs for other devices are omitted and counted. [Validation](validation/console-exports-131.md).

## SEC11 #133 retires, removes and records key history without any way back

A device is active, revoked, retired or removed, and never moves to an earlier
state. Retirement uses the same admission flag and row lock as revocation, so
jobs, training, telemetry and tunnel admission stop together. It ends the key's
history. Removal needs a retired or revoked device and schedules cleanup of its
audit evidence. Cleanup is a schedule, not a deletion: bytes are purged only by
the SEC10 retention job, never before each record's retention ends, and manifests
and their references are untouched. A database trigger refuses to restore
admission or change a device's signing key, and key history, lifecycle events
and cleanup rows can each be ended or completed once and never deleted. Repeats
return the original record. NET06 #130 later rotates a still-admitted device
without clearing that history: the old key is ended `superseded` and stays
reserved. [Validation](validation/device-retirement-133.md).

## NET06 #130 rotates signing and network identities independently

A device has one current Ed25519 signing key and one current X25519 network
key. Rotating one does not rotate the other, does not rewind `last_sequence`,
and does not clear `revoked_at`. Migration 022 keeps every signing key in
`device_key_history` and every network key in `device_network_key_history`.
The current row is the live key. Older rows stay and are the verification key
for evidence they already signed. A new sequence from a superseded signing key
is `key_mismatch`.

The database allows a signing-key or network-key change only inside the
rotation transaction, through `device_audit.signing_rotation` or
`device_audit.network_rotation`. A direct update, a delete, or a reuse of a
superseded key is refused. Revoke, retire and remove also end the open network
key. The acknowledgement key that signs the rotation receipt is neither the
device key, the tunnel key, nor a chain key. No rotation record is written on
a chain.

The endpoint commits the next sequence and the exact request in
`rotation.journal` before it replaces `identity.keys`. A crash after the
sequence commit retries that request and does not reserve the value again. A
crash after the controller accepts, but before the key files move, is finished
by the next load. A verified rejection keeps the old keys and the consumed
sequence. An unverified error is retried, because a forged denial after a
commit must not strand the device on a key the controller has already
replaced. A lost network-rotation response is retried on the session that is
still open. After that session is gone, a new session tries the replacement
network key from the journal first and uses the stored key only when the
replacement key is not yet the binding. The stored key cannot open a session
once it has been superseded, and it still cannot send any other request.
[Validation](validation/identity-rotation-130.md).

## OPS03 #134 backs up with one snapshot, always encrypted, and installs files only after the database verifies

A backup is one PostgreSQL snapshot dump plus the secrets, config and state
directories, all sealed under an operator passphrase, with a manifest signed under
a key derived from it. There is no unencrypted mode, because the backup contains
the controller's signing keys. The inventory covers every table by row count and
content digest, so a later migration is included without a code change, and it
carries the sequence counters and model artifact digests the issue names. A
restore refuses a non-empty database or directory, restores in one transaction,
recomputes the inventory and requires it to match, and installs keys and
configuration last, so a failed restore leaves nothing a controller could start
from. A mismatch empties the database it just filled. PostgreSQL identity
sequences are checked as "not behind", not equal, because they are not
transactional. Scrypt parameters are fixed by the format and refused if a
manifest names others. Backup scheduling, offsite copy and passphrase escrow are
left to the operator. [Validation](validation/backup-restore-134.md).

## PKG04 #137 uninstalls the service and chooses keep or purge locally

Uninstall stops the Windows service and removes its image. The default
policy keeps the local device keys, the local model and queued evidence.
Purge deletes those three classes by name. The model class is only the
`model` directory beside the installed image, including a `release-<slot>`
image, and not every directory named `model`. The evidence spool lock stays
held until the retention record is written. The state directory is removed
only after that classification, or when it is already empty. A later keep
cannot recreate
a purged identity. Uninstall does not contact the controller, so it can
run while the endpoint is offline, and repeating it does not start a worker.

The endpoint treats a `revoked_key` evidence rejection as ended admission.
Retirement uses the same admission flag as revocation, so no new lifecycle
request is added on the device. The endpoint records that fact in
`admission-ended.json`, stops sampling, and the service exits cleanly so
the SCM does not start it again. Reinstall of that identity is refused.
Reinstall of a retained identity uses the existing admission and does not
submit a bootstrap. Reinstall after purge does not start a worker; a later
clean install enrolls a new device and cannot present the deleted key.
Networking identity, device signatures and chain commitments stay separate.
The retention record and the ended-admission marker carry neither a device
identifier nor key material. [Validation](validation/service-uninstall-137.md).

## INT05 product and failure-path gate (#60)

The release gate for complete product and failure paths is a rerunnable script,
`tools/product-failure-gate.sh`, and a record, not a manual sign-off. The script
requires every named workflow and failure-path test to report PASS, rejects
skips, and recomputes its verdict from the blocked rows of the conditional scope
table and the ML06 report. A blocked scope row, a failing held-out model, an
optional check that did not run, or the absence of a physical two-endpoint run
or release-chain deployment keeps it open. Local Anvil receipt verification is
reported as development evidence and never as release-chain success. No scope
was added or removed. Networking identity, device signatures and chain
commitments stay separate. [Validation](validation/product-failure-gate-60.md).

## SEC05 release authorization review (#62)

Every HTTP route the controller registers has a reviewed authorization class in
`internal/controller/security_review_test.go`. A new route, a removed route, or a
wrapper weaker than its class fails the test, and every state-changing console
route must require an administrator who authenticated within five minutes. The
review found that five console POST routes (lifecycle recommendations,
sustainability assessments, longevity estimates, component cohorts and batch
recommendations) accepted a stale administrator session. They now require a
fresh one, matching the SEC04 record and the HTML lifecycle form. The review is
a source-level check with fixture endpoints, so it does not replace a probe of a
deployed release candidate. Networking identity, device signatures and chain
commitments stay separate. [Validation](validation/security-boundaries-62.md).

## OPS04 disaster recovery drill (#63)

`device-audit-backup drill` extends restore with a recovery proof. It refuses a
backup with any empty required category before touching the target, recomputes
each category's digest from the restored database, and reports restore time and
backup age as measurements. Limits fail the drill only when set, so no recovery
objective is implied. The report carries counts, digests and durations only.
Networking identity, device signatures and chain commitments stay separate.
[Validation](validation/dr-drill-63.md).

## SEC12 release audit (#143)

The release audit is a script and a separate workflow, not a manual sign-off.
Scanner versions are pinned and checked before use; the vulnerability databases
are live, so each report records its timestamp. Findings are matched by stable id
against `tools/release-audit/triage.json`, and a fixture credential is declared
there rather than hidden by an allowlist. The workflow is separate from `Check
scaffold` so a new advisory does not redden unrelated pull requests; it runs when
a release input changes, on the default branch and weekly. Networking identity,
device signatures and chain commitments stay separate.
[Validation](validation/release-audit-143.md).

## OPS05 bounded admission and measured limits (#144)

Requests that reach PostgreSQL pass an admission limiter per class (evidence,
enrollment, console reads): a fixed number in flight, a short bounded queue, and
`503` with `Retry-After` for the rest. A refused request never reached storage,
and the endpoint keeps its signed envelope in its spool, so refusal loses
nothing. In-flight limits sum to the database pool of ten. Refusals are counted,
exported and drive the `admission_overload` alert. The limits are published only
as measured on one host by `make fleet-load`, with synthetic devices kept
separate from sensing capability. Telemetry samples have no retention, so
storage is the binding limit and a follow-up is needed. Networking identity,
device signatures and chain commitments stay separate.
[Validation](validation/fleet-load-144.md).

## DOC06 operator runbooks (#65)

One ordered runbook, `docs/operations/runbooks.md`, links the existing guides
instead of copying them, so a procedure has one owner. It states what is not
available rather than implying it: no operator command starts device key
rotation, controller-side key rotation is not implemented, there is no HTTP route
to open or aggregate a federated round, a restore loses later revocations, and
finality is local to the configured nodes. Alert and overload steps only point to
measured limits and never ask for unbounded remediation. `make runbook-check`
reruns the tests behind each step. Networking identity, device signatures and
chain commitments stay separate. [Validation](validation/operator-runbooks-65.md).

## FIX06S restore closes console credentials (#67)

A restored database carried live console sessions and open login transactions
from the source host, so a session cookie stolen from the old host kept working
on the new one. Restore now revokes them in one transaction after the inventory
has been verified, so the verification still compares the backup's own rows, and
reports the counts. Sign-in is the only cost. Role bindings are restored as
backed up, and bootstrap tokens expire within ten minutes on their own.
Networking identity, device signatures and chain commitments stay separate.
[Validation](validation/release-blockers-67.md).

## DOC07 API reference and traceability (#146)

The API reference is checked, not only written: a test compares its route tables
with the routes production code registers and runs its examples against the real
handlers. A sweep runs every route and holds each row's `executed:` list to the
statuses actually observed; the one route that was not run is `listed`, and only
named examples compare full bodies, so the reference says how much was run.
Requirement-to-evidence traceability is one table in `docs/requirements.md` with
a column for what each evidence set does not show, and the README states its
fixture, platform, model, privacy, chain and patent limits in one section. No
handler, contract or version rule changed; response fields may be added without a
new `schema_version`, and clients must ignore unknown fields, which matches the
existing readers. [Validation](validation/api-reference-146.md).

## FIX06SR server requalification (#148)

Requalification is one command that writes a JSON report naming the candidate
commit, tool versions, a hash of the step and blocker definitions, and each step
result. `verify` refuses a report whose commit does not contain every blocker
fix, whose definitions changed, or that has a failed or unrun step, so evidence
from before a fix cannot close the gate. A step that could not run stays
`not_run` and keeps the gate open rather than being counted as a pass. The
runner changes no handler or contract.
[Validation](validation/server-requalification-148.md).

## E2E01 whole-system test harness (#316)

Component tests, route tests and the one-slice proofs never ran the real
binaries together, so a wiring fault between them could pass every existing
check. `tools/e2e` builds the controller, relay, endpoint agent and backup tool
and runs them as separate processes against a real PostgreSQL, with a local
OIDC issuer so sign-in, CSRF and the fresh-administrator rule run unmodified.
It follows the operator procedures in `docs/operations`, including the two steps
an installer or operator performs by hand: adding an enrolled endpoint's key to
the relay admission file and placing the controller's mesh address in the
endpoint's state. It runs on the host, not in Docker, so `tools/deploy-smoke.sh`
keeps owning the container deployment. It is opt-in (`make e2e-check`), fails
when a journey is skipped, and runs inside the existing `database` CI job so it
reuses that job's PostgreSQL and client tools. It adds no production code. It
claims nothing about Windows collectors, real devices, chain anchoring or the
browser UI. Networking identity, device signatures and chain commitments stay
separate. [Validation](validation/e2e-harness-316.md).

## REL04 release candidate assembly (#149)

A release candidate is one directory built from one commit: reproducible
controller, relay and endpoint binaries, the model and contract inputs, a
manifest of sizes and digests, and drafted notes and install steps, with the
manifest and endpoint provenance signed by the release signer. Verification
works on a fresh copy and takes the signer pin and commit from outside the
download, the same trust model as the Windows installer. The tool has no network
or publishing code and refuses any commit that already has a release tag, so
publication and tagging stay with REL01 and the owner's authorization. The
manifest lists open gates (such as a failing ML05 verdict or a rehearsal signer)
instead of hiding them, and `verify` states that integrity is not approval.
[Validation](validation/release-candidate-149.md).

## REL03 six-gate evidence index and blocker register (#150)

The six gates are the six two-week target windows of the fixed plan. The index
and register are generated from three committed JSON inputs (a task snapshot,
the gate evidence and the blocker entries) so they cannot drift, and `check`
refuses a hidden open task, a broken dependency closure, an open gate without a
blocker or a requirement with no gate evidence. Incomplete evidence is recorded
as a typed blocker with an owner and a closing condition; nothing is closed by a
date or a staging run. The index copies results from existing records and runs no
test of its own. [Validation](validation/release-evidence-index-150.md).

## REL01 release approval record (#68)

The release-approval gate was removed by owner decision on 5 Dec 2026 (the owner declared the project complete); the approval record, its checker and its status document no longer exist. This was a decision by the repository owner (@jR4dh3y), not new evidence: the evidence index and blocker register keep their open entries, and no blocker or gate was closed. Publication (REL02) keeps its authorization, candidate-verification, notes and tag gates.

## REL02 release publication gate (#69)

Publication is one tool with one path: `tools/release-publish/release_publish.py`.
It tags and publishes only when REL01 approval verifies, an authorization file
binds the exact candidate (commit, tag, manifest digest, signer pin, approved
notes digest, both developers), the candidate verifies from a clean copy, the
approved notes are not a draft and state tested platforms, limitations,
migration and rollback without an unsupported claim, and the tag is unused.
Without `--execute` it only reports the gates. After publishing it downloads the
public assets and notes and compares them with the approved candidate; a
mismatch prints `RELEASE INCOMPLETE` and nothing is deleted. No tag or release
exists. [Validation](validation/release-publication-69.md).

## SEC12 revocation journal (#311)

A restore re-applies an append-only revocation journal kept outside the database,
instead of relying on an operator to repeat each revocation. The controller
writes and fsyncs each revocation, retirement, removal and console role change
before its database commit; a write failure refuses the request. Lines are
HMAC-chained under a key derived from `ack.key`, so no new secret exists and a
backup already carries what verifies the journal. The backup manifest records the
head so a shortened journal is refused; restore verifies the journal before the
database is touched. Rejected: a table in the database (lost with it), a signed
export taken at backup time (as old as the backup), and refusing revocation when
the journal fails to open at startup only (a write-ahead failure is what matters).
Limits are in [the record](validation/revocation-journal-311.md). #312 to #314 are
separate.

## SEC13 relay admission follows the device lifecycle (#312)

The controller regenerates `relay-admission.json` from the database and the relay
is unchanged. Rejected: a controller admission endpoint the relay calls, and a
validity time in the file. The relay keeps the previous complete file when a
publication fails, and a `relay_admission` dependency and critical
`relay_admission_stale` alert make that visible. Limits are in
[the record](validation/relay-admission-312.md).

## SEC12 operator path for device key rotation (#313)

A local administrator starts rotation with a `rotate_identity` request in
`service.json` that the service applies at its next start (the packaged Windows
path, since the identity is private to the service account), or with
`endpoint-agent --rotate-identity signing|network --service-config <file>` for a
state owner with the service stopped. The request names the current key, so it
applies once. A failure keeps `rotation.journal` and the next start or run resumes it. It
refuses a signing rotation while evidence signed by the current key is queued,
because the controller would reject it afterwards. The console does not start
rotation: that would need a command channel into the agent, which the bounded
design excludes, and revocation already ends a suspect device without its help.
Controller acknowledgement, audit, diagnostic and relay keys are not rotated in
place; the supported response is a new deployment and re-enrollment, tested in
the end-to-end harness (journey 6c). Rejected: an agent service control that
rotates on a timer (a rotation is rare and an operator should see its result),
and in-place controller key rotation now (endpoints pin those keys and no
contract carries a signed handover). Limits are in
[the record](validation/rotation-operator-313.md).

## SEC12 device lifecycle contract (#314)

The retire, remove and history records get a shared contract
(`device-lifecycle-v1`) with schema, golden vectors and conformance entries,
before the controller consumes it, as revocation does. Decoding is strict: a
repeated, differently cased, unknown or null key is refused, which the earlier
controller-local decoder did not do. Go checks the cross-field rules (state
follows events, one open key of each kind). The audit anchor record and the
diagnostic assignment record and list are deferred, each with its reason in
[the record](validation/device-lifecycle-contract-314.md). Rejected: moving all
four console records in one change, because the anchor and diagnostic views
depend on state vocabularies still moving.

## Console sign-in with GitHub team membership

Status: accepted 1 December 2026. It supersedes the OpenID Connect issuer and
the locally managed role bindings of [SRC04 #74](#console-and-administrator-identity-src04-74)
and [SEC06 #82](#administrative-authentication-implementation-sec06-82).

Operators sign in with a GitHub OAuth app: the web flow with state and PKCE
S256, scopes `read:user` and `read:org`. At every sign-in the controller reads
`GET /user` and `GET /orgs/{org}/teams/{team}/memberships/{login}`. An `active`
member of the configured team is granted `admin`; every other account is denied
and its open sessions are revoked. The session subject is the numeric GitHub
user ID under the issuer `https://github.com`, because logins can be renamed.
Sign-in requires `two_factor_authentication: true` unless the operator sets
`DEVICE_AUDIT_GITHUB_REQUIRE_2FA=false`. The bootstrap administrator and the
`POST /admin/role-bindings` route are removed: team membership is the only role
source. The grant is still written as a role binding, and with the revocation
journal enabled it is journaled with the team as the actor, so a restore
re-applies it. There is no migration path from OIDC sessions or bindings; a
session from the old issuer is revoked on its next use.

Rejected: Dex in front of GitHub, because its ID tokens carry no `auth_time` and
the controller rejects every sign-in without one. Rejected: keeping OIDC beside
GitHub, because two identity paths double the review surface for one demo
deployment.

Limits. GitHub has no ID token and no nonce. The state cookie and PKCE verifier
bind the callback to the login transaction; the provider echoes the
transaction's nonce so the existing check stays uniform, but it proves nothing
on its own. `AuthenticatedAt` is when the code exchange succeeded. GitHub
re-authorizes an app the user already approved without a password or second
factor prompt, so the five-minute fresh-administrator rule now means "a fresh
GitHub authorization", not a fresh credential check. Removing a member takes
effect at their next sign-in attempt or at the session's idle (15 minutes) or
absolute (8 hours) limit, not instantly. The `viewer` role stays in the
authorization model and its tests, but GitHub sign-in never grants it.

## Endpoint service runs as LocalSystem

On 2 December 2026 the owner directed that the endpoint service run as a
privileged service. The battery capacity, NVMe health log and SATA SMART
readings open `\\.\PhysicalDriveN` and the battery devices, which
LocalService cannot do. `DeviceAuditEndpoint` is now created as LocalSystem.
It keeps the unrestricted per-service SID, which still owns the identity,
evidence and enrollment ACLs, and `sc.exe privs` still limits the token to
`SeChangeNotifyPrivilege`, so SeDebug, SeTcb, SeBackup, SeRestore and the
other LocalSystem defaults are absent. The service refuses LocalService,
NetworkService, any other account, a missing service SID and any extra
privilege. The elevation check is removed because a LocalSystem token is
always elevated.

This supersedes the account choice in the TEL02 #26 section above. The
LocalService evidence recorded before this date, such as
[windows-service-26](validation/windows-service-26.md), does not qualify the
LocalSystem service and needs a rerun on the target. Keys are DPAPI-protected
under the service account's profile, so a LocalService installation cannot be
upgraded or reinstalled in place. `Update-DeviceAudit.ps1` refuses it before
stopping the service. The installer records the account in
`service-account`, and `Reinstall-DeviceAudit.ps1` refuses a retained identity
without the LocalSystem record before it registers anything.

`-PurgeState` deletes the keys, the local model and every queued evidence
record, and uninstall does not contact the controller. Before migrating,
confirm that the controller has received the device's latest sample and that
no `spool-*.json` file remains in the evidence directory. If the queue cannot
be drained, for example because the controller is unreachable, the unsent
evidence is lost by the purge. Proceed only once that loss is accepted, then
install with a new bootstrap.

## Telemetry v2 and condition v1 wire extensions, #349

On 7 December 2026 `device-audit.telemetry.v2` and `device-audit.condition.v1`
were updated directly (no v1 compatibility shim — this is the V1 contract) to
carry full NVMe log page `02h`, dedicated GPU thermal, and structured
digest-only error-summary signals:

- **NVMe log page `02h` fields and enforced bus separation:** `StorageConditionV1`
  adds `critical_warning_flags` (`bitmask`, integer 0..255),
  `warning_temperature_minutes` (`minutes`, integer 0..2^32-1),
  `critical_temperature_minutes` (`minutes`, integer 0..2^32-1), and
  `error_log_entries` (`count`, integer 0..10^15). Both Go validation and JSON
  Schema enforce bus separation: `bus_type == "nvme"` forbids `failure_predicted`
  and ATA SMART sector counters, while non-NVMe buses forbid NVMe-only counters.
  `packages/telemetry/condition_parse.go` now emits the raw NVMe `02h` fields
  directly instead of synthesizing `failure_predicted`.
- **Dedicated GPU temperature:** `MetricsV2` adds optional nullable
  `gpu_temperature_c` (`celsius`), kept separate from ACPI `temperature_c` so
  vendor GPU sensors never substitute for missing ACPI zones. `SensorStates`
  now reports all eight metrics in a fixed order.
- **Network byte rates and latency scope:** Local `SensorCollector` byte rates
  (`network_received_rate`, `network_sent_rate`) remain local collector output
  and are intentionally omitted from `telemetry.v2` because transient interface
  traffic volume carries weak standalone hardware-health signal. `network_latency_ms`
  remains optional/nullable in `telemetry.v2`, with endpoint RTT collection
  deferred until a bounded read-only mesh RTT budget is scoped.
- **Bounded digest-only `error_summaries`:** `TelemetryV2` adds optional
  `error_summaries` (max 32 entries) carrying `log` (`System` or `Application`),
  optional publisher-verified `provider`, required lowercase `provider_sha256`,
  `event_id` (0..65535), `level` (1 or 2), `record_count` (1..256), `window_start`,
  `window_end`, `digest_sha256`, and optional `message_sha256`. Raw event text
  is forbidden. Absence or an empty slice never proves error-free operation.

## Hardware wear vs operational pressure in condition-rules.v1, #352

On 7 December 2026 `packages/health/condition.go` updated `condition-rules.v1`
in place to separate hardware wear (`hardware_wear`) from operational and
thermal pressure (`operational_pressure`):

- `ConditionAssessment.HardwareStatus` (mirrored in `Status`) grades only
  hardware wear/failure signals: battery capacity ratio (`< 80%` degraded,
  `< 60%` critical), SATA/other `failure_predicted`, NVMe `critical_warning_flags`
  (bits 0/2/3 critical, bits 1/4 or other non-zero bits degraded), NVMe
  `percentage_used` (`>= 80%` degraded, `>= 100%` critical), `available_spare`
  below threshold (critical), `media_errors > 0` (degraded), ATA SMART 5/197/198
  `> 0` (degraded), NVMe `critical_temperature_minutes` (critical if increasing
  over window, degraded if non-zero lifetime), and window increases in NVMe
  `warning_temperature_minutes` or `error_log_entries` (degraded). `power_on_hours`,
  `unsafe_shutdowns`, and `battery.cycle_count` stay `info` aging context.
- `ConditionAssessment.OperationalStatus` grades operational/thermal load
  independently so sustained workload never impersonates hardware wear:
  sustained CPU (`>= 85%` over `>= 12` samples degraded), sustained memory
  (`>= 90%` degraded, `>= 95%` critical), latest fixed-volume space (`>= 85%`
  degraded, `>= 95%` critical), sustained ACPI temperature (`>= 85°C` degraded,
  `>= 95°C` critical), sustained GPU temperature (`>= 85°C` degraded, `>= 92°C`
  critical), and drive composite temperature (`>= 70°C` degraded, `>= 80°C`
  critical). Missing/null metrics preserve their `missing_reason` and are never
  treated as zero.

## Classified fault recurrence and decoupled deterministic health in health-rules.v1, #354

On 7 December 2026 `internal/controller/faults.go`, `packages/health/rules.go`,
and `internal/controller/health.go` evolved `health-rules.v1` in place:

- **Deterministic fault classification:** `ClassifyErrorSummary` classifies
  structured `error_summaries` by `(log, provider/provider_sha256, event_id,
  level)` into component buckets (`storage`, `thermal`, `power`, `gpu`,
  `memory`, or `<log>:<provider|provider_sha256[:12]>:<event_id>:l<level>`).
  When a sample includes `error_summaries`, those classify the sample's error
  evidence instead of double-counting its raw `log_references` as
  `unclassified`. Legacy samples with only `log_references` continue to map to
  `unclassified`.
- **Decoupled deterministic health layer:** `health.AssessHealth` evaluates
  telemetry freshness, `ConditionAssessment.HardwareStatus`, and `FaultHistory`
  recurrence into `Assessment.DeterministicStatus`, `DeterministicReason`, and
  `FaultStatus` even when no evaluated ML model scored the device (SSD/NVMe-only
  hosts, incomplete HDD vectors, or `model_unavailable`). `Condition.OperationalStatus`
  remains separate and never escalates hardware wear.
- **Fail-closed `PredictionV2`:** `Assessment.Health` and `Assessment.Prediction`
  strictly retain `unknown` with `null` probability and horizon whenever no
  evaluated model scored a complete vector. When an evaluated model succeeds,
  `combineModelFaultsAndCondition` composes model status, fault recurrence, and
  hardware condition while preserving the model's probability and horizon.

## NVMe 7-day feature contract (`nvme-health-7d.v1`) and per-drive preprocessing, #353

On 7 December 2026 `packages/contracts/features_v1.go`, `features-v1.schema.json`,
`models/src/device_audit_models/features.py`, `packages/health/preprocess.go`,
`internal/controller/features.go`, and `apps/endpoint-agent/inference_service.go`
added the frozen `nvme-health-7d.v1` feature version and generalized drive
preprocessing from single-HDD extraction to bounded per-drive extraction:

- **Frozen `nvme-health-7d.v1` (21 features):** Ten NVMe log page `02h` counters
  (`percentage_used`, `available_spare_percent`, `media_errors`, `unsafe_shutdowns`,
  `power_on_hours`, `temperature_c`, `critical_warning_flags`,
  `warning_temperature_minutes`, `critical_temperature_minutes`, `error_log_entries`)
  each yield `.last` (`log1p_<unit>`) and `.delta` (`signed_log1p_<unit>`), plus
  `temperature_c.max` (`log1p_celsius`) over the 7 UTC daily-latest readings.
  Missing days remain `no_observation` or `incomplete_history` and are never
  zero-filled. Both Go and Python references pass shared golden conformance
  vectors within `1e-12` tolerance.
- **Per-drive routing:** `health.Drive.FeatureVersion` routes `media_type == "hdd"`
  to `hdd-smart-7d.v1` and `bus_type == "nvme"` to `nvme-health-7d.v1`. SATA SSDs
  and unknown media stay on `condition-rules.v1` hardware wear checks until a
  labeled SATA SSD feature version exists.
- **Bounded multi-drive state:** Controller `payloadDriveReader` decodes each
  UTC day's latest sample reporting any HDD or NVMe drive and produces per-drive
  `DeviceFeatures.Drives` (`<= MaxConditionStorageV1`). Endpoint `serviceInference`
  maintains one 7-day ring per drive (`<= MaxConditionStorageV1`), evicting drives
  unseen for a full 7-day window.

## Calibrated logistic architecture (`logistic-calibrated.v1`) and B-07 root cause, #350

On 7 December 2026 `models/src/device_audit_models/baseline.py`,
`models/baseline/training-spec-calibrated.json`, and `packages/health/logistic.go`
added deterministic train-only device-grouped out-of-fold Platt calibration:

- **B-07 root cause:** `logistic-baseline.backblaze-2013.v1` failed ML05
  calibration gates (`brier_skill = -92.18`, `O/E = 0.00517`,
  `calibration_slope = 0.637`) primarily because `class_weight: "balanced"`
  upweighted positives ~571x without train-only probability calibration. It
  beat `smart_rule` on point AP (`+0.0460`) but its 95% lower CI dipped to
  `-0.0153` over 45 test failure events.
- **Calibration contract:** Architecture `logistic-calibrated.v1` embeds
  5-fold device-grouped out-of-fold Platt parameters (`calibration.slope`,
  `calibration.intercept`, `method: "platt_oof_device_grouped"`) trained
  exclusively on inner-train folds with per-fold standardization (zero device
  or scaler leakage). `ParameterCount` increases by 2 (`featureCount + 3`),
  preserving exact Go/Python scoring parity within `1e-12` and staying far
  below ML05 artifact/latency/RSS budgets.
- **Held-out hygiene:** `logistic-baseline.backblaze-2013.v1` keeps its
  recorded failed ML06 report untouched. No synthetic substitute is evaluated
  as a Backblaze held-out result; evaluating `logistic-calibrated.backblaze-2013.v1`
  requires the pinned Backblaze 2013 archive in CI without tuning on `test`.

## NVMe evaluation policy (`ml05-nvme.v1`) and dataset gate, #355

On 7 December 2026 `models/evaluation/ml05-nvme-policy.json`,
`models/datasets/nvme-health/`, `models/baseline/training-spec-nvme.json`, and
`models/src/device_audit_models/nvme_pipeline.py` declared the pre-fit NVMe
evaluation policy and calibrated `nvme-health-7d.v1` training pipeline while
leaving `models/evaluation/ml05-policy.json` (`ml05.v1`) immutable:

- **Predeclared `ml05-nvme.v1` policy:** Pins `feature_version: "nvme-health-7d.v1"`,
  `policy_sha256: 1873c57c73b8b4014d2df40637abc6f79f896736660419eb8e10b88aa4c856b3`,
  prevalence and deterministic `nvme_rule` baselines, false-positive,
  calibration, and horizon gates, 2000-replicate device-clustered bootstrap,
  5-fold device-grouped OOF calibration, and identical endpoint resource
  ceilings (`<= 16 MiB` artifact, `<= 64 MiB` peak RSS, `p95 <= 200 ms`,
  `<= 1000 ms` max latency).
- **Honest dataset gate:** Public SSD datasets reviewed (Backblaze SSD Drive
  Stats, Alibaba SSD FAST '20) lack standardized longitudinal NVMe log page
  `02h` counters (`critical_warning_flags`, thermal minutes,
  `error_log_entries`) with consumer-laptop failure labels. Rather than
  fabricating synthetic labels, `models/datasets/nvme-health/partitions.json`
  records `status: "awaiting_labeled_dataset"`, causing held-out evaluation to
  fail closed with `status: "blocked"` until a real labeled NVMe dataset
  satisfies `minimum_evidence`.

## Multi-feature-version evaluated models and `PredictionV2.Forecasts`, #356

On 7 December 2026 `packages/health/evaluation.go`, `packages/health/rules.go`,
`infra/database/migrations/024_model_feature_slots.sql`,
`internal/controller/model_registry.go`, `model_promotion.go`, `health.go`, and
`apps/endpoint-agent/inference.go` + `model_activation.go` generalized model
verification, registry slots, and inference to run multiple active evaluated
models simultaneously keyed by `feature_version`:

- **Pinned evaluation policy map:** `health.EvaluationPolicyForFeatureVersion`
  pins `ml05.v1` strictly to `hdd-smart-7d.v1` and `ml05-nvme.v1` strictly to
  `nvme-health-7d.v1`. Reports with cross-applied policies or unsupported
  feature versions fail closed.
- **Per-feature-version active registry slots:** Migration `024` adds
  `model_feature_references` keyed by `(deployment_id, feature_version, slot)`
  with database-enforced foreign keys to `model_artifacts` and `model_approvals`,
  allowing simultaneous active HDD and NVMe models without disturbing existing
  `model_references` promotion/rollback workflows.
- **Per-drive scoring and `PredictionV2.Forecasts`:** Both controller
  (`AssessHealth`) and endpoint (`predictSample`) route every preprocessed drive
  to the active evaluated model matching its `feature_version` (never
  cross-scoring), aggregate worst-case status and highest probability, and
  populate `PredictionV2.Forecasts` (`<= 8` `storage` entries ordered by
  descending probability) whenever the model verdict is known (`healthy`,
  `degraded`, or `critical`), while keeping `Forecasts` empty on `unknown`.

## Per-disk forecast diagnostics and four-layer console health views, #357

On 7 December 2026 `packages/workflows/forecast_policy.go`,
`internal/controller/forecast_diagnostics.go`, `forecast_provenance.go`,
`device_state.go`, `apps/web-console/predictions.go`, and
`apps/web-console/dashboard/src/components/views/device-history.tsx` updated
`forecast-diagnostic-policy.v1` and the console health presentation in place:

- **Per-disk NVMe & HDD forecast diagnostics:** `PlanForecastDiagnosticsForOptions`
  triggers `storage_health.v1` for both `hdd-smart-7d.v1` and `nvme-health-7d.v1`
  `degraded`/`critical` forecasts and targets the exact at-risk `storage:disk-N`
  validated via `ParseStorageComponent` (falling back to `storage:disk-0` only
  when no per-disk attribution exists). Classified fault recurrence escalations
  (`RecurrentFaultTypes > 0`) schedule bounded `system_errors.v1` probes,
  strictly preserving the two-probe read-only allowlist.
- **Multi-model active check in `DeviceForecast`:** `forecastSource` checks
  `activeModelReferencesByFeatureVersion` for the model's `feature_version` so
  simultaneously active HDD and NVMe models remain `Active: true`.
- **Four separated console health layers:** The device predictions view renders
  Model Forecast (probability, horizon, `feature_version`, model/evaluation
  provenance, or explicit `unknown` reason), Hardware Wear & Condition
  (`DomainHardwareWear`), Operational & Thermal Load (`DomainOperationalPressure`),
  and Classified Fault Recurrence (per-type 7d vs 21d counts and badges) as
  distinct sections without conflating workload with hardware wear.

## Fleet reliability contracts and computation (#358)

Fleet comparisons use observed UTC device-days as exposure and distinct
observed devices for the share and sample gate. Version 1 compares exact
class-and-year peer strata and uses descriptive Poisson and Wilson intervals.
The computation receives effective inventory and already evaluated evidence
layers for each enrollment day. See the
[fleet reliability contract](../packages/contracts/fleet-reliability-v1.md)
for attribution, ranking, and comparison rules.

## Fleet reliability daily rollups (#358)

Migration `026_fleet_reliability.sql` adds sparse device-day findings, a
deployment watermark with a device cursor, and a transactional repair queue.
The PostgreSQL controller advances closed UTC days in bounded batches. Source
writes invalidate affected days in their own transactions. Telemetry also
invalidates subsequent days in the 28-day fault comparison window. Reports
reject incomplete or dirty windows in the same snapshot they use to read the
rollups.

Each worker batch commits one repair day and one backfill step in separate
transactions, so a stream of late evidence cannot hold the watermark back.
Repairs run oldest-queued first; re-dirtying a queued key keeps its place, so
one device that keeps re-dirtying a day cannot starve other keys. A device-day
whose rebuild fails stays dirty, which keeps its windows pending, and is
retried after 15 minutes while the worker continues with other keys. Ingest
does not bound `collected_at` against `issued_at`, because the demo fleet and
spooled delivery sign back-dated samples. A report counts its device-days in
the read snapshot and rejects more than one million before decoding any row.

The reporting join expands enrollment into UTC days and selects the latest
administrator inventory observation before each day's close, with revision
number breaking timestamp ties. Backdated inventory assertions take effect on
their observed date. Absent inventory and missing grouping fields contribute
to the missing metadata count. The report uses daily findings and inventory
revisions without reading raw telemetry or diagnostics. Unobserved enrollment
days supply population counts. Valid telemetry supplies device-level
observation coverage even when no individual layer can be evaluated.

Rollups use the existing wear and operational condition rules, known model
verdicts and explicit elevated forecast categories, and classified fault
history with a structured report on the day being assessed. Component
attribution requires a matching source component kind and ID. Predictions
without a durable component binding feed device cohorts. The diagnostic layer
requires a succeeded signed result with evidence references and a matching
forecast trigger or verified audit snapshot. A storage result also requires
a condition finding on the targeted disk, and a system-errors result requires
a compatible recurrent-fault finding. This records corroborated diagnostic
associations using the signed receipt and independently stored findings.
Probe execution status and evidence digests alone do not establish a
hardware finding.

## Endpoint-reported hardware and hardware insights page (#358)

The endpoint reports its own maker, model, year and class at enrollment. An
administrator-typed value was rejected: it drifts from the machine and adds
an onboarding step. The agent reads SMBIOS types 0, 1 and 3 (Windows
`GetSystemFirmwareTable('RSMB')`, Linux world-readable `/sys/class/dmi/id`)
and never the serial, UUID, SKU or asset tag. Labels go through the inventory
catalog rules, so a hostname-shaped or serial-shaped product string is dropped
rather than recorded. Lenovo puts the model name in the version string, so it
is used for Lenovo.

The year is an estimate: the earliest of the internal panel's EDID year
(Linux eDP, LVDS or DSI connectors), the battery's manufacture date (Windows
battery IOCTL) and the BIOS release date. The BIOS date alone was wrong in
practice: a 2024 laptop with a 2026 firmware update reported 2026. Windows
panel EDID is not read, because mapping monitors to the internal panel without
WMI needs display-configuration APIs that were not worth the risk here.

The profile travels in the signed `enrollment-admission.v1` as an optional
`hardware` object appended to the signing bytes, so the controller can trust
it as the device's own report. Admission writes it as inventory revision 1 in
the admission transaction with actor `device-audit:endpoint`; administrator
corrections append later revisions.

`/console/insights` reads the fleet reliability report. It exposes maker,
model and year filters, three groupings and four fixed periods ending at the
start of the current UTC day, with fixed gates of 3 observed devices and 30
observed device-days.

The report adds a hardware breakdown and wear projections to
`fleet-reliability.v1`. Causes are the condition-rules.v1 signal names, so
"why" is the same rule a device page shows, not a new classifier. Wear
projections cover only battery capacity and NVMe endurance, the two gauges
with a defined end of life; CPU, memory and cooling issues are load, not
wear-out, and get causes but no projection. Each device's rate is a
least-squares slope over the window, so "if the workload stays the same" means
"at the rate this device showed". Migration 027 adds daily wear readings and
clears the rollups so they rebuild with causes; reports stay pending until the
rebuild reaches the window, rather than mixing days with and without causes.

## Fleet reliability console API and filters (#358)

`POST /console/api/fleet/reliability` exposes the same
`fleet-reliability.v1` report as the insights page to viewers, for scripts and
procurement exports. It takes the strict request contract as a JSON body
rather than inventing query parameters, so the API and the contract cannot
drift. Drill-down and trends do not get separate endpoints: a drill-down is
the same request with filters narrowed to one group, and every group already
carries its monthly trends, top failure modes and breakdown. The handler
limits the body to 4 KiB and the encoded report to 8 MiB, on top of the
repository's one-million device-day limit, and maps pending rollups to 409.

The insights page now exposes every contract filter: device type, a
manufacture year range, component type, maker and model, group and network
segment, an explicit range of closed UTC days, component grouping, and the
previous equally long period as the baseline. Typed filters commit on blur or
Enter so a keystroke does not request a report. The group table adds the
class-and-year peer ratio and the observed sample, and a monthly trend chart
shows gated months as gaps rather than zero.

Kept as recorded above: peer comparison uses the joint hardware-class and
manufacture-year stratum, hardware discovery reads SMBIOS rather than WMI,
endpoint provenance is the revision actor, and devices without the grouping
fields are counted in `missing_metadata_devices`.

## Installer onboarding without copied credentials

On 8 December 2026 the owner asked for onboarding without copying keys. The
console now saves an ordered list of controller origins and creates installers.
An endpoint probes the origins in order. It exchanges the installer key for an
ordinary one-use bootstrap token and then runs unchanged bootstrap admission
v1. The [installer contract](../packages/contracts/enrollment-installer-v1.md)
defines the routes.

Considered and rejected:

- A single reusable key that admits devices directly. That would bypass the
  key-possession proof and the one-use token state that admission already
  relies on. Minting a bootstrap token keeps one admission path and records
  installer provenance in `bootstrap_tokens`.
- Device IDs from the hostname or chosen by the endpoint. A hostname is a
  device identifier this project avoids collecting. A chosen ID lets a leaked
  key squat on names. The ID is the prefix plus the start of the signing key
  fingerprint. `StartEnrollment` checks that binding against the presented key.
- A per-download Windows EXE. Embedding the key would void the Authenticode
  signature, and compiling Inno Setup needs a Windows host. The setup EXE is
  generic, and the key travels in a separate config file.
- Public discovery of the raw deployment ID. Discovery needs no credential, so
  it returns the SHA-256 of the deployment ID instead.

An installer key is a multi-use bearer secret. Its exposure is bounded by a use
limit of at most 10000, a lifetime of at most 30 days and immediate
revocation. Revocation expires unredeemed tokens and is written to the
revocation journal before it commits, so a restore cannot revive a revoked key.
Only the key's SHA-256 is stored. Creating installers and changing origins need fresh administrator
authentication. Both endpoint routes share the enrollment admission limiter.
One `CA PEM` applies to every origin, because a controller normally presents
one certificate. A mixed public and private PKI needs two installers.

Verified: contract tests; PostgreSQL 18 integration tests through the TLS
handlers for issue, redeem, the key binding, the use limit, revocation, expiry
and the authorization matrix; agent tests against the real handlers with a dead
first origin, a wrong deployment and an untrusted certificate; the generated
Linux script run against the real handlers; and the console page in headless
Chromium against a real controller and database; and a restore that
re-applies an installer revocation from the journal. The Windows release
clean-install test in CI covers `Install-EndpointService.ps1` on the bootstrap
path. The installer path of the Windows service, `Install-DeviceAudit.ps1
-EnrollmentConfig` and the Inno Setup build were not run on Windows. The Inno
script was not compiled.

## Memorable device names

On 21 December 2026 the owner chose the installer prefix for device names,
automatic numbering for a blank ID, and terminal prompts on Linux and macOS.
Windows uses the existing Setup wizard. The signed installer request can
reserve a custom name. Administrators can change the complete name later.
Keeping the [label](../packages/contracts/device-name-v1.md) separate from the
key-derived ID preserves admission proofs, URLs and the device's history.
The inventory group remains independent of the prefix.

## Controller-served onboarding script

On 21 December 2026 the owner asked for one curl command per installer on Linux
and macOS that elevates itself. The controller now renders the script at
`GET /v1/enrollment/install.sh`, authenticated by the installer key, and
serves the endpoint agents built into its image. This replaces the script the
console generated in the browser. The command needs no file copy, carries the
current controller addresses and CA, and checks a controller-served agent
against a SHA-256 the script was rendered with. GitHub Releases remain the
fallback.

- The key is sent as a header, not in the URL, so it stays out of proxy URL
  logs. The shell's builtin `echo` writes the key to the command's standard
  input, and each curl reads the header from its own (`-H @-`). No process
  argument list, which other local users can read through `ps`, holds the
  key. The key is still in the pasted command and the shell history, as it was
  in the downloaded file.
- `curl … | sh` cannot verify a private CA before the CA arrives. The console
  pins the controller's public key (`tls_pin_sha256`, base64 SHA-256 of the
  SPKI) with `--pinnedpubkey`, which curl checks even with `-k`. A publicly
  trusted controller uses curl’s normal certificate verification.
- The script writes its body to a private temp file and reruns that file
  through `sudo` when not root, so the same command works for any user. A
  piped script cannot re-execute itself from standard input.
- Reading the script spends no installer use; only redemption does. A
  used-up installer still serves it, so the device that spent the last use can
  finish after an interruption; redemption refuses new identities. Revoked and
  expired installers serve nothing.
- On 29 December 2026 the owner asked for a command short enough to type. A
  new installer also gets a ten-character code, and
  `curl -fsSL https://<controller>/i/<code> | sh` serves the same script. The
  code is in the URL, so it can reach proxy logs and process lists. It
  therefore works for only 15 minutes. It stays valid for several machines and
  for a retry in that time. The controller keeps the code and key in memory
  only. A code has 50 random bits, too many to guess in its lifetime. There is
  no lockout after wrong codes, because any caller could use it to block real ones.
  The command uses the first origin that is not a loopback address. A failed
  download prints curl's error, but `sh` then exits 0. The script does its work
  in its last lines, so a partial download installs nothing.
- The longer command tries every controller origin in order. It runs the
  script only after a complete download, so a refused or failed download fails
  the command rather than leaving `sh` to exit 0 on empty input.
- Origins are rendered into shell code, so the origin contract accepts only a
  DNS name or IP address as the host; URL sub-delimiters such as `'`, `;`,
  `$` and parentheses are refused before any script or command is built.

## Endpoint-reported subsystem health and component inventory

The console's subsystem strip, failure signals and device pages had been
built against a synthetic preview fleet. Three of its claims had no endpoint
source: CPU thermal throttling, OS-reported memory errors and component
models. They are now endpoint evidence, contract first:

- **Thermal throttling.** telemetry v2 adds nullable `thermal_throttle_percent`
  (`percent`): 100 minus the lowest `\Thermal Zone Information(*)\% Passive
  Limit`, read in the same PDH counter set as the zone temperature. A
  passive-limit failure nulls only the throttle readings. condition-rules.v1
  adds the operational `thermal_throttle` finding (kind `cpu`): degraded when
  any sample in the window is throttled by 1 % or more, critical when the
  window average is at least 25 % over 12 or more samples. CPU utilization
  alone no longer flags the console's CPU subsystem; `cpu_load` stays a
  reliability cause. Linux exposes cooling-device states, not the passive
  limit percentage, so Linux does not fill the metric.
- **Memory errors.** condition.v1 adds an optional `memory` block that counts
  `Microsoft-Windows-WHEA-Logger` events 47 (corrected) and 46 (fatal) in the
  System log over 30 days. Records are counted with `EvtNext` and never
  rendered. condition-rules.v1 grades corrected errors degraded and fatal
  errors critical, both in the hardware wear domain. Memory percent alone no
  longer flags the console's RAM subsystem; `memory_pressure` stays a
  reliability cause.
- **Network throughput.** This reverses the decision that kept interface byte
  rates off the wire. `network_received_bytes_per_second` and
  `network_sent_bytes_per_second` are the sums of the known per-interface
  rates. They remain context, not a graded health input.
- **Component inventory.** The agent fills telemetry v2 `inventory` with its
  SMBIOS profile and components read without WMI or a shell: SMBIOS types 4
  and 17, SetupAPI display and net classes (physical enumerators only),
  storage descriptor vendor and product strings, and the battery device name.
  Serials, UUIDs, asset tags, SKUs, part numbers and firmware revisions are
  never read. The inventory is read at most hourly and signed once per read.
  The controller appends an endpoint-authored inventory revision in the
  evidence transaction only when the report changes the inventory. It never
  replaces an administrator's value, and membership (group, segment) never
  comes from the endpoint.

The fleet reliability causes add `thermal_throttle`,
`corrected_memory_errors` and `uncorrected_memory_errors`. Cross-builds and
unit tests cover the Windows readers; none was run on the target laptop, so the
capability matrix rows stay unqualified.

## Unprivileged Linux agent, uninstall and agent versions (WP31 and WP35, 22 December 2026)

The owner asked for a dedicated Linux user with only the access the agent
needs, for uninstall on Linux and macOS, and for agent versions in the
console.

- **The daemon runs as `device-audit`.** Almost everything the daemon samples
  is world-readable in `/proc` and `/sys`. Only the DMI table with the serials
  and the memory modules needs root. A capability such as
  `CAP_DAC_READ_SEARCH` would let the network-facing process read every file
  on the host, so a separate root oneshot with no network and no capabilities
  copies those values to group-readable files. Serials and memory modules go
  to separate files, because telemetry must stay free of serials.
- **Reruns migrate.** The script changes the owner of an existing identity
  directory. The parent directory stays root-owned, so the service user
  cannot replace the directory with a link that a later root run would follow.
- **The uninstaller is written at install time.** It works after the
  controller is gone or the installer is revoked, and holds no installer key.
  It removes the user only if the script created it. With `--keep-identity`
  the uninstaller stays, so that it can remove the identity and user later.
- **Agent version is operational metadata.** The endpoint sends its build
  version in `X-Device-Audit-Agent-Version` on evidence requests. The
  controller stores it after it accepts the evidence. It is not signed, not
  evidence and not part of any report. A failure to store it does not reject
  the evidence. The console flags an agent as outdated only when both versions
  are a release tag or a commit count from one, and the agent's is lower.

## Private hardware identity for device lifecycle management (WP32, 22 December 2026)

The owner's request to collect serials during onboarding, boot and regular
checks reverses the earlier blanket exclusion of serial reads in the hardware
profile and component inventory decisions. The exception is confined to
[hardware identity v1](../packages/contracts/hardware-identity-v1.md). The
enrollment profile and telemetry v2 remain serial-free. Collect only the
system, board, chassis, populated DIMMs, storage and system batteries.
UUIDs, asset tags, device paths and battery unique IDs remain excluded.

A capability-gated worker compares the canonical snapshot with the last
accepted digest at startup and every six hours. The separate route binds
the report to the enrolled mesh peer. This is inventory reported by that
peer, without signed evidence or physical attestation. Controller receipt
time records when a difference was seen. Enumeration IDs can move and
changes between checks can be missed. A distinct known serial at the same
ID indicates replacement. When a serial is unavailable, a changed known
model or part number can indicate replacement. Partial scans preserve the
comparison state for absent parts.

PostgreSQL holds the current snapshot and private comparison data, including
a serial digest for gaps in access. History stores the component ID, action
and time without serials. Console administrators can read current serials.
Viewers receive models and history. This data persists with inventory across
revocation. Restrict database and backup access accordingly. Keep serials
out of logs, errors, metrics, evidence, audit reports, federated updates,
anchors, pricing requests and assistant prompts.

## User performance feedback (WP36, 22 December 2026)

The owner asked for a periodic prompt that does not interrupt users, on
Windows and Linux, which administrators can also send at once or set for
times of day.

- **The endpoint decides when to ask.** The controller lists open questions;
  only the endpoint knows its local time. "Not now" and an unanswered prompt
  both wait 4 hours. Repeating questions stay 12 hours apart.
- **The prompt takes no focus.** Linux shows a desktop notification first.
  Windows shows a small window in the corner and stays away while a program
  is full screen or the session is locked.
- **The prompt needs an active desktop session.** On Linux the agent asks
  logind and refuses SSH, lingering and background sessions. One user at a
  time is asked on a shared computer.
- **The helper is not trusted.** It runs as the signed-in user, can reach only
  the agent's local socket or pipe, and can send only a rating, one reason
  from a fixed list, or "later". It never sees a schedule or device ID.
- **No names and no free text.** Answers belong to a device. A user with
  access to the socket could still answer for a colleague on a shared
  computer, and a small team can guess who answered. Do not use ratings to
  assess people.
- **A rating is an opinion.** It stays out of signed evidence, audit reports,
  federated updates, lifecycle decisions and anchors.
- **Setup installs the Windows prompt.** This reverses the earlier separate
  opt-in for the desktop task. The task shows nothing until an administrator
  asks. A failure to install it does not undo the endpoint installation.

## Battery and drive health on Linux (22 December 2026)

The owner asked for battery and SMART health from the Linux agent, which sent
neither.

- **The daemon stays unprivileged.** Reading SMART needs `CAP_SYS_ADMIN` for
  NVMe and `CAP_SYS_RAWIO` for SATA. The first is close to full root, and the
  `disk` group would let the network-facing process read every file. A separate
  root command holds both capabilities, has no network, opens drives read-only,
  writes one file and exits.
- **Hourly reads.** Wear changes over days. A file older than three hours is
  ignored, so an old "healthy" does not hide a broken helper.
- **No new tools on the host.** The agent sends the read commands itself and
  does not need `smartctl`.
- **udisks2 is the fallback, for NVMe only.** The owner did not want a root
  component on a laptop that installs the agent from a user profile. Most
  desktops already run udisks2, which gives any user the same NVMe counters.
  The agent never starts it. A missing field, an unknown warning or a reading
  older than three hours counts as no reading. SATA still needs the root
  command: udisks2 returns converted attributes, and no SATA drive was
  available to check them.

## Reports survive an outage (23 December 2026)

The Linux daemon dropped every report that it could not send at once. On
Windows, reports expired after one hour, and one expired report at the head of
the queue stopped delivery until an administrator archived it by hand.

- **Reports are valid for 24 hours.** This is the maximum that the envelope
  contract already allows. The sequence, not the expiry, prevents replay. Health
  predictions keep their own one-hour limit on the age of a sample.
- **An expired report no longer stops delivery.** The controller's signed
  `expired` answer proves that it never accepted the report.
- **The Linux daemon queues on disk.** It uses the service's queue. When the
  queue is full it drops the oldest report, because the newest state of a device
  is worth more and the oldest is about to expire.
- **A refused device keeps its queue.** An administrator can restore admission.
- **Agent downloads have five minutes.** The controller's 15-second write limit
  cut off the 22 MB file on links slower than about 12 Mbit/s. Only 16 downloads
  at once get the longer time, because the route needs no sign-in.

## Agents update themselves to approved releases (23 December 2026)

Every fix to the agent needed a visit to each computer. The owner decided that
agents update to versions that are approved on the controller, and that the
latest one is approved unless an administrator chooses otherwise.

This is a narrow exception to the rule against package rollout. It covers the
Device Audit agent only. There is no way to name another file, a command or an
argument, and health data never starts or withdraws an update.

- **The latest version is the controller's own.** A controller can refuse
  reports from an agent that is newer than itself. So the controller offers the
  agents in its own image, and does not look for releases on the internet.
- **The controller is not trusted with the content.** Agents check an Ed25519
  signature by a release key that only the release workflow holds. Without this,
  a stolen controller could run code as root on every device.
- **The daemon stays without root.** It downloads and asks. A separate root
  command without network access checks the signature on its own copy, installs
  it and puts the old agent back if the new one does not start.
- **The updater is a copy of the last agent that worked.** A broken release can
  therefore not break the way back.
- **A start counts, not a delivery.** The device does not roll back because the
  relay is down. The controller counts an update as done only after a report
  from the new version, and pauses for everyone after two failures.
- **The agent carries its systemd units.** Earlier, the onboarding script wrote
  them, so an update could not have changed them.

The Windows x64 service uses the existing Windows package upgrade and
recovery procedure. The release signature binds its installer, package and
certificate pin together. Native Windows qualification remains open.
macOS and package manager installations still require manual upgrades.
