# Initial scaffold validation

[FIX06NR endpoint candidate requalification](validation/endpoint-release-requalification-147.md)
records the reruns after FIX06N and PKG05. The installed Windows, deployed
mesh and two-physical-endpoint release gates remain blocked.

[TST06 installed endpoint qualification](validation/target-qualification-61.md)
covers signed telemetry, ML05 inference and DIA06 diagnostic recovery for the
selected Windows target. Its installed release cells remain untested.

[TST09 Windows package lifecycle qualification](validation/windows-lifecycle-141.md)
records the fixture checks and the procedure for release packages on the
selected HP Victus. The physical install, upgrade and retention gate is open.

[TST10 training and rollout qualification](validation/training-rollout-142.md)
records the local training, authenticated update, staged activation and
rollback checks. Installed Victus qualification and a two-physical-endpoint
round remain untested.

Follow-up: the [measured release capability matrix, CAP01 #58](requirements.md#measured-release-capability-matrix-cap01-58)
classifies every claimed capability by where its evidence was measured. How to
reproduce each class is [below](#reproducing-the-capability-matrix-cap01-58).

Follow-up: [OPS01 Compose deployment, 29 November 2026](validation/deployment-56.md)
starts the controller, database and relay from pinned images and records the
health, closed surfaces and abort paths that `tools/deploy-smoke.sh` checks.
It uses no live chain, OIDC provider or second host.

Follow-up: [INT03 prediction and diagnostic acceptance gate, 29 November 2026](validation/prediction-diagnostic-gate-41.md)
keeps the gate open: the ML06 held-out evaluation fails four ML05 checks and no
physical resource report exists. `tools/prediction-diagnostic-gate.sh` runs the
22 named tests without skips and recomputes the verdict from recorded evidence.

Follow-up: [INT05 product and failure-path gate, 30 November 2026](validation/product-failure-gate-60.md)
records 46 named workflow and failure-path tests (offline, revoked, expired,
failed round, missing input, backup and restore). The gate stays open: no real
endpoint drove the console, conditional scope is still blocked and no
release-chain run exists. `tools/product-failure-gate.sh` recomputes the verdict.

Follow-up: [INT04 two-endpoint learning and audit gate, 29 November 2026](validation/two-endpoint-learning-audit-51.md)
records fixture-backed federated, rollout, diagnostic, audit and lifecycle
evidence. Its reproducible gate runs local contract verification and remains
open until two-real-endpoint training and a passing verified rollout are
recorded.

Follow-up: [CHAIN06 receipt verification](validation/chain-receipt-verification-127.md)
recomputes the manifest, evidence and chain commitment and checks the receipt
on two nodes; wrong digest, wrong chain, reverted and unavailable or expired
evidence are distinct verdicts, and none claims an endpoint told the truth.

Follow-up: [CHAIN05 receipt tracking](validation/chain-receipts-126.md)
records pending, finalized and reverted anchor receipts durably; finalized
needs two nodes at the finalized head, and an outage or a pending or reverted
transaction never reports final verification.

Follow-up: [LIF03 longevity estimate](validation/longevity-122.md)
estimates remaining life with `device-longevity.v1` from the stored hazard
trend; sparse or contradictory histories give `insufficient_evidence`, and
nothing past the supported horizon is reported except a lower bound.

Follow-up: [LIF02 sustainability carbon and e-waste assessment](validation/sustainability-121.md)
computes `device-sustainability.v1` only from operator factors with cited
sources, units and bounds; missing factors give `insufficient_evidence`.

Follow-up: [WEB04 federated round inspection](validation/console-federated-49.md)
shows rounds, participants, aggregation, held-out evaluation and promotion as
separate stages, and denies a round whose stored evidence fails verification.

Follow-up: [FED12 training data minimization and privacy limits](validation/federated-minimization-117.md)
captures staged update submissions and controller logs for valid and rejected
training requests.

Follow-up: [DIA05 signed diagnostic assignment dispatch and terminal results, 28 November 2026](validation/diagnostic-dispatch-109.md)
signs, dispatches, cancels, and ingests allowlisted CT06 diagnostic assignments
with single-terminal-transition and revocation guarantees.

Follow-up: [FED03 reproducible candidate aggregation, 28 November 2026](validation/federated-aggregation-43.md)
aggregates accepted round updates under `sample-count-weighted.v1` and persists
reproducible unapproved candidates without altering the active model.

Follow-up: [FED09 signed federated update validation, 28 November 2026](validation/federated-updates-114.md)
validates and stores signed participant updates while blocking conflicting,
replayed, expired, revoked, oversized, and nonfinite inputs.

Follow-up: [ML11 durable prediction history and queries, 28 November 2026](validation/prediction-history-107.md)
persists and queries prediction/health records with full provenance and
fail-closed stale/broken checks.

Follow-up: [ML04 evaluated controller inference and health assignment, 28 November 2026](validation/controller-health-35.md)

Follow-up: [FED01 durable federated round state, 26 November 2026](validation/federated-rounds-40.md)
records rounds, participant admission and deadline closing in PostgreSQL. No
endpoint trains and no update is admitted.

Follow-up: [ML10 fault history comparison, 24 November 2026](validation/fault-history-106.md)
classifies fault types as recurrent, isolated, baseline-only or insufficient
history over bounded windows. Every persisted report is `unclassified`.

Follow-up: [FED07 model artifact registry, 24 November 2026](validation/model-registry-112.md)
stores signed artifacts immutably; the database refuses an unapproved active model.

Follow-up: [FED10 evaluation-gated promotion, 28 November 2026](validation/model-promotion-115.md)
promotes a candidate only from a stored held-out evaluation and leaves the active
model unchanged on a failed, blocked or regressing candidate.

Follow-up: [ML09 controller feature extraction, 23 November 2026](validation/controller-features-105.md)
runs the endpoint's CT03 preprocessing over persisted evidence with window
provenance. Telemetry v2 holds no SMART counter, so every controller vector is
`incomplete`.

Follow-up: [NET03 relay restart and long-partition recovery, 22 November 2026](validation/recovery-54.md)
records same-host direct and forced-DERP recovery from relay restart, controller
crash and a 90 s partition with the spool draining once, and a fixed stuck mesh
teardown. The real-machine LAN/WAN item stays open.

Follow-up: [INT02 first real-device integration gate, 20 November 2026](validation/integration-gate-31.md)
records the same-host failure-path evidence and keeps the two-Windows-machine
direct and forced-DERP gates open; only one physical Windows endpoint exists.

Follow-up: [CT03 frozen feature version, 18 November 2026](validation/features-32.md)
fixes the SMART counter order, seven-day window, `log1p` transform and
missing-value rules, with Go and Python references held to `1e-12 + 1e-12·abs(expected)`
on shared vectors. No endpoint collector reads SMART counters.

Follow-up: [TEL08 bounded configurable sampling, 17 November 2026](validation/sampling-94.md)
records the per-source scheduler, its isolation tests, the explicit fixture
switch and four 10-minute HP Victus runs against the declared CPU/RSS budget;
one exceeded the RSS limit with an unattributed transient.

Follow-up: [TEL05 CPU, memory, disk and network collectors, 17 November 2026](validation/telemetry-91.md)
records the collectors, the endpoint v2 payload and a real HP Victus run. The
second physical target and service tokens were not measured.

Follow-up: [TEL07 structured Windows error evidence, 17 November 2026](validation/error-evidence-93.md)
records bounded System/Application error records, persistent read positions
and a real HP Victus run, including an observed Security-log denial.

Follow-up: [TEL06 battery, thermal and GPU collectors, 17 November 2026](validation/sensors-92.md)
records the nullable collector, its failure-path tests and hosted Windows CI
availability. The HP Victus was measured later, in the TEL05 run above.

Follow-up: [NET05 scoped relay and fallback, 17 November 2026](validation/relay-fallback-88.md)
records loopback direct, UDP-blocked relay and invalid-relay runs of the deployable
relay. It does not record a public relay deployment.

Follow-up: [CHAIN01 descriptor checks, 16 November 2026](validation/chain-policy-47.md)
records schema and fixture validation of the selected Base policy. It does not
record a chain transaction or deployment.

Follow-up: [Windows sensor and native-check evidence, 19 October 2026](validation/windows-2026-10-19.md)
records real development sensor measurements, probe cost, repeated native checks
and the remaining two-machine/service/runtime gates.

Follow-up: [Windows development-machine evidence, 14 October 2026](validation/windows-2026-10-14.md)
records native Windows execution, available hardware and remaining qualification gates.

Local run on 2026-10-13 with Go 1.27.1 on Linux amd64 and Python 3.12.3:

```text
make check cross-build demo
go vet ./...                          PASS
go test -race ./...                   PASS
Python weighted aggregation tests    PASS (2 tests)
Go formatting check                  PASS
Windows amd64 endpoint build         PASS
macOS arm64 endpoint build           PASS
Controller + endpoint binary demo    PASS
```

The demo launched the actual Go binaries, submitted fixture telemetry, retrieved
the stored device record, and checked matching evidence digests, fixture
provenance and unknown health. The controller was shut down afterward.

HTTP tests cover telemetry round-trip, missing sensor semantics, malformed or
out-of-range inputs, trailing JSON and bounded device storage. Transport tests
reject non-loopback development binding and ensure mesh constructors return an
explicit error. Aggregation tests cover sample weighting and invalid base
versions, dimensions, counts and nonfinite weights.

Cross-compilation is not evidence of a real Windows/macOS collector or service.
Mesh, durable telemetry, real-IdP authentication, bespoke trained models, full
federated coordination, smart-contract transactions and patent conformance have
not been validated. CI is configured to repeat the available checks; this record
describes the local run, not a claim about a hosted CI result.

## Telemetry conformance subset of #80

Validated locally on 2026-10-13 with Go 1.27.1 and Python 3.13. Go, make and
GCC were supplied by an ephemeral Nix shell; pinned Python test dependencies
were installed in a temporary virtual environment.

```sh
nix shell nixpkgs#go nixpkgs#gnumake nixpkgs#gcc --command \
  make check cross-build demo PYTHON=/tmp/device-audit-contract-check/bin/python
```

All checks passed: Go vet, race tests, formatting, Python model/schema tests,
Windows amd64 and macOS arm64 endpoint builds, and the actual fixture binary
round-trip demo. Dependency consistency and `git diff --check` also passed.

Go decoding/validation and Python Draft 2020-12 JSON Schema validation consume
the same 21 telemetry vectors, four valid and 17 invalid. They cover nullable
and omitted sensors, explicit units in metric names, numeric boundaries,
required fields, unknown fields, versions, source labels and timestamps.
The suite exposed a schema regex accepting device IDs with a terminal newline;
the schema now rejects them consistently with Go. Date-time format checking
requires the pinned RFC 3339 validator dependency.

Go-only regressions cover two spellings of the zero time instant. JSON Schema
checks timestamp syntax and still accepts those syntactically valid dates;
Go validation remains authoritative at ingestion. This records the telemetry-only
subset of #80 on that date. The shared conformance command described below now
adds signature canonicalization, replay classifications and other contracts. No production collector,
patent conformance or hosted CI result is asserted by these checks.

## Provisional telemetry/inventory v2, #15

The same local command above passed after the separate v2 contract was added:
Go vet/race/format checks, four Python tests, Windows/macOS endpoint builds,
and the actual v1 fixture binary demo. The 22 shared v2 vectors include two
valid examples and 20 invalid examples. They exercise units, missing reasons,
null/missing/nested fields, Unicode metadata lengths, collection/byte bounds,
version rejection, exact property spellings and fixture versus endpoint source labels. Go-only tests
check log-window ordering, direct DTO construction and metric decode reuse.

The v2 contract is a platform-neutral proposal. It is not bound to the
controller or an actual collector. JSON Schema does not enforce timestamp
ordering or Go's zero-instant policy. Release scope from #14 and the patent
PDF remain unresolved; #15's merged-PR definition of done is outstanding.

## Provisional prediction/forecast v2, #16

Validated locally on 2026-10-14 with Go 1.27.1 and Python 3.13.15 using the
Nix shell and temporary Python test environment described above. The same
`make check cross-build demo` command passed: Go vet/race/format checks, five
Python tests, Windows/macOS endpoint builds, and the actual v1 binary fixture
round trip. `git diff --check` also passed.

Go and Python JSON Schema validation share 39 prediction vectors, seven valid
and 32 invalid. Coverage includes unknown null risk versus known zero risk,
model/evidence/version references, units, horizons, bounded forecasts, exact
field spellings, null/missing fields, Unicode version lengths and identifier/
digest boundaries. Go tests also verify direct construction, serialization,
decode reuse, timestamp ordering, zero timestamps and the exact expiry boundary
using a supplied clock.

These are illustrative wire-contract examples. No trained model or runtime
prediction path is supplied. Portable JSON Schema checks date-time syntax;
Go also rejects zero instants and non-increasing validity windows. Dataset and
horizon selection, health thresholds, release scope and the patent PDF remain
unresolved. #16's merged-PR definition of done remains outstanding.

## Provisional signed envelopes v1, #75

Validated locally on 2026-10-15 in the separate `issue-75-envelopes` worktree,
based on `f1615d8`, with Go 1.27.1 on Linux amd64 and Python 3.13.15. The
installed Nix Go launcher resolved the module's requested toolchain. Existing
pinned Python test dependencies were installed in a temporary virtual environment;
no repository dependency was added. The final check command was:

```sh
/nix/store/c011mk580m964s1zxjccvdax3fcmppnl-gnumake-4.4.1/bin/make \
  check cross-build \
  GO=/nix/store/h3rc4y3szd0391wryw9hslrijdvni030-go-1.26.8/share/go/bin/go \
  PYTHON=/tmp/device-audit-75-python/venv/bin/python \
  CC=/nix/store/79mr0jw3qccq7hhf1hh62knxd88dwazc-gcc-wrapper-15.3.0/bin/gcc
```

Go vet, all Go race tests, formatting, all 22 Python tests on the stacked
worktree through `model-check`, Windows amd64 and macOS arm64 endpoint builds
passed. Python dependency consistency and `git diff --check` passed.
Regenerating the vectors with
`go run packages/contracts/fixtures/envelopes/generate.go` produced identical
bytes.

The 61 shared vectors include 36 structurally/semantically valid envelopes and
25 invalid envelopes. Valid structure does not mean an accepted request. The
signed evidence vectors also cover missing and null telemetry log byte sizes;
both fail Go, JSON Schema and Python validation. Go
checks real Ed25519 signatures against fixed public RFC 8032 test keys; Python's
test reader independently checks schemas, semantic invariants, canonical bytes,
request fingerprints, acknowledgement correlation and pure freshness outcomes.
Python does not verify signatures. Coverage includes wrong keys, changed signing
fields, altered payloads with stale/recomputed digests, explicit signed rejection
reasons, consumed sequences, supplied restart high-water marks, exact expiry/skew
boundaries, sequence gaps and limits, null versus known-zero marks, and missing
or inconsistent acknowledgement fields.

Go also checks strict JSON/duplicate rejection, payload size and UTF-8 boundaries,
wrong signers and domains, unsigned construction, rejection correlation for an
invalid body, invalid receiver clocks/state and decode reuse. Python independently
rejects duplicate keys, trailing JSON and noninteger sequence tokens. Binding
conflicts and challenge admission remain documented provisional classifications;
the validators neither decide admission nor mutate state.

This is component-level contract evidence. Restart inputs in fixtures do not
prove real durable restart/restore, concurrency, enrollment, authenticated mesh
traffic or key storage. Another owner's sequence/restart review is still required
before consumers. #17 controller/fake-server behavior, issue metadata and runtime
routes were unchanged by #75; #80's conformance evidence follows below. No production or patent
verification claim follows. #14 remains open; SRC05 #72 records the supplied
PDF reconciliation separately from implementation and legal coverage.


## Shared contract conformance, CT05 #80

Validated locally on 2026-10-19 in the #80 worktree based on the #174 stack head.
The parent Projects flake supplies Go 1.27.1, Python 3.13.15, jsonschema 4.26.0,
Make and the C toolchain. CI separately installs the repository-pinned Python
test requirements; local results do not assert a hosted CI outcome.

```sh
nix develop /home/cier/Projects --command make contract-check check cross-build demo
```

The command passed 240 shared golden vectors, 52 raw-wire cases and all 16 reader
versions. Full Go vet/race/format checks and 29 Python tests passed, as did the
Windows amd64/macOS arm64 cross-builds and actual endpoint-fixture/controller
round trip. Regenerating the envelope and derived wire fixtures produced identical
bytes. The report under `artifacts/contracts/conformance-v1-report.json` records
fixture/schema hashes, tool versions and verified classifications.

Negative command tests deliberately substitute semantic validity for schema
expectations and declare a Go reader that does not run. Both fail with the
expected diagnostic and remove a pre-existing passing report. Incompatible
versions, null measurements, duplicate keys, fractional sequence tokens,
signature framing, exact expiry and replay-after-restart/lost-response examples
are covered by shared fixture cases.

[The harness specification](../packages/contracts/conformance-v1.md) defines the
reader limits. Python does not authenticate signatures, and prediction/lifecycle
schema readers do not reproduce all Go semantics. Replay clocks and durable marks
are fixture inputs, not real persisted/restarted services. Both owners' fixture
review remains required before dependent implementations merge. No live collector,
authorization, database, training, chain or patent capability is established.

## Independent controller fake, TST01 #17

Validated locally on 2026-10-21 with Go 1.27.1 on Linux amd64. The command below
uses the public envelope vectors and fixed fixture clock; the CI workflow runs
the same suite and stores its JSON report as the `controller-fixture` artifact.

```sh
nix develop /home/cier/Projects --command make fake-check
```

The four scenarios passed: enrollment assignment (sequences 1 and 2), inclusive
`expired` rejection, unreachable-controller failure with no acknowledgement, and
`replay` rejection with an unchanged sequence-2 mark. The client verified each
controller acknowledgement signature and contract before accepting the result.

This is fixture evidence only. The fake stores identities and sequence marks in
memory, accepts only public RFC 8032 test keys, issues no enrollment challenge
and implements no production admission, concurrency or restart durability.

## Review follow-up for #178

On 2026-10-22 both review findings reproduced before the fixes: the fixture CLI
failed to serve a loopback host:port, and a correctly signed enrollment with a
non-fixture key was accepted. Regression tests now exercise the compiled CLI's
health route, reject non-literal/non-loopback listeners, and verify rejection of
non-fixture keys without consuming device, sequence or challenge state.

`nix develop --command make check cross-build replay-check` passed after rebasing
onto main. The conflict resolution retains both controller-fixture and
endpoint-replay commands and documentation.

## PostgreSQL binding and migrations, DB01 #19

Validated locally on 2026-10-21 with Go 1.27.1 and PostgreSQL 17.11 on Linux
amd64. A disposable local cluster used trust authentication on port 55432; the
same target is configured in CI against a PostgreSQL 17 service.

```sh
TEST_DATABASE_URL='postgres://deviceaudit@127.0.0.1:55432/device_audit_test?sslmode=disable' \
  make database-check
```

The tests passed for a fresh schema and idempotent restart, a prior-schema
upgrade that retained rows, concurrent migration attempts that produced one
ledger row per applied migration, and an injected syntax-error migration that
left version 1 applied with no half-written table. Controller startup tests
confirmed that an unavailable database and a changed migration-ledger name both
abort before a listener opens, while a successful run reports
`database=connected` and `schema_version=2`.

This evidence covers schema application only. Telemetry, enrollment
and replay state are still memory-only; backup/restore, database outage
behavior for writes, retention, TLS and least-privilege roles remain untested.

## Review follow-up for #179

On 2026-10-22 a compiled-controller regression test reproduced disclosure of a
synthetic database password in both help and malformed-argument usage output.
The flag now registers an empty default and resolves its environment fallback
after parsing. Tests also verify that an explicitly empty database URL disables
that fallback. `nix develop --command make check cross-build database-check`
passed with `TEST_DATABASE_URL` pointing to a disposable PostgreSQL 17.11 cluster.

## Administrative authentication, SEC06 #82

Validated locally on 2026-10-21 with Go 1.27.1 on Linux amd64 and PostgreSQL
17.11. The same disposable cluster and `TEST_DATABASE_URL` used for #19 were
used here. The full check command was:

```sh
nix develop /home/cier/Projects --command make check cross-build demo
TEST_DATABASE_URL='postgres://deviceaudit@127.0.0.1:55432/device_audit_test?sslmode=disable' \
  nix develop /home/cier/Projects --command make database-check
```

The HTTP suite uses a temporary TLS OIDC issuer and the auth service's
in-memory test store. It passed the full authorization-code login exchange with
PKCE S256, state and nonce checks, MFA `amr` enforcement, cookie attributes,
viewer/admin scope, forged identity and device headers, CSRF and exact Origin
checks, logout replay, 15-minute idle and eight-hour absolute expiry, role-change
revocation, fresh-authentication rejection for stale/future `auth_time`,
last-admin rejection, store outage, IdP outage, expired and replayed
login transactions, and secret-free logs. A deliberately invalid token-exchange
code confirmed that provider error bodies are not copied into logs.

The PostgreSQL lifecycle test applied schema version 2 and passed binding
creation/update, one-use and expired login transactions, session touch/revoke,
subject-session revocation, idle-expiry touch rejection, role-change revocation
that survives a role cycle, and a closed-store failure. Controller startup tests
reported `auth=oidc`, preprovisioned the bootstrap admin, rejected incomplete
auth configuration and missing database/admin bindings before listening, and
served an anonymous console redirect without protected data.

These are component and local integration results. The fake issuer is not a
real identity provider, and no browser was run. Provider-specific `amr`/`acr`
mapping, durable audit events, IdP single logout/back-channel revocation, rate
limiting, expired-row cleanup and production secret custody remain untested or
unimplemented. No production identity, telemetry durability, enrollment or
release qualification is established.

## Review follow-up for #183

On 2026-10-22 regression tests reproduced OIDC client-secret disclosure in help
and malformed-argument output. A separate test reproduced an old-issuer admin
session reading protected routes and creating an admin binding for a replacement
issuer. The fixes resolve the secret fallback after flag parsing and reject and
revoke issuer-mismatched sessions before authorization. Tests verify that
explicitly empty secrets override the environment and that restoring the old
issuer does not revive a denied session.

With Go 1.27.3 and disposable PostgreSQL 17.11, the following passed:

```sh
TEST_DATABASE_URL='postgres://deviceaudit@127.0.0.1:55432/postgres?sslmode=disable' \
  nix develop --command make check cross-build database-check replay-check demo
```

This remains local component/integration evidence with a fixture IdP. A real
issuer migration, browser matrix and production secret custody remain unqualified.

## Inventory revisions, API03 #97, 27 October 2026

On Linux amd64 with Go 1.27.1, Python 3.13.15 and disposable PostgreSQL 17.11,
`make check cross-build database-check` passed with `TEST_DATABASE_URL` pointing
at the disposable cluster. `make contract-check` passed with 289 golden vectors,
71 wire cases and 25 reader versions after the inventory contract addition.

Real PostgreSQL tests verified revision history and clearing unknown metadata,
enrollment/actor/source provenance, reopen persistence, independent concurrent
writers with one conflict, deferred commit rollback, storage outages, unknown and
revoked-device rejection, fresh-admin/role/Origin/CSRF denials, strict bounded
updates and exact historical queries. They use synthetic identities and sessions;
they do not qualify a production IdP, physical component identity, off-host
backup recovery, cohort analytics or inventory tamper resistance.

## Console shell, WEB01 #29, 27 October 2026

Local Linux amd64 validation passed with Go 1.27.1, Python 3.13.15, Node
22.23.3, Chromium 155.0.8059.84 and disposable PostgreSQL 17.11:

```sh
TEST_DATABASE_URL='postgres://audit_test@127.0.0.1:55439/postgres?sslmode=disable' \
BROWSER_PATH=/run/current-system/sw/bin/chromium \
nix develop /home/cier/Projects --command \
  make check cross-build contract-check database-check browser-check
```

The browser suite drove the actual embedded shell and auth routes with a fake
TLS OIDC issuer and in-memory test sessions. It passed anonymous direct navigation,
exact return paths, real OIDC/PKCE exchange, viewer denial without protected
bindings, administrator navigation, 320-pixel navigation with no horizontal
overflow, keyboard skip/focus, server-expired session rejection, unknown-account
rejection, logout with actual browser Origin, browser Back after logout,
auth-store outage, the local expiry timer and navigation/logout without
JavaScript. Browser JavaScript reported no uncaught errors. Desktop device and
narrow workflow screenshots in `artifacts/console/` were visually inspected.

The first browser run reproduced a real logout defect: `no-referrer` caused
`Origin: null`, which correctly failed CSRF/Origin authorization. Changing only
the rendered page policy to `strict-origin` preserved Origin, omitted URL paths
and queries, and passed the same form-logout regression. No Origin relaxation
or CSRF bypass was added.

The shared T3 browser could not inspect the self-signed fixture: navigation
returned `ERR_CERT_AUTHORITY_INVALID`, and two snapshots timed out. The isolated
Chromium test context ignored certificates for its disposable loopback fixture.
The browser did not use a real IdP, deployed TLS proxy, production PostgreSQL
sessions or physical endpoint. Edge, Firefox, previous stable browsers, native
200% zoom and assistive-technology checks were not run. The workflow now runs
`browser-check` and uploads screenshots, but no remote CI result is claimed.
Reviewed PRs, shared-owner review and merge remain outstanding for issue closure.

## Reproducing the capability matrix, CAP01 #58

The [matrix](requirements.md#measured-release-capability-matrix-cap01-58)
uses dated evidence checked against main at `f217354`. To reproduce a
historical result, use the source revision and environment named in its
ledger or linked run. Record the commit, OS/build, architecture, hardware
class or VM, account, tool versions and outcome. Identify fixture inputs,
skipped tests and failed gates in the same record.

CAP02 [PR #234](https://github.com/i-got-this-faa/device-audit/pull/234)
supplies the [scope decisions](roadmap/release-scope.md#conditional-scope-decisions).
INT04, NET06 and PKG04 are closed issues. Their evidence limits still
apply.

| Dependency | Recorded run | Gate still open |
| --- | --- | --- |
| INT04 [PR #277](https://github.com/i-got-this-faa/device-audit/pull/277) | [Ledger and command](validation/two-endpoint-learning-audit-51.md#reproduction). Linux amd64, Go 1.27.3, PostgreSQL 17, 19 top-level race tests passed without skips and contract conformance passed. `--require-closed` returned 3. | Physical training, passing held-out candidate and verified rollout. Browser and Anvil were skipped in this run. |
| NET06 [PR #288](https://github.com/i-got-this-faa/device-audit/pull/288) | [Ledger and commands](validation/identity-rotation-130.md#commands). Linux and PostgreSQL 16.15 with injected tunnel peers and process exits. `make check`, `make model-check`, `make contract-check` and `make cross-build` passed as recorded in the PR. | Real tunnel partition and rejoin during rotation, Windows DPAPI and power loss. |
| PKG04 [PR #287](https://github.com/i-got-this-faa/device-audit/pull/287) | [Retention tests](validation/service-uninstall-137.md#tests). `go test -race ./...` covered local keep/purge, offline policy and reinstall planning. `make model-check`, `make fake-check` and `make cross-build` passed. No test database was set. | Windows SCM uninstall and signed-package reinstall, including a live server-retired device. |

**Target hardware.** On the HP Victus, as the interactive standard user, with
Go 1.27.4 or later. These reproduce the 17 November procedures:

```powershell
go build -o bin/endpoint-agent.exe ./apps/endpoint-agent
New-Item -ItemType Directory -Force artifacts/sensors, artifacts/sampling
go run ./tools/probes/sensoravailability -output artifacts/sensors/victus.json -samples 3 -interval 15s
bin/endpoint-agent.exe --collect-telemetry --device-id <id>
bin/endpoint-agent.exe --collect-errors --state-dir <private state dir>   # twice
bin/endpoint-agent.exe --sample --device-id <id> --sampling-duration 10m --sampling-report artifacts/sampling/run.json
```

Compare `--collect-errors` record IDs with
`Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddHours(-24)}`
and the disk reading with `Get-Volume`. The reports carry no hostname or device
identifier; the dated record attributes the machine.

The 18 November probe-catalog record pipes the requests in
[probe-catalog-36](validation/probe-catalog-36.md#hp-victus-run-18-november-2026)
to `bin/endpoint-agent.exe --run-probe`. Compare `system_errors.v1` record IDs
with the same `Get-WinEvent` query, oldest first, and the disk with
`Get-PhysicalDisk`.

**Hosted CI OS.** `windows-check` in `.github/workflows/check.yml` runs
`tools/check-windows.ps1` on `windows-2025`, which includes `go test -race ./...`
with the real Windows collector, event-log and DPAPI tests, and uploads
`sensor-availability-windows-ci`. `service-budget.yml` runs the PowerShell
probe and harness under LocalService and a denied account. Both are build 26100
VMs. For package checks, inspect the build, native clean-install and upgrade
steps separately. In [run 46357512449](https://github.com/i-got-this-faa/device-audit/actions/runs/46357512449),
the build passed, clean install failed and the upgrade step was skipped.

**Target hardware as LocalService.** The 18 November service record runs
`TestServiceQualificationHarness` against a local PostgreSQL and, elevated,
`tools/service/Invoke-ServiceQualification.ps1`, as described in
[windows-service-26](validation/windows-service-26.md#hp-victus-runs-18-november-2026).

**Local lab.** On Linux: `make database-check` (needs `TEST_DATABASE_URL`),
`make tailcat-lab-check`, `make derp-lab-proof`, `make relay-fallback-proof`.
`make derp-lab-proof` and `make storage-crash-check` are not run in CI.

**Fixture and contract.** `make check` (vet, race tests, model tests,
`controllerfake --scenario all`), `make contract-check` and `make demo`. The demo
needs `--fixture`; without it the agent refuses, and with it the agent prints
`provenance=fixture` and the stored record has `source = fixture` and
`health = unknown`.

**Cross-build.** `make cross-build` compiles Windows amd64 and macOS arm64
endpoints. The binaries need a separate native run for any runtime claim.

**Browser and chain.** Use `make browser-check` with the Chromium executable
named by `BROWSER_PATH` and the Playwright dependencies installed. The
[INT03 run](validation/prediction-diagnostic-gate-41.md#run) drove Chromium against
the Linux test controller. [WEB10](validation/console-chain-verification-129.md)
used mock receipt verdicts. For local transactions, follow the
[Anvil procedure](validation/chain-anchorer-52.md#reproduce) with disposable
PostgreSQL, Foundry v1.7.1 and solc 0.8.39. The
[receipt verification ledger](validation/chain-receipt-verification-127.md#not-shown) records that
both clients used one node. Base deployment, production signer custody and
finality on independent nodes remain untested.

**CAP01 review.** This documentation update inspected the linked evidence
and hosted package job results. It added no new Go, Python, browser, device,
service or chain execution. Physical results are scoped to the recorded
Victus runs. Two-endpoint qualification, the installed Windows lifecycle
and the combined missing-sensor, low-battery and CPU/RAM pressure run
([TST07 #139](https://github.com/i-got-this-faa/device-audit/issues/139))
remain untested in this matrix.

## Component failure cohorts, FLEET01 #71

[Validation](validation/component-cohorts-71.md) records the `component-cohorts-v1`
contract validation, pure aggregator tests (`packages/lifecycle/cohorts_test.go`),
and PostgreSQL controller integration tests (`internal/controller/component_cohorts_test.go`)
covering shared failures, isolated incidents, duplicate report deduplication,
failed diagnostic probe exclusion, missing component/group/model metadata,
point-in-time inventory cutoffs, and tampered evidence rejection.

## Component batch recommendations, FLEET02 #128

[Validation](validation/component-batch-recommendations-128.md) records the
versioned evidence-linked recommendation contract, the two-thirds UTC-day
sample coverage calculation, recurrence policy, and administrator-only
read-only endpoint. Thresholds remain provisional and are not calibrated to a
fleet.

## Console audit reports and lifecycle workspace, WEB09 #125

[Validation](validation/console-audit-lifecycle-125.md) records the migration
`019_lifecycle_inputs.sql` schema checks, server-rendered template unit tests
(`apps/web-console/lifecycle_test.go`), PostgreSQL integration tests
(`internal/controller/lifecycle_console_test.go`), auth & role-denial HTTP tests
(`internal/controller/auth/console_lifecycle_test.go`), and end-to-end Chromium
Playwright checks (`make browser-check`, `apps/web-console/tests/browser.mjs`).


## Console chain receipt and finality verification, WEB10 #129

[Validation](validation/console-chain-verification-129.md) records the browser
panel on the audit manifest page that calls the CHAIN06 verification route and
the Chromium checks (`make browser-check`) for each verdict, outage and error
state.

## Audit evidence retention and tombstones, SEC10 #132

[Validation](validation/audit-retention-132.md) records the retention schedule,
the tombstone store and delete guard (migration 020), and the PostgreSQL tests
for clock boundary, interrupted and repeated runs and expired reporting.

## Operational health, metrics and alerts, OPS04 #135

[Validation](validation/ops-health-135.md) records the live readiness checks,
the bounded metrics export, the alert thresholds and the failure-injection tests
for database, relay, chain, storage, ingestion, round and anchor conditions.

## Backup and clean-host restore, OPS03 #134

[Validation](validation/backup-restore-134.md) records the sealed backup format,
the snapshot inventory, the automated clean-host restore, the failure paths and
what was not tested, including the unbuilt Compose backup profile.

## Console report exports, WEB11 #131

[Validation](validation/console-exports-131.md) records the export scope,
the size and query limits, the access checks and what was not tested against a
real controller.

## Device retirement, removal and key history, SEC11 #133

[Validation](validation/device-retirement-133.md) records the state rules, the
database guards, the evidence cleanup schedule and what was not tested.

## Identity rotation and revocation, NET06 #130

[Validation](validation/identity-rotation-130.md) records independent signing
and network rotation, admitted key history, revocation after rotation, and the
interrupted-rotation checks. A real tunnel rejoin and power loss were not run.

## Service uninstall and local retention, PKG04 #137

[Validation](validation/service-uninstall-137.md) records keep and purge of
local keys, model and queued evidence in Go tests, including repeat and offline
policy application and reinstall planning after the endpoint observes revoked
admission. The Windows SCM and signed-package uninstall/reinstall were untested.

## Installed endpoint pressure, TST07 #139

Local tests exercise the signed service pipeline with injected sensor and
inference failures. Physical Windows qualification is pending. The tests
and the pressure script leave the [ML05 policy](../models/evaluation/ml05-policy.json)
and the wire contracts unchanged.

| Workload | Limits to record | Expected failure behavior |
| --- | --- | --- |
| TEL08 sampling | Use 60 s per source and per emission for concurrent inference measurements. Keep the declared 2% of one core and 64 MiB RSS ceilings. Record OS peak RSS, source reads, misses, deadlines and null reasons. Process CPU excludes collector children. | A denied source stays null with `permission_denied`. An absent provider stays null with `sensor_unavailable`, or `not_applicable` for hardware that does not apply. Other sources keep producing signed snapshots. |
| ML08 inference | 16 MiB artifact, 64 MiB peak working set, 250 ms CPU per prediction, 200 ms p95, 1 s maximum accepted latency and 2 s timeout. Require 30 predictions at least one hour apart and at most 1 s additional sweep start delay at 60 s cadence. | A worker budget failure or timeout produces `unknown` / `model_unavailable`. A verified worker without complete features produces `unknown` / `insufficient_evidence`. Signed sampling continues in both cases. |
| FED08 training | One logical processor, below-normal priority, 256 MiB peak working set, 600 s or the round deadline, and at least 24 h between attempts. Require AC, and if a battery is present require a known charge of at least 20% with neither low nor critical flags. | Low power refuses launch or aborts work. Cancellation, timeout and resource-limit errors leave no completed signed update. A started attempt retains its cadence reservation. |

### Run on a physical Windows endpoint

1. Use a dedicated test endpoint on the [ML05 target hardware](../models/evaluation/README.md)
   and the [signed package installer](../packaging/windows/README.md) with a
   test controller. Record the package source commit and image SHA-256.
   Configure all eight TEL08 sources with 60 s intervals and emissions,
   retaining the source deadlines and declared budget from the
   [sampling setup](validation/sampling-94.md). Use a model-bearing package
   with an eligible signed model and matching evaluation report to enable
   service inference. Record that prerequisite as blocked if it is absent.
   Run an AC baseline first. For denied and missing conditions, confirm the
   actual provider result under LocalService. Use a test configuration or
   hardware with an observed missing provider and a denied provider. Do
   not relabel an empty or absent provider as a denial.
2. In an elevated PowerShell 7 console with the service running, start the
   pressure window. Choose CPU worker count and memory allocation to fit
   the test machine. Use zero for both values to capture baseline counters.
   Repeat with known low battery (below 20%) and record
   AC status and observed percentage. If a condition cannot be induced,
   record it as untested.

   ```powershell
   pwsh -File tools/service/Measure-EndpointPressure.ps1 `
     -Report .\tst07-ac-pressure.json -CpuWorkers 8 -MemoryMiB 2048 -Seconds 720
   ```

   Wait for the script to announce an open window. The JSON records UTC
   bounds, observed worker CPU and working sets, host free RAM, and the
   service PID and process counters. A completed window means the service
   stayed up with the same PID and the load workers were observed. Compare
   actual CPU and available memory with the baseline before attributing
   any workload result to pressure. Use enough time to observe signed
   snapshots before, during and after the attempt. The report samples
   process counters every five seconds. It does not supply collector
   child accounting or precise sweep start delay.
3. In another console during the window, run the [FED08 staging command](../apps/endpoint-agent/README.md#budgeted-federated-update-staging-fed08-113)
   from the installed binary. [Enroll a separate test identity](../apps/endpoint-agent/README.md#enroll-and-inspect)
   under the interactive training account and admit it to the open round.
   The live service holds its private state directory open. On AC,
   retain the timing, CPU and peak working set from the staging report.
   Record job affinity and priority while the worker is alive when
   verifying the enforced limits. For a separate attempt, unplug AC while
   the worker is still active or cancel with Ctrl+C and record the exit
   and absence of a new `federated-update-*.json`. A run that finishes
   before the action is not a cancellation trial. Repeat with low
   battery at launch and require an explicit error and no new update.
   Use eligible attempts at the existing cadence. Keep staging local.
4. Capture signed telemetry from the test spool or controller and the
   health summaries from the service log over the same UTC window.
   Check for continued snapshots after each inference failure and
   training refusal or cancellation. Verify the null values and exact
   missing reasons on wire metrics and known readings from unrelated
   sources. Stop the test service cleanly to flush the sampling report.
   Record counts and categories, the measured limits and any failures.
   Keep raw device evidence in the private test environment.
5. Current telemetry lacks the SMART inputs for scored inference. Use the
   [ML08 worker probe and resource gate](../tools/inference/README.md)
   with complete reviewed input to measure the isolated worker alongside
   sampling. Record worker usage separately from the service counters.
   A short pressure window and the Windows CPU, memory and hang fault
   tests exercise containment. The full 30-prediction series under the
   prescribed cadence is still required for an ML05 resource decision.
   Record which attempts overlapped training using their UTC bounds.
   Do not count a fixture artifact or a different process token as
   installed-service qualification.
6. Shut down the test installation using the
   [PKG04 retention procedure](validation/service-uninstall-137.md) after
   recording the test results. Use the intended keep or purge policy for
   those test credentials and evidence.

### Local checks

`TestInferenceFailureDoesNotStopSignedServiceSampling` verifies signed
snapshots with denied GPU, missing thermal and absent battery while CPU
and memory continue. It ties unknown predictions back to signed evidence
after injected CPU, memory, timeout and cancellation errors, then checks
the insufficient-input result. `TestStageFederatedTraining` verifies the
staging boundary with low power at launch, during fitting and before
publication, and with injected budget or cancellation failures. Those
attempts return an error and leave no completed update. The Windows power
policy and job tests remain the checks for Windows-specific enforcement.

Pending physical evidence includes LocalService sensor denial and absence
under real load, a real low-battery refusal and in-flight abort, worker
accounting during overlap, and the scored ML05 inference series. No
resource measurements for those conditions are recorded here.

## Full spool restart and recovery, TST08 #140

[The recovery procedure and ledger](validation/spool-recovery-140.md) cover
partition, overflow, storage failure, process restart, ordered reconnect and
loss accounting. The automated run uses Linux fixture sensors, real local
spool files, subprocesses, Tailcat through DERP, and PostgreSQL. Installed
Windows LocalService, volume exhaustion, reboot and physical-device recovery
timing still require a lab run.

## Installed endpoint soak, TST05 #59

The [72-hour procedure and validation ledger](validation/endpoint-soak-59.md)
cover service memory, queue growth, signed telemetry gaps, recovery counts,
and workload evidence for inference, diagnostics and local training. Physical
Windows qualification is pending.

## Release authorization boundaries and evidence integrity, SEC05 #62

The [review record](validation/security-boundaries-62.md) lists the probes for
admin, tenant and device boundaries, token expiry, replay, key rotation,
artifact tampering and contract authorization, with one fixed finding (stale
administrator sessions on five console POST routes). `make security-boundary-gate`
reruns them. It is a source-level review with fixture endpoints, not a probe of a
deployed release candidate.

## Clean-host disaster recovery drill, OPS04 #63

The [drill record](validation/dr-drill-63.md) restores a backup to a clean
database and directories, recomputes seven required state categories, and runs a
controller on the restored state that refuses replay and retired devices. It
records restore time and backup age. `make dr-drill` reruns it. Fixture-class on
one host: no second host, Docker, physical endpoint, or RTO/RPO claim.

## Release dependency, license and secret audit, SEC12 #143

The [audit record](validation/release-audit-143.md) lists the pinned scanners,
the release inputs they cover and the triage of every finding. `make release-audit`
reruns it and fails on an untriaged finding, a release-blocking one, a check
that did not run, or a stale triage entry. It is not a legal review or a claim
that no undiscovered vulnerability exists.

## Fleet ingestion, storage and query limits, OPS05 #144

The [load record](validation/fleet-load-144.md) and the
[capacity guide](operations/capacity-limits.md) publish the limits measured by
`make fleet-load` and show overload producing bounded queues, `503` with
`Retry-After`, exported counters and the `admission_overload` alert, with no lost
or duplicated evidence after retry. Load-generator class on one host: synthetic
devices, no sensing capability, no Docker, WireGuard or real endpoints, and no
telemetry sample retention.

## Endpoint release blockers, FIX06N #66

The [endpoint triage record](validation/endpoint-release-blockers-66.md)
links each observed failure to its affected build, records the regression
results, and carries forward the acceptance cases awaiting new evidence.

## API reference and requirement traceability, DOC07 #146

[Validation](validation/api-reference-146.md) records the plan, the route and
example checks (`go test ./internal/controller -run TestAPIReference`, with
`TEST_DATABASE_URL` for the console examples), the traceability and README
checks (`go test ./docs`) and the routes that were listed but not run.

## Server requalification, FIX06SR #148

[Validation](validation/server-requalification-148.md) records the plan, the
single-candidate run of twelve real service, browser, chain, load and restore
steps, the blocker regression results, and why the gate stays open
(`deploy-smoke` was not run). Guide:
[release requalification](operations/release-requalification.md).

## Release candidate assembly, REL04 #149

[Validation](validation/release-candidate-149.md) records the plan, a rehearsal
assemble and clean-download verify of one commit, the refusals observed and what
was not tested (real signer, remote staging, running the install steps). Guide:
[release candidate](operations/release-candidate.md). `make release-candidate-test`
runs the verifier's refusal tests.

## Six-gate evidence index and blocker register, REL03 #150

The [evidence index](roadmap/release-evidence-index.md) lists the six target-window
gates with their commands, revisions, thresholds and results, every requirement
and task closure, and the dependency closure. The
[blocker register](roadmap/blocker-register.md) lists missing evidence, failed
metrics, unsupported claims and unresolved P0 and conditional decisions. Both are
generated by `make release-evidence`; `make release-evidence-check` verifies
them. [Validation](validation/release-evidence-index-150.md). No gate is closed.

## Release approval record, REL01 #68

The [status document](roadmap/release-approval.md) states whether the recorded
evidence permits approval and what sign-off exists. It is generated by
`make release-approval` from `docs/roadmap/release-approval.json` and the
REL03 inputs; `make release-approval-check` verifies it and
`make release-approval-verdict` is the gate for publication. Approval is
**not granted**: neither developer has signed off and 18 P0 blockers are open.
[Validation](validation/release-approval-68.md).

## Release publication gate, REL02 #69

[Guide](operations/release-publication.md). `make release-publish-test` checks
that publication is refused without approval, an exact authorization, approved
notes and an unused tag, and that a public download is compared with the
approved candidate. **Nothing has been tagged or published.**
[Validation](validation/release-publication-69.md).

## Release-notes limits from #311 to #314

[Limits for the approved release notes](operations/release-notes-limits.md):
the lost revocation journal, the stale relay admission file on a failed write,
untested Windows `service.json` rotation and no in-place controller key
rotation. Neither developer has accepted them yet.
