# Server release requalification

How to rerun the server console, chain and restore drills against a candidate
commit and decide whether the evidence may close the server release gate
(FIX06SR [#148](https://github.com/i-got-this-faa/device-audit/issues/148)).
It adds no service behavior. A closed gate means these steps passed on one host
for one commit. It is not a release approval, a production qualification or
evidence about endpoints.

## Run

On the candidate commit, with a clean tracked tree and an unprivileged user
(`initdb` refuses to run as root, so the storage crash step fails there):

```sh
export TEST_DATABASE_URL='postgres://…/device_audit_test?sslmode=disable'  # disposable database
export DEVICE_AUDIT_PG_BIN_DIR=<PostgreSQL bin dir>   # pg_dump, pg_restore, initdb, pg_ctl on PATH
export BROWSER_PATH=<Chromium>                        # forge and anvil on PATH, FOUNDRY_SOLC if offline
make server-requalify REPORT=server-requalification-report.json PYTHON=<venv python>
make server-requalify-verify REPORT=server-requalification-report.json
```

`make server-requalify` writes one JSON report naming the commit, the tool
versions and every step's result, then verifies it. A step whose tool or
variable is missing is `not_run` with that reason; it is never counted as passed.

| Step | Proves |
| --- | --- |
| `check`, `contract-check` | Vet, race tests, model tests, fixture scenarios, formatting, cross-builds and shared contract fixtures |
| `restore-proof`, `dr-drill` | [Backup and clean-host restore](backup-restore.md) and the [recovery drill](disaster-recovery-drill.md), including every refusal path |
| `runbook-check`, `docs-check`, `api-reference-check` | The tests behind each [runbook](runbooks.md) step; every guide names only existing targets, scripts, routes and tests; the [API reference](api-reference.md) matches the handlers |
| `security-boundary-gate` | Authorization and evidence-integrity probes, with contract and local-chain checks |
| `console-browser` | The console in Chromium |
| `chain-integration` | Anchoring, receipt tracking and verification against a local Anvil node |
| `storage-crash`, `fleet-load` | Committed evidence after a database crash; bounded overload |
| `deploy-smoke` | The [Compose deployment](deployment.md) (needs a Docker daemon) |

Each recorded server blocker in `tools/server-requalification/blockers.json`
also has its regression tests run and required to pass.

## What `verify` refuses

Exit `1` (refused) for any of: a report for a commit other than the candidate
(stale); a report from a tree with uncommitted tracked changes; a report made
with a different step or blocker definition; a blocker whose fix commit is not
an ancestor of both the candidate and the report's commit (evidence from before
the fix); a failed step; a test that failed, was skipped or did not run under its
name. Exit `3` (open) when a required step did not run. Only exit `0` closes
the gate. To check an older report against a different commit, pass
`--commit`; it is refused as stale.

## Limits

Regression tests prove the recorded blockers stay fixed. They do not find new
ones, and an empty blocker list means the recorded probes found nothing. Known
server limits that need a decision rather than a test are in the
[FIX06S record](../validation/release-blockers-67.md#open-items-that-are-not-fixed-here).
The report covers local PostgreSQL, a local Anvil chain and fixture devices. It
covers no deployed controller, real identity provider, Base node, second host
or physical endpoint.
