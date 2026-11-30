# Server release blockers, FIX06S #67

Record for [issue #67](https://github.com/i-got-this-faa/device-audit/issues/67).
The issue names no findings, so this is a sweep of the server-owned release
inputs on `main` at `152af5a` (30 Nov 2026) for unresolved release-blocking
authorization, restore, console, dependency and contract findings. It is not an
external review, and an empty row means these probes found nothing, not that
nothing exists.

## Findings

| ID | Area | Severity | Finding | Reproducer | Status |
| --- | --- | --- | --- | --- | --- |
| FIX06S-F1 | Authorization, restore | Medium, release blocker | A restore revived every console session and open login transaction that was live at backup time, so a session cookie stolen from the old host still worked on the restored host. The backup guide said only to revoke sessions by hand. | `TestCleanHostRestoreRebuildsVerifiedInventory` seeds one live administrator session and one open login transaction. Before the fix: `sessions=1 logins=1`, want 0. | Fixed. `Restore` closes both in one transaction after verifying the inventory and reports `console_sessions_revoked` and `console_login_transactions_closed`. |

## Swept, no unresolved finding

| Area | What ran | Result |
| --- | --- | --- |
| Authorization | `make security-boundary-gate` (32 tests, `forge test`, Anvil writer checks) | passed, none skipped |
| Console | `console-browser` CI job on `main` | passed |
| Dependency | `release-audit` CI job on the merge commit `152af5a` (pinned govulncheck, pip-audit, npm audit, licenses, gitleaks) | passed. The scanners need a newer Go than this container has, so they were not run locally. |
| Contract | `make contract-check` with a Python that has `rfc3339-validator` (377 vectors, 91 wire cases, 35 reader versions); `forge test` | passed |
| Restore | `make restore-proof`, `make dr-drill` | passed after the fix |
| Whole | `make check` | passed |

## Open items that are not fixed here

These are known limits, not fabricated clean results. Each needs a decision or
work beyond a small fix, so the issue's rebaseline rule applies.

- ~~A restore re-admits a device revoked after the backup, and restores a console
  role removed after it.~~ Fixed by [#311](revocation-journal-311.md): a restore
  re-applies an external revocation journal. Limit: a journal lost with the host.
- ~~Revocation does not update the static `relay-admission.json`.~~ Fixed by
  [#312](relay-admission-312.md): the controller republishes the file.
- ~~No operator command starts device key rotation, and controller key rotation is
  not implemented.~~ Fixed by [#313](rotation-operator-313.md): a local
  `rotate_identity` request or `--rotate-identity` rotates device keys; controller
  keys are replaced by a new deployment. Limit: the Windows service request and
  DPAPI key replacement are untested on a real service.
- ~~The device lifecycle (retire, remove, history) request and record types are
  still local to the controller, with no schema or conformance vectors in
  `packages/contracts`.~~ Fixed by [#314](device-lifecycle-contract-314.md): a shared
  `device-lifecycle-v1` contract, and the controller uses it. The audit anchor
  record and diagnostic assignment record and list stay controller-local, deferred.
- `make contract-check` and `make model-check` fail on a Python without
  `rfc3339-validator`; the known four timestamp failures are that environment gap.
- Not run: a deployed release candidate, Docker Compose, a real identity
  provider, Base RPC or independent node.

## Commands

Linux amd64, Go 1.27.4, PostgreSQL 16, Foundry 1.7.1 with solc 0.8.39:
`make check PYTHON=<venv>`, `make security-boundary-gate`, `make contract-check`,
`make restore-proof`, `make dr-drill`, `make runbook-check`.
