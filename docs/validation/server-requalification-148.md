# Server console, chain and restore requalification, FIX06SR #148

Record for [issue #148](https://github.com/i-got-this-faa/device-audit/issues/148).
Run guide: [release requalification](../operations/release-requalification.md).
Report: [server-requalification-148-report.json](server-requalification-148-report.json).

**Result: the server release gate is still open.** Twelve of thirteen steps
passed and every server-owned blocker has passing regression evidence, but the
Compose `deploy-smoke` step could not run because the container had no Docker
daemon. The gate is not closed on a step that did not run.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. List the server-owned blockers and the commit that fixed each, with the test that proves it | Every server-owned blocker has passing regression evidence | `tools/server-requalification/blockers.json` (FIX06S-F1, SEC05-F1, SEC05-I1) |
| 2. Define the real service, browser, chain, load and clean-host restore steps as one ordered list | Rerun the real service/browser/chain and clean-host restore drills against the fixed candidate | `STEPS` in `requalify.py` |
| 3. Run the steps against one candidate commit and write a JSON report with commit, tool versions, definition hash and each step result | Attach exact versions and results | `make server-requalify`, the report file |
| 4. Refuse stale evidence: a report must name a commit that contains every fix, match the current step and blocker definitions, and have no failed or unrun step | Stale pre-fix evidence cannot close the release gate | `make server-requalify-verify`, `test_requalify.py` (12 tests, run in CI) |
| 5. Check the runbooks against behavior: every make target, script, route and test name a guide cites must exist | Verify runbooks still match behavior | `docs/operations_test.go`; the `runbook-check` and `dr-drill` steps. No drift found |
| 6. Document how to run it and what it does not show | Docs updated, no unsupported claim | `docs/operations/release-requalification.md` |
| 7. Record the run and the gaps | Definition of done | This file |

Dependencies are closed or not required, so no blocker issue was filed.

## What was run (30 Nov 2026)

Candidate commit `ebb9a8b01398…`, on main `a599792`. It contains the FIX06S fix
`b08ca0e` and the SEC05 fix `eff430f`. Linux 6.18.44, Go 1.27.4, Python 3.13.18,
PostgreSQL 16.15, forge and anvil 1.7.1, solc 0.8.39, Node v22.23.5, Chrome for
Testing 158.0.8127.36.

| Step | Result |
| --- | --- |
| check | pass, 398.6 s |
| contract-check | pass, 4.3 s |
| restore-proof | pass, 16 tests, 49.2 s |
| dr-drill | pass, 4 tests, 10.4 s |
| runbook-check | pass, 20 tests, 72.2 s |
| docs-check | pass, 0.3 s |
| api-reference-check | pass, 6.2 s |
| security-boundary-gate | pass, 58.7 s |
| console-browser | pass, 1 test, 30.9 s |
| chain-integration | pass, 6 tests, 2.7 s |
| storage-crash | pass, 1 test, 7.0 s |
| fleet-load | pass, 1 test, 13.9 s |
| deploy-smoke | **not run**: no Docker daemon |

| Blocker | Fix commit | Regression evidence |
| --- | --- | --- |
| FIX06S-F1 | `b08ca0e` | pass |
| SEC05-F1 | `eff430f` | pass, 3 tests |
| SEC05-I1 (informational) | `eff430f` | pass |

The stale guard was exercised: verifying the report with
`--commit 152af5a2331037782b7f966d38b6f26803411389`, the parent of the FIX06S
fix, is refused as pre-fix. With the real candidate, `verify` exits 3
("gate: open") only because of `deploy-smoke`.

## Gaps

- `deploy-smoke` (Compose) was not run. Run `make server-requalify` on a host with
  Docker and verify again before calling the gate closed.
- The first run, as root, failed `storage-crash` because `initdb` refuses to run
  as root. The reported run is a full rerun as an unprivileged user.
- One local host, PostgreSQL 16.15 only, local Anvil only, Chromium only. No real
  identity provider, no Base node and no second host.
- Known limits in [release blockers #67](release-blockers-67.md) are not fixed
  and are not hidden by this run: restore re-admits devices revoked after the
  backup, the relay admission file is not updated on revoke, and there is no
  operator key rotation.
- The report is bound to `ebb9a8b`. Later documentation commits are newer, so
  verify with `--commit ebb9a8b01398…`; a plain verify at the PR head asks for a
  rerun, as designed.
- The CI database job's relay restart and long-partition recovery step fails on
  main and was not changed here.
- Nothing here supports a production, patent, prediction-accuracy or privacy
  claim.
