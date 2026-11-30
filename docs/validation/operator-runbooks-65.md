# Operator deployment and workflow runbooks, DOC06 #65

Record for [issue #65](https://github.com/i-got-this-faa/device-audit/issues/65).
The runbook is [`docs/operations/runbooks.md`](../operations/runbooks.md). It adds
no code behavior; `make runbook-check` is the only new target.

## Acceptance ledger

| Acceptance | State | Evidence |
| --- | --- | --- |
| Deploy, backup/restore, rotate/revoke, round, report and anchor-verification instructions, with explicit secret handling and finality limits | Written | Sections 1 to 6 and the rules block. Every route, flag and limit was read from the code or an existing record. |
| Operator follows them as tested | **Partly.** Backup, restore, drill, revoke, retire, remove, rotation, export and anchor-route behavior were run as tests on 30 Nov 2026 (below). The Compose deployment, `bootstrap.sh`, a real OIDC sign-in and the `curl` sequences were not run | See "Not run" |
| A second developer reproduces success and failure checks against the selected deployment | **Open.** The checks are listed below and `make runbook-check` reruns the automated part. Nobody other than the author has run them, and no selected deployment existed | Needs the second developer |
| Alert and overload responses link to measured limits and need no unbounded remediation | Met in text | Section 7 links [capacity limits](../operations/capacity-limits.md) and [alerts](../operations/health-metrics.md#runbook) and forbids raising limits unmeasured |

## What was run (30 Nov 2026)

Linux container, Go 1.27.4, PostgreSQL 16 on loopback, no Docker daemon.

| Runbook step | Command | Result |
| --- | --- | --- |
| 2 Backup, verify, restore, every failure path | `make restore-proof` | passed |
| 2 Drill: required categories, replay and retired-device refusal | `make dr-drill` | passed |
| 3 Revoke: `201`, repeat `200`, denial cases, `503` | `TestRevocationHTTPAuthorizationAndAuditRecord` | passed |
| 3 Retire, remove, key history, cleanup | `TestDeviceRetirementRemovalAndKeyHistory`, `TestDeviceRemovalCleanupScheduleRespectsRetention`, `TestRevokedDeviceKeyHistoryAndRemoval` | passed |
| 3 Rotation and superseded keys | `TestIdentityRotationIndependentHistoryAndRevocation` | passed |
| 5 Exports: limits, denial, no secrets, expiry | `TestConsoleExport*`, `TestExportQueryParsing`, `TestMarshalExportRefusesOversize` | passed |
| 6 Verification route: admin only, `503` until configured, `404` | `TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration` | passed |

The 4 Python timestamp failures in `make model-check` and the relay restart step
of the database CI job fail on main already and are unrelated.

## Findings while writing

- Nothing starts device key rotation: `rotateSigningIdentity` and
  `rotateNetworkIdentity` have no caller outside tests. The runbook says to
  revoke and re-enroll.
- There is no route to open, cancel or aggregate a federated round, and nothing
  runs `CloseExpiredRounds`.
- Revocation does not edit `relay-admission.json`. The runbook makes removing
  the key an operator step.
- A restore drops revocations made after the backup. The runbook makes repeating
  them an operator step.

## Second-developer reproduction

On a host with Docker, PostgreSQL 16 or newer client tools and a throwaway
deployment, run in order and record each result in this file:

1. `make runbook-check` with `TEST_DATABASE_URL` set (success path).
2. `sh tools/deploy-smoke.sh` (deployment success and its failure paths).
3. Follow runbook section 2 with a wrong passphrase, then a truncated backup:
   restore must fail before the database is touched.
4. Follow section 3 against a lab controller: revoke, repeat (expect `200`),
   revoke with a stale session (expect `403`), then restore the pre-revocation
   backup and confirm the device is admitted until you repeat the revocation.
5. Follow section 6 with no independent node: expect `pending`, never `verified`.

## Not run

- Docker Compose, `bootstrap.sh`, `deploy-smoke.sh` (no Docker daemon).
- The `curl` examples against a real controller and identity provider.
- A real round, anchor, signer, Base RPC or independent node.
- A Windows endpoint following the install and troubleshooting guides.
