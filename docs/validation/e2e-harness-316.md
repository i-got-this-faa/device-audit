# End-to-end system harness, E2E01 #316

`make e2e-check` (`tools/e2e`) builds the real `controller`, `relay`,
`endpoint-agent` and `device-audit-backup` binaries, provisions a throwaway
deployment on the host the way `infra/deploy/bootstrap.sh` does, and runs them as
separate processes against a real PostgreSQL (`TEST_DATABASE_URL`, one new
database per stack, dropped afterwards). A local OIDC issuer lets sign-in, CSRF,
Origin and the fresh-administrator rule run unmodified. Process logs are saved to
`artifacts/e2e` (the CI job uploads them on failure).

Run: `TEST_DATABASE_URL=... DEVICE_AUDIT_PG_BIN_DIR=... make e2e-check` (about 70 s).
A skipped journey, a missing journey or a missing database fails the run.

## Journeys and what each proves

| # | Journey | Checked against the real processes |
| --- | --- | --- |
| 1 | Startup and health | `/healthz` reports every service configured at the latest migration; anonymous console, admin and fixture routes refused; mesh route absent from the console listener; relay serves its pinned certificate |
| 2 | Operator sign-in | OIDC login; unbound subject refused; admin and viewer roles; missing CSRF/Origin refused; viewer refused admin routes; an administrator session aged 10 minutes cannot change state |
| 3 | Enrollment | Wrong token admits nothing; enrollment through the agent binary; second enrollment with the same token refused; two devices admitted |
| 4 | Evidence | Signed evidence over Tailcat through the relay; acknowledgement verified by the agent; replay stored once; console list (last sequence), state and history show the values |
| 5 | Revocation | Revocation refuses later evidence; console shows `revoked_at`; repeat returns 200; another device unaffected |
| 6 | Restarts and relay | Controller killed and restarted (schema, durable session, sequence continues); no delivery with the relay stopped; delivery resumes after it restarts; an enrolled endpoint absent from relay admission is refused until added |
| 6b | Operator rotates device keys (#313) | `--rotate-identity signing` then `network` on the real agent over the real mesh: new key ids, old rows kept, sequences continue above the reserved number, the relay admission file swaps the network key; a rotation interrupted by a stopped controller keeps `rotation.journal` and the same command completes it |
| 6c | Replace a deployment after a controller key is exposed (#313) | A second deployment with new keys refuses a device enrolled with the old one; the device re-enrolls with a new token and is accepted; its acknowledgement does not verify under the old pinned key |
| 7 | Backup and restore | Backup and verify; wrong passphrase refused; restore into a clean database and directories; restored controller serves the same ports: row counts, sequences and revocation kept, old sessions refused, endpoint continues its sequence, revoked device still refused |
| 8 | Teardown | No process or listening port left |

## Mutation spot checks

Each product mutation was applied to a copy of the tree and the harness rerun.

| Mutation | Result |
| --- | --- |
| Fresh-administrator age check removed | Fails in journey 2 |
| Revocation write made a no-op | Fails in journey 5 |
| Restore no longer revokes console sessions | Fails in journey 7 |
| Relay admits every key | Fails in journey 6 |
| Device `last_sequence` not advanced | Fails in journey 4 |
| Revoked filter removed from both mesh peer lookups | **Survived**: the ingestion path still returns `revoked_key`, so two guards must both break |
| Bootstrap token consumed flag ignored | **Survived**: the second enrollment is also refused because the device is already enrolled |

The two survivors show layered defences the harness cannot separate; the unit
tests own each single guard.

## What is not covered

Windows collectors, the Windows service and installer, real-device telemetry
(evidence here is signed `fixture` telemetry, not a measurement), chain anchoring,
the browser UI (`console-browser`), Docker Compose deployment
(`tools/deploy-smoke.sh`), bootstrap token expiry, per-route coverage (in-process
route tests own it), long partitions (`make recovery-proof`) and load. The
restore journey backs up after the revocation, so it does not exercise the
known loss of later revocations (#311). Relay admission is edited by hand as the
deployment guide says; #312 covers automating it.

## Adding a journey

Add a `journey(t, "N name", ...)` block to `tools/e2e/system_test.go`, add its
name to the list in `tools/e2e-check.sh`, and add a row above. Journeys share
state in order; helpers are in `deploy_test.go` and `clients_test.go`.
