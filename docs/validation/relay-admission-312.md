# Relay admission follows revocation and rotation, SEC13 #312

Record for [issue #312](https://github.com/i-got-this-faa/device-audit/issues/312),
a release blocker found in [#67](release-blockers-67.md).

## Decision

The controller regenerates `relay-admission.json` from the database. The relay is
unchanged: it still reads one file on each admission, with no database access and
no application secret (see [deployment](../operations/deployment.md)). The set is
the controller's own mesh key plus the current network key of every device whose
enrollment is not revoked (retirement sets the same marker). A network-key
rotation replaces the binding's key in place, so the superseded key leaves and
the replacement enters in one commit. The write is atomic (temp file, fsync,
rename, directory fsync) and happens at startup, after each committed enrollment,
rotation, revocation, retirement and removal, and every 30 seconds.

Rejected: an admission endpoint on the controller that the relay calls (the relay
would need a credential and a reachable controller on every admission, and a
controller outage would deny the whole fleet the fallback path), and a
validity time inside the file that makes the relay deny everything when stale
(a format change in the relay and a fleet-wide outage when the controller is down).

## Acceptance evidence

| Acceptance item | Evidence |
| --- | --- |
| Decide how admission follows revocation; relay stays free of database and secrets | This record, the deployment guide. `networking/relay` is unchanged |
| Failing reproducer: enroll, revoke, the key stays admitted; passes after the fix | `TestRelayAdmissionFollowsEnrollmentRevocationAndRetirement`: the file starts as the operator left it (controller key only, the behavior before this change); after enrollment all three keys are admitted, after revocation, retirement and removal they are not. Each read goes through the relay's own `LoadAdmission` |
| A superseded network key is removed and the replacement added | `TestIdentityRotationIndependentHistoryAndRevocation` now also reads the admission set before and after a real network rotation over the mesh API |
| Enrollment adds the key without a manual edit | the same test: the enrolled devices appear with no edit. The manual step is removed |
| Failure paths: unwritable or unusable target fails closed and is visible; no partial file | `TestRelayAdmissionFailureKeepsThePreviousFileAndIsVisible`: a blocked rename and a missing directory fail, leave the previous complete file and no temporary file, fail the `relay_admission` probe, and recover. `TestRelayAdmissionNeverServesAPartialFile`: a reader loads the file in a tight loop while twelve changes are published. `TestOpsHealthDependencyFailuresNeverReportReadyAndRecover` covers `relay_admission` and the `relay_admission_stale` alert |
| Deployment guide, runbook, backup guide updated | `deployment.md`, `runbooks.md` sections 1 and 3, `backup-restore.md`, `health-metrics.md` |

Whole system: `make e2e-check` (real controller, relay, agent and backup tool)
now starts the controller with `--relay-admission-file` and no longer edits the
file. Device-a, device-b and device-c are admitted at the relay right after
enrollment. After device-b is revoked its key leaves the file, and the real
relay refuses its next connection ("relay admission denied"). The same run
exercises the backup and restore journey with `--journal-dir` (#311), which the
#311 change had not wired into the harness.

`TestRelayAdmissionRunPublishesAfterACommitWithoutWaitingForTheTick` shows a
commit publishes at once through the notifier, not on the 30 second tick.

## Limits

- Fail closed means the relay keeps the **previous complete** file. When the file
  cannot be written, a device revoked since then stays admitted at the relay until
  a publication succeeds or an operator removes the key. The alert and `/readyz`
  make that visible; nothing denies the relay path on its own.
- Relay sessions already open are not cut by a file change. The relay checks the
  file when a client connects, so the device is refused at its next connection.
- The controller's `/config` mount is writable in the Compose file so the rename
  can happen; the controller does not write other files there.
- The relay being unreachable is covered by the existing `relay_unavailable`
  alert; the file write does not depend on it.
- A manual edit of the file is overwritten.

## Not tested

- Docker: the Compose change was not run (no Docker daemon). A real Linux
  read-only mount (the tests run as root, so an `EACCES` is simulated by an
  unusable target).
- A deployed controller and relay (the e2e harness runs them on one host), and an
  already open relay session being cut.

## Run

PostgreSQL 16: `go test ./internal/controller -run 'RelayAdmission|IdentityRotation|Ops'`.
