# Revocation journal, SEC12 #311

Record for [issue #311](https://github.com/i-got-this-faa/device-audit/issues/311),
a release blocker found in [#67](release-blockers-67.md). Procedure:
[backup and restore](../operations/backup-restore.md#the-revocation-journal) and
[runbook section 2](../operations/runbooks.md#2-back-up-restore-and-drill).

## Decision

A restore re-applies an append-only, authenticated **revocation journal** kept
outside the database. The controller writes and fsyncs each entry (device
revoked, retired, removed; installer revoked; console role set; periodic
checkpoint) before it
commits the database change. Each line is an HMAC-SHA256 under a key derived
with domain separation from `ack.key` and chains to the previous line's MAC. The
backup manifest records the journal head. A backup that carried a signed manifest
alone could not help: the manifest is as old as the backup. The journal is not a
database table because the failure it covers is the loss or rollback of the
database.

## Acceptance evidence

| Acceptance item | Evidence |
| --- | --- |
| Decide and record a mechanism that survives loss of the database, with trust and secret handling | This record; `internal/revocationjournal`; backup guide section "The revocation journal" |
| Restore re-applies every revocation, retirement and role change, or refuses and lists what is missing; reports counts | `TestRestoreReappliesARevocationMadeAfterTheBackup` (revoke, retire, remove, two role entries; report counts; a second replay applies nothing). `TestReplayRefusesAJournalThatContradictsTheDatabase`, `TestReplayNeverLeavesNoAdministrator`. `TestRestoreReappliesAnInstallerRevocation`: an installer revoked after the backup is live after a restore without the journal and revoked with it; the restored controller refuses its key |
| Failing reproducer, passing after the fix, including after a controller restart | The same test first restores without the journal (`--accept-missing-journal`): the device is not revoked and the report says `journal_missing` (the behavior before this change). With the journal it is revoked, a new repository on the restored database keeps it revoked, and a repeat returns the original record. The DR drill test repeats this with real devices: tunnel admission and evidence from the device revoked after the backup are refused, also after a controller restart |
| DR drill fails when the journal is missing or older than a bound | `TestDisasterRecoveryDrill...`: missing directory, no journal given, and a journal older than `--max-journal-age` each fail the drill; the first two before the target is touched |
| Tampered, truncated and wrong-deployment journal refused before the database is touched | `TestRestoreRefusesAnUnusableJournalBeforeTouchingTheDatabase`: edited entry, torn line, empty file, another deployment, another history, a journal shorter than the backup's recorded head, missing file; each leaves zero tables and installs nothing. `internal/revocationjournal` tests: deleted, reordered, repeated and spliced lines, wrong key |
| Runbook and backup guide updated; limits stated | `runbooks.md` section 2, `backup-restore.md`, `deployment.md`, `disaster-recovery-drill.md` |

Also covered: a revocation, retirement or role change whose journal entry cannot
be written fails and does not commit (`TestRevocationFailsClosedWhenTheJournalCannotBeWritten`,
`TestRoleChangesAreJournaledBeforeTheyCommit`); the journal writer heals a torn
final line, refuses a foreign deployment or a second writer, and stops after a
write failure.

## Limits

- A journal lost together with the host is not recoverable. `--accept-missing-journal`
  restores without it and the operator repeats revocations by hand.
- Cutting the end of the journal at a line boundary after the last backup is not
  detectable by a restore. Checkpoints and `--max-journal-age` bound staleness.
- Anyone holding `ack.key` can forge the journal. There is no `ack.key` rotation.
- A journal line may exist for a change whose database commit then failed; replay
  applies it. Safe for a revocation; for a role entry it is a spurious change.
- A device enrolled after the backup has no row to revoke; it is counted
  `not_in_backup` and is not admitted.
- Console role grants are journaled and replayed too, so the role state matches.
- The controller does not yet alert when journal writes fail beyond the 503 and
  `storage_errors` signal.

## Not tested

- Docker: the Compose `/journal` mounts, `bootstrap.sh` and `tools/deploy-smoke.sh`
  were edited but not run (no Docker daemon here).
- PostgreSQL 17, a second physical host, journal on a separate device, power loss
  between the journal fsync and the commit, and journal size over long runs.

## Run

PostgreSQL 16, Go 1.27.4: `make restore-proof`, `make dr-drill`,
`go test ./internal/revocationjournal ./internal/controller/auth`.
