# Disaster recovery drill

The drill proves that a backup rebuilds a working controller state on a clean
host, and measures how long that takes and how much would be lost. It extends
the [backup and restore guide](backup-restore.md); read that first. Evidence for
what was and was not run is in the [OPS04 record](../validation/dr-drill-63.md).

This is a software drill on one Linux host. It does not qualify a production
recovery time or recovery point objective.

## Run it

On the clean host, with an empty database and empty target directories:

```sh
device-audit-backup drill --backup /backups/<name> \
  --secrets-dir /restore/secrets --config-dir /restore/config --state-dir /restore/state \
  --passphrase-file /run/backup-passphrase --database-url-file /run/restore-db-url \
  --journal-dir /journal --max-restore-duration 15m --max-backup-age 24h --max-journal-age 1h \
  --source-database-url-file /run/source-db-url   # optional, only if the source is still reachable
```

`make restore-proof` and `make dr-drill` run the same code against a seeded
database. The command prints a JSON report and exits non-zero when it fails.

## What it checks

1. The backup verifies (signature, digests, inventory).
2. Every required category holds state. A backup with an empty category fails
   **before the target is touched**, because restoring nothing proves nothing.

   | Category | Required state |
   | --- | --- |
   | `identity` | controller deployment, enrolled devices, network bindings, key history |
   | `counters` | device `last_sequence` and evidence `sequence` above zero |
   | `rounds` | federated rounds, participants and events |
   | `reports` | audit manifests and the evidence they cite |
   | `evidence` | device evidence and audit evidence |
   | `receipts` | anchor requests, transactions and receipts |
   | `denied_devices` | retirement events, so retired devices stay denied |

3. The revocation journal is given and exists. The restore runs with the full
   OPS03 checks, and verifies the journal before it touches the database. A
   missing, edited, truncated, wrong-deployment or wrong-history journal fails
   the drill. The journal's last entry must be no older than
   `--max-journal-age` (default 1h; the controller writes a checkpoint every
   15 minutes), or the drill fails.
4. Each category is recomputed from the restored database and its digest must
   equal the backup's. When replaying the journal changed identity rows on
   purpose, `identity` and `denied_devices` are compared with the verified
   pre-replay inventory instead.
5. Bounds: the restore must finish within `--max-restore-duration`, and the
   backup must be no older than `--max-backup-age`. A backup dated after the
   drill started fails with a clock warning.

## Reading the report

`restore_seconds` is the measured recovery time on this host and data size.
`backup_age_seconds` is the recovery point when the source is gone: everything
written after the snapshot is lost. When `--source-database-url-file` is given,
`source_rows_after_snapshot` lists, per table, the rows the source holds beyond
the backup. The report holds counts, digests and durations only, no identifiers
or key material.

## After the drill

The controller test `TestDisasterRecoveryDrillRebuildsACleanHostThatRefusesReplayAndRetiredDevices`
starts a controller on the restored database and shows that an exact retry of
an accepted evidence envelope returns the original receipt, a different payload
at an accepted sequence is rejected as replay, the next sequence is accepted, a
retired device stays refused, and anchors, receipts and rounds are present.
Repeat those checks on a real restore before returning it to service.

## Limits

- One host, PostgreSQL 16 locally; the Compose backup profile in Docker, a second
  physical host and production-sized data are not drilled.
- Timings are for the fixture size. No RTO or RPO is promised.
- The drill does not rotate the passphrase or keys.
