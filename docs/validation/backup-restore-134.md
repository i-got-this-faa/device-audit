# Consistent backup and clean-host restore, OPS03 #134

Record for [issue #134](https://github.com/i-got-this-faa/device-audit/issues/134),
building on [OPS01 #56](deployment-56.md), [AUD01 #119](audit-evidence-119.md),
[FED01 #40](federated-rounds-40.md) and [SEC11 #133](device-retirement-133.md).
The procedure is in [backup and restore](../operations/backup-restore.md). The
tool is `infra/backup`; the Compose `backup` profile runs it beside the database.

## What was built

- `device-audit-backup backup | verify | restore`.
- A backup is a directory of four AES-256-GCM sealed components (database dump,
  secrets, config, state) and a manifest signed under a key derived from the
  operator's passphrase file.
- The dump and the inventory share one exported snapshot. The inventory holds the
  schema version and migration ledger, the row count and an order-independent
  content digest of every `public` table, the maximum and sum of every evidence,
  assignment and enrollment sequence column, the PostgreSQL identity sequences,
  and every model artifact's digest and size.
- A restore verifies the whole backup, restores into a database that must be
  empty in one transaction, recomputes the inventory and compares it with the
  manifest, and installs the files last.

## Acceptance evidence

| Acceptance item | Evidence |
| --- | --- |
| Backup includes durable identity and key-history references, sequence state, evidence, round, report and receipt records and required model artifacts under a documented secret-handling policy | `TestCleanHostRestoreRebuildsVerifiedInventory` seeds identity, key history (one ended key), device and audit evidence, enrollment and diagnostic sequences, a round with identity-column events and two model artifacts, and checks they come back. The inventory covers every other table by count and digest. Policy: [Secret-handling policy](../operations/backup-restore.md#secret-handling-policy), enforced by `seal_test.go` (tamper, truncation, reordering, substitution, passphrase file mode and length) |
| An automated clean-host restore verifies inventory, counters and artifact digests | `make restore-proof` restores into a new database and new directories, compares the recomputed inventory with the manifest, and re-checks sequence values, artifact digests, restored triggers, that a new identity value does not reissue an old one, and that the migration ledger is current. The `database` CI job runs it |
| Missing or inconsistent components fail explicitly instead of starting a partly recovered service | `TestRestoreFailsExplicitlyForMissingOrInconsistentComponents` runs 15 damaged backups: a deleted database, secrets or state component, a deleted manifest or signature, a flipped bit, a truncated component, a component from another backup, an edited manifest, an extra file, a missing required key, and five inconsistent but correctly signed inventories (row count, counter, model artifact, schema version, table digest). Each is refused with a named reason, installs no directory, leaves no staging, and leaves the database with no objects |

Other failure paths covered: wrong passphrase, a non-empty target directory (its
files are untouched), a populated target database, a backup host missing required
keys or the mesh state, an unmigrated database, a model artifact whose stored
digest does not match its bytes, symbolic links and path-escaping archive entries,
and a write committed after the snapshot (absent from both the dump and the
inventory).

## Run

Linux, PostgreSQL 16 server with 16 client tools, Go 1.27.1:

```sh
TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/device_audit_test?sslmode=disable \
  DEVICE_AUDIT_PG_BIN_DIR=/usr/lib/postgresql/16/bin make restore-proof
```

All tests pass. The same tool was also run from its command line against a
migrated database: `backup`, `verify`, then `restore` into a second database and
new directories; a restore into a path whose parent was missing was refused
before the database was touched.

## Not tested

- Docker. The `backup` and `restore` Compose services and the `backup` image
  target were written and `docker compose config` accepts them, but no image was
  built or run here, so the in-container path is untested. `tools/deploy-smoke.sh`
  does not exercise it.
- PostgreSQL 17, the version the Compose stack pins. The CI `database` job runs the
  proof against `postgres:17` with 17 client tools; this record does not.
- A second physical host, a different OS, or a restore of a backup older than the
  current schema (the manifest's schema version must equal the restored one).
- Backup size and duration at production data volumes. The digest pass reads
  every row, and model artifacts of up to 16 MiB each pass through memory.
- Restoring while the old controller still runs, passphrase loss, and offsite
  copy, retention and rotation of backups, which the tool does not do.
- Ownership of restored files, and restoring keys the old host kept outside the
  three directories (chain signer, OIDC client secret).
- No recovery time or recovery point objective is claimed.
