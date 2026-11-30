# Back up and restore a deployment

This guide backs up one Device Audit deployment from the Compose stack in
[deployment.md](deployment.md) and restores it on a clean host. The tool is
[`infra/backup`](../../infra/backup). Evidence for what was and was not tested is
in [the OPS03 validation record](../validation/backup-restore-134.md).

This is a software procedure, not a production disaster-recovery qualification.
No restore time or recovery point objective is claimed, and the restore has not
been drilled on a second physical host.

## What a backup holds

A backup is one directory of sealed files and a signed manifest.

| Component | Contents | Acceptance item |
| --- | --- | --- |
| `database.dump.sealed` | A `pg_dump` custom-format dump of the whole `public` schema | Everything below that lives in PostgreSQL |
| `secrets.tar.sealed` | The secrets directory: acknowledgement, audit, diagnostic and relay keys, model publisher key, TLS files | Key material under the secret-handling policy |
| `config.tar.sealed` | The config directory: chain descriptor, DERP region, relay admission | Configuration the controller needs to start |
| `state.tar.sealed` | The controller state directory, including the mesh identity | Durable network identity |
| `manifest.json`, `manifest.json.mac` | Inventory, digests and the signature over them | |

The database dump covers, by table group (see `tableGroups` in
`infra/backup/inventory.go`):

- **Identity and key history.** Controller deployment, console role bindings,
  enrollment challenges, device enrollments and network bindings, revocation,
  `device_key_history`, lifecycle events and evidence cleanup.
- **Sequence state.** Each device's `last_sequence`, the diagnostic controller
  sequences, evidence and assignment sequence columns, and the PostgreSQL
  identity sequences.
- **Evidence.** Device evidence, audit evidence and tombstones, telemetry
  samples, inventory revisions and lifecycle inputs.
- **Round, report and receipt records.** Federated rounds, participants, events,
  updates and aggregations; audit reports and manifests; anchor requests,
  transactions, attempts and receipts; predictions, diagnostics and promotions.
- **Model artifacts.** Artifact bytes, approvals and the active and candidate
  references.

The dump uses one exported database snapshot, and the inventory is computed in
that same snapshot, so the manifest describes exactly the rows in the dump even
while the controller keeps writing. Writes after the snapshot are in neither.

A table added by a later migration is included without a code change: the
inventory lists every table in the `public` schema. A database that holds
objects in another schema is refused.

## Secret-handling policy

- **Everything is encrypted.** Each component is sealed with AES-256-GCM in
  64 KiB authenticated chunks, under keys derived from the operator's passphrase
  with scrypt (N=2^15, r=8, p=1) and a random salt. The backup tool has no
  unencrypted mode. Plaintext is streamed, so a dump or key never touches the
  disk in the clear, except where the restore writes the keys to their final
  place.
- **The passphrase is kept apart.** It is read only from a file, never from an
  argument or environment variable, the file must be mode 0600, and it must be at
  least 16 bytes. Store it in the operator's secret manager, not beside the
  backups and not in the Compose `.env`. A lost passphrase makes the backup
  unrecoverable. There is no escrow.
- **The manifest is signed, not secret.** `manifest.json` carries counts and
  digests only. It is authenticated with a key derived from the passphrase, so a
  wrong passphrase or an edited manifest is rejected before anything is read.
- **Keys and sessions are in scope.** The secrets component holds the controller's
  signing keys. The database dump also holds console session, login transaction and
  bootstrap token rows. Treat a backup and its passphrase with the same care as
  the host. A restore revokes every live console session and closes every open
  login transaction after it verifies the inventory, so a stolen session cookie
  from the old host does not work on the new one, and reports both counts
  (`console_sessions_revoked`, `console_login_transactions_closed`). Bootstrap
  tokens are not touched; they expire within ten minutes of issue.
- **Chain keys are not here.** The chain signer service and its key are separate
  from this deployment and are not backed up by this tool.
- **No raw logs or device identifiers go on-chain.** Backup and restore touch no
  chain. Receipts already recorded in the database are restored as records.
- Backups are written mode 0600 in a 0700 directory. Copy them off the host over
  a channel you trust. The tool does not copy, rotate or expire backups.

## Back up

Prepare once: create a 0600 passphrase file and a backup directory, and set the
three optional variables in `infra/deploy/.env`
(`DEVICE_AUDIT_BACKUP_DIR`, `DEVICE_AUDIT_BACKUP_PASSPHRASE_FILE`,
`DEVICE_AUDIT_RESTORE_ROOT`). The directory must be writable by
`DEVICE_AUDIT_UID`:`DEVICE_AUDIT_GID`.

```sh
dc="docker compose -f infra/deploy/compose.yaml --env-file infra/deploy/.env --profile backup"
$dc run --rm backup backup --out /backups/$(date -u +%Y%m%dT%H%M%SZ) \
  --secrets-dir /secrets --config-dir /config --state-dir /state \
  --passphrase-file /run/backup-passphrase
```

The `backup` service joins only the internal database network and mounts the
secrets, config and state read-only. It prints a JSON summary and exits non-zero
on any failure, removing the partial directory. A backup fails, rather than
producing something incomplete, when:

- a required file is missing (secrets: `ack.key`, `audit.key`, `diagnostic.key`,
  `relay-node.key`, `model-publisher.pub`; config: `chain-descriptor.json`,
  `derp-region.json`, `relay-admission.json`; state: a non-empty `mesh/`);
- a directory holds a symbolic link, socket or device;
- a directory changes while it is archived (stop the writer and retry);
- a stored model artifact or audit evidence digest does not match its bytes;
- the database has no migrated controller deployment, or `pg_dump` fails.

Before it returns, the tool decrypts and checks its own output. Check any backup
later, or after copying it, without a database:

```sh
$dc run --rm backup verify --backup /backups/<name> --passphrase-file /run/backup-passphrase
```

Run `verify` on a schedule you can defend. A backup that was never verified is not
evidence of anything.

The controller can keep running during a backup: the database part is a
snapshot. The tool rereads the secrets, config and state directories after
archiving them and fails if anything changed. If a writer was active, stop the
controller briefly and retry.

## Restore on a clean host

1. Install Docker with Compose, copy the repository and `infra/deploy/.env`
   (without secrets from the old host), and copy the backup directory and the
   passphrase file to the new host.
2. Start only an empty database:
   `docker compose -f infra/deploy/compose.yaml --env-file infra/deploy/.env up -d postgres`.
3. Restore:

   ```sh
   $dc run --rm restore restore --backup /backups/<name> \
     --secrets-dir /restore/secrets --config-dir /restore/config --state-dir /restore/state \
     --passphrase-file /run/backup-passphrase
   ```

4. Point `DEVICE_AUDIT_SECRETS_DIR`, `DEVICE_AUDIT_CONFIG_DIR` and
   `DEVICE_AUDIT_STATE_DIR` in `.env` at `$DEVICE_AUDIT_RESTORE_ROOT/secrets`,
   `$DEVICE_AUDIT_RESTORE_ROOT/config` and `$DEVICE_AUDIT_RESTORE_ROOT/state`, then start the controller and relay as in the
   deployment guide. Add the certificates for the new host if the old ones do not
   apply, and reissue the relay admission file if the new relay hostname changed.

What the restore does, in order, and where it stops:

1. Refuses any target directory that exists and is not empty, and any database
   that already holds an object. It never overwrites.
2. Verifies the manifest signature, every component's digest and authentication
   tag, the contents of each archive and the required files. Wrong passphrase,
   a missing, truncated, substituted or extra file, or an altered manifest stops
   here, before the database is touched.
3. Stages the files beside their targets, outside the final paths.
4. Restores the dump in a single transaction. A failure applies nothing.
5. Recomputes the inventory and requires it to equal the manifest: schema version
   and migration ledger; row count and content digest of every table; every
   sequence counter (maximum and sum); model artifact digests and sizes; and
   that no PostgreSQL identity sequence is behind its recorded value. A
   mismatch empties the database again and lists the differences.
6. Only then renames the staged files into place and prints a JSON report.

Because the files are installed last, a failed restore leaves no keys, config or
state on the host, and the controller cannot start from a half-restored
deployment. It also cannot reach the old data: the database is empty again. Do
not start the controller against that empty database, because it would migrate it
and run as a new deployment. Fix the cause and restore again. A crash during the
transaction applies nothing; a crash after it, before verification, leaves a
populated database that the next attempt refuses, so drop and recreate it.

`pg_restore` must be the same or a newer PostgreSQL major version than the dump's
server; the target server must not be older. The Compose image pins the same
major version for both.

## Limits

- One database, one host. There is no point-in-time recovery, replication or
  incremental backup; each backup is a full copy.
- File archives keep modes but not ownership. Run the containers as the same
  `DEVICE_AUDIT_UID`:`DEVICE_AUDIT_GID`, or `chown` the restored directories.
- The passphrase cannot be rotated in place. Create a new backup under the new
  passphrase.
- Rotation of the acknowledgement, audit, diagnostic and relay keys is still not
  implemented (see [deployment](deployment.md)).
- Administrators sign in again after a restore. Their role bindings are restored, so a role removed after the backup returns until you remove it again.
