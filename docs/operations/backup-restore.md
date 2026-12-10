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
| `config.tar.sealed` | The config directory: chain descriptor, DERP region, relay admission (written by the controller, which republishes it from the restored database at startup) | Configuration the controller needs to start |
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

## The revocation journal

A restore returns the database to the backup's snapshot. A device revoked,
retired or removed, an enrollment installer revoked, or a console role changed,
after the snapshot would be forgotten: a revoked device would be admitted again
and a leaked installer key would enroll devices again. The controller
therefore keeps an append-only **revocation journal** outside the database
(`--revocation-journal-dir`, `DEVICE_AUDIT_JOURNAL_DIR` in Compose, mounted at
`/journal`).

- **What is written.** One line per revocation, retirement, removal, installer
  revocation and console role change (a grant or a demotion), plus a checkpoint
  line every 15 minutes (`--revocation-journal-checkpoint`). It holds device IDs,
  installer IDs, actor subjects and reason references. No key, no evidence, no raw log, nothing on-chain.
- **Write-ahead.** The line is written and fsynced before the database commit.
  If it cannot be written the request fails with 503 and nothing commits, so a
  revocation is never reported that the journal lacks. A write failure stops the
  journal until the controller restarts and re-verifies it. The reverse is
  possible: a line may exist for a change whose commit then failed. A device is
  then stopped by the restore (the safe direction); a role entry would be
  applied too.
- **Trust.** Every line carries an HMAC-SHA256 under a key derived, with domain
  separation, from `ack.key`, and names the MAC of the previous line. An edit, a
  deleted, reordered or repeated line, a line from another journal, or the wrong
  key fails verification. The restore derives the key from the `ack.key` inside
  the backup. Whoever holds `ack.key` can forge the journal, so protect it as the
  acknowledgement key already is. The journal is not secret.
- **Backup.** `backup --journal-dir` records the journal's head (sequence and
  MAC) in the signed manifest. Pass it every time.
- **Restore.** `restore --journal-dir` verifies the journal **before the database
  is touched** and refuses it when it fails authentication, is torn or truncated,
  belongs to another deployment, or does not contain the head the backup
  recorded. After the dump is verified, it re-applies every entry in order using
  the controller's own code. An entry whose effect is already in the database is
  counted, not repeated; a device enrolled after the backup is counted
  `not_in_backup` (it is not admitted). The report lists
  `device_revocations_applied`, `device_retirements_applied`,
  `device_removals_applied`, `installer_revocations_applied`,
  `console_role_changes_applied` and the matching `_already_present` counts. An
  installer revocation is counted `not_in_backup` when the installer was created
  after the backup or the backup predates installers (schema 27 or older). A
  journal that contradicts the database (another enrollment digest for a
  device, or a role history with no administrator) fails the restore and
  empties the database again.
- **Limits.** A journal lost together with the host cannot be recovered; restore
  with `--accept-missing-journal` and repeat the revocations by hand. Cutting the
  journal's end at a line boundary after the last backup cannot be detected by a
  restore; the drill's `--max-journal-age` and the checkpoints bound how stale the
  end can look. Keep the journal on storage separate from the database volume and
  copy it off the host, as you do backups. Key rotation of `ack.key` is not
  supported (the response to an exposed key is a new deployment, see
  [runbooks](runbooks.md)), so neither is a journal key change.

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
  --journal-dir /journal --passphrase-file /run/backup-passphrase
```

The `backup` service joins only the internal database network and mounts the
secrets, config and state read-only. It prints a JSON summary and exits non-zero
on any failure, removing the partial directory. A backup fails, rather than
producing something incomplete, when:

- a required file is missing (secrets: `ack.key`, `audit.key`, `diagnostic.key`,
  `relay-node.key`, `model-publisher.pub`; config: `derp-region.json`,
  `relay-admission.json`, plus `chain-descriptor.json` when present; state: a
  non-empty `mesh/`);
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
     --journal-dir /journal --passphrase-file /run/backup-passphrase
   ```

   `/journal` is the live journal from the old host (set `DEVICE_AUDIT_JOURNAL_DIR`
   to it). Without `--journal-dir` the restore refuses unless you pass
   `--accept-missing-journal`.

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
6. Re-applies the revocation journal (above), then closes console sessions.
7. Only then renames the staged files into place and prints a JSON report.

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
- Rotation of the acknowledgement, audit, diagnostic and relay keys is not
  implemented; replace the deployment instead (see [deployment](deployment.md)).
- Administrators sign in again after a restore. A role change made after the backup is re-applied from the revocation journal; without it (`--accept-missing-journal`) a role removed after the backup returns until you remove it again.
