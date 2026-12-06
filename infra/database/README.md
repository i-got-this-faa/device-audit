# PostgreSQL persistence and migrations

[Decision #73](../../docs/decisions.md#provisional-hosting-persistence-and-tenancy-73)
selects PostgreSQL provisionally for a single-organization deployment. Task #19
binds the controller to PostgreSQL and applies versioned migrations. Schema
version 5 adds #97 inventory revisions alongside #18 bootstrap admission,
#83 signed-device evidence and #82 console identity tables.
Repository writes are durable transactions; the unsigned fixture HTTP API still
uses its separate in-memory store. The [TLS bootstrap routes](../enrollment/README.md)
use this repository. Signed
telemetry ingestion remains separate work.

## Implemented binding

- `infra/database` uses `github.com/jackc/pgx/v5` through `database/sql`.
- Set `DEVICE_AUDIT_DATABASE_URL` or pass `--database-url`. The controller
  connects, pings, applies embedded forward-only migrations, and reports
  `database=connected` plus `schema_version` from `/healthz`.
- A connection, ping or migration failure aborts startup before the HTTP
  listener binds. There is no automatic fallback to memory when a database URL
  is configured.
- An empty database URL keeps the explicit development mode: samples remain in
  memory and health reports `database=not_configured`.
- `schema_migrations` records each applied version, name and time. Rerunning the
  controller applies no migration and preserves existing rows.
- `001_initial.sql` is the candidate device/telemetry schema. `002_console_auth.sql`
  adds `console_role_bindings`, `console_login_transactions` and
  `console_sessions`; raw session and login identifiers are stored only as
  SHA-256 digests.
- `003_device_repository.sql` adds `controller_deployments`,
  `enrollment_challenges`, `device_enrollments` and `device_evidence`. The old
  candidate tables remain unchanged and are never imported as trusted identities.
- `004_bootstrap_admission.sql` adds `bootstrap_tokens`,
  `enrollment_network_challenges` and `device_network_bindings`. Tokens and
  decrypted proofs retain only hashes. Public binding metadata and the admission
  fingerprint commit with signing enrollment and token/challenge consumption.
  Existing signing-only rows gain no network admission.
- `005_inventory_revisions.sql` appends complete inventory snapshots with
  enrollment digest, observation source, authenticated administrator provenance
  and optimistic revision checks. See [the inventory API](../../internal/controller/inventory.md).
- `006_device_revocations.sql` adds one revocation audit record per enrollment.
- `007_model_registry.sql` adds `model_artifacts`, `model_approvals` and
  `model_references`. Triggers refuse any update or delete of an artifact or
  approval. The active slot has a foreign key to an approval of the same
  artifact digest, so the database itself refuses an unapproved active model.
  See [the model registry](../../internal/controller/model-registry.md).
- `008_federated_rounds.sql` adds `federated_rounds`, `federated_round_participants`
  and `federated_round_events`. A round changes only from `open` to `closed` or
  `cancelled`, and a participant is admitted once, only while its round is open;
  triggers refuse everything else. Participants reference an enrolled device and
  key, and the base references a stored model artifact. It replaces the unused
  candidate `federated_rounds` and `model_updates` tables from migration 001 and
  fails without dropping them if either holds a row. See
  [the round lifecycle](../../internal/controller/federated-rounds.md).
- `009_prediction_history.sql` adds append-only `device_predictions` for
  controller health/prediction assessments and their model, CT03 feature,
  horizon, `device_evidence`, and ML10 fault-baseline provenance. Foreign keys
  and `BEFORE INSERT` / `BEFORE UPDATE OR DELETE` triggers reject missing or
  mismatched evidence digests, model approvals, or mutations, and preserve
  nullable risk/horizon on `unknown` states.
- `010_federated_updates.sql` adds append-only `federated_updates` storing one
  validated signed participant update per `(deployment_id, round_id, device_id)`
  with `UNIQUE (deployment_id, device_id, sequence)` and finite binary64 weights.
  Foreign keys and triggers require an open matching round, matching candidate/base/
  feature/parameter counts, an eligible admitted unrevoked device key, verified
  `sha256(weights_bytes) = update_sha256`, and immutability.
- `011_federated_aggregation.sql` adds append-only `federated_aggregations`
  recording the participant list, sample total, canonical `input_sha256`,
  aggregated `weights_bytes` / `weights_sha256`, and resulting candidate
  artifact (`model_artifacts` / `model_references.candidate`) for closed rounds,
  or terminal `failed` reasons (`no_updates`, `insufficient_participants`,
  `aggregation_failed`, `cancelled`) without altering `model_references.active`.
- `012_diagnostic_assignments.sql` adds `diagnostic_controller_sequences`,
  `diagnostic_assignments`, `diagnostic_results`, and append-only
  `diagnostic_assignment_events`. Triggers enforce unrevoked target enrollments,
  immutable assignment identities/contracts, valid status transitions (`pending`
  -> `leased` / `cancelled` / `expired`, `leased` -> `cancel_requested` /
  terminal states), and at most one final terminal transition/result per
  assignment.
- `013_model_promotion.sql` adds immutable `model_evaluations` (one held-out
  report and verdict per candidate version) and `model_promotions` (one
  promoted or rejected decision per candidate). A trigger on `model_approvals`
  refuses an approval without a stored passing evaluation of the same
  artifact, so the active slot, which references an approval, cannot name an
  unevaluated or failing model.
- `014_audit_evidence.sql` adds immutable `audit_evidence`: bounded snapshots of
  one device-signed telemetry envelope, prediction or diagnostic result with
  owner device, SHA-256 (checked against the bytes by the database) and
  retention time. Edits are refused, and a delete only follows a tombstone (020).
- `015_forecast_diagnostic_triggers.sql` adds immutable
  `forecast_diagnostic_triggers`: one row links an evaluated forecast (device,
  assessment time, category, model and evaluation digests) to the signed
  diagnostic assignment it launched. One forecast launches at most one job per
  category, and the local insight is read through the assignment's result.
- `016_audit_manifests.sql` adds immutable `audit_manifests` and
  `audit_manifest_evidence`: a controller-signed manifest (with its private
  blinding nonce and public commitment digest) and one row per referenced
  evidence record, with its digest, size, model and methodology versions. A
  manifest ID names one manifest; a different request for it is refused.
- `020_audit_evidence_retention.sql` adds immutable `audit_evidence_tombstones`.
  The `audit_evidence` delete guard now allows a delete only for a row whose
  exact tombstone exists, dated at or after the end of retention. The
  `audit_manifest_evidence` foreign key to `audit_evidence` is replaced by an
  insert-time existence check so manifest references outlive purged bytes, and a
  purged evidence ID cannot be stored again.
- `023_audit_evidence_device_scope.sql` makes each audit source unique per
  device, kind and deployment. Existing evidence IDs and source references
  keep their values.
- A PostgreSQL advisory lock serializes concurrent migration runs.
- Each migration runs in one transaction. A failed migration rolls back and
  leaves the previous ledger version in place.
- Migrations are forward-only. The runner never drops or recreates tables;
  only a migration file can, and 008 does so for two unused empty tables.

## Reproduce the migration checks

Start a disposable PostgreSQL 17 instance, then:

```sh
export TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable'
make database-check
```

The integration tests create isolated databases and cover:

- fresh schema application and idempotent restart;
- upgrade from a prior schema while retaining existing rows;
- an injected failing migration that does not advance the ledger or leave a
  half-written table;
- concurrent migration attempts that apply each migration once;
- controller startup failure on an unavailable database and on a migration
  ledger conflict, with no listener left open;
- health output for a connected database, schema version 16 and the configured
  auth mode;
- the PostgreSQL auth store lifecycle, including role bindings, one-use login
  transactions, session touch/revocation and subject-session revocation;
- real version-2 upgrades retaining candidate samples and console bindings,
  without granting candidate rows enrollment trust;
- enrollment/challenge and evidence/sequence rollback, independent concurrent
  writers, exact signed-byte preservation, gaps/exhaustion, expiry after lock
  waits, cancellation, unavailable storage and writer-process kills before and
  after commit;
- #18 TLS admission, fresh-admin token issuance, duplicate/concurrent redemption,
  network proof rejection, lock-wait expiry/cancellation, admission-write
  rollback and deferred COMMIT failure;
- version-3 upgrades preserving signing identities without creating network admission.

CI runs the same target against a PostgreSQL 17 service.

For an abrupt database restart, put PostgreSQL server tools `initdb` and `pg_ctl`
on `PATH`, then run `make storage-crash-check` as a non-root user. This target
creates and removes its own disposable loopback cluster. It never restarts the
server from `TEST_DATABASE_URL`. It commits enrollment and evidence, stops
PostgreSQL with `pg_ctl -m immediate`, verifies an outage fails writes, then
checks identity, provenance, bootstrap token consumption, network binding,
challenge consumption and replay state after crash recovery. The test requires `fsync=on` and `full_page_writes=on`. This additional
target is opt-in and is not run by the existing CI database job.

[The #83 PR evidence comment](https://github.com/i-got-this-faa/device-audit/pull/186#issuecomment-6359146745) records
the local PostgreSQL 17.11 result and the remaining qualification gaps.

## Backup and recovery assumptions

These are provisional deployment requirements from decision #73. Backup and
restore automation and recovery qualification are not implemented by #19.

- Plan encrypted daily backups to storage outside the database host and a
  backup before migrations. Successful daily backups assume up to 24 hours of
  data loss after host loss. This is not a measured recovery guarantee.
  Retention, restore time and final recovery objectives remain open. A
  persistent volume alone is not a backup.
- The deployment operator owns backup access, encryption/recovery keys and
  restore procedures. Keep recovery keys recoverable independently of the lost
  host, with access restricted to authorized operators. Dedicate backups and
  credentials to the deployment's single organization.
- Before release, prove that committed records survive controller and database
  restarts, database outages reject writes, and an off-host backup restores onto
  a clean host. Check enrollment, revocation and replay state after restoring,
  before reopening ingestion. Stale security state must not silently re-admit
  devices or reports. Record actual data loss and restore time.

## Still open

- Exporting revocations to the relay admission file, and re-enrollment after
  revocation. #90 implements revocation authority. NET06 #130 rotates a device
  that is still admitted; see the [repository guide](../../internal/controller/repository.md).
- Retention policy and reconciliation when the stored row is missing. TEL09
  can recover a receipt for an authorized exact retry while the row is retained.
  See the [validation record](../../docs/validation/spool-drain-96.md).
- Durable audit events beyond device revocation, session/login-row cleanup and IdP revocation. Fresh
  authentication is enforced for role changes and bootstrap-token issuance;
  future sensitive administrator
  actions must apply the same policy.
- Selecting the production database version, TLS settings, least-privilege role,
  retention and backup schedule.
- Qualifying the deployed controller/database configuration and storage hardware,
  and proving an off-host backup restores onto a clean host. The isolated #83
  tests establish neither disaster recovery nor protection from stale backups.
- Reviewing every future migration for lock time, rollback behavior and
  compatibility with the prior release.

The versioned migrations remain schemas under review; applying them does not
qualify the schema or the authentication boundary for production. The deployment operator owns database
and backup secrets. Hosting, sizing and recovery objectives remain open under
#73.
