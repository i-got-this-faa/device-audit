# Audit evidence retention and tombstones, SEC10 #132

Record for [issue #132](https://github.com/i-got-this-faa/device-audit/issues/132),
building on [AUD01 #119](audit-evidence-119.md) and
[AUD03 #120](audit-verification-120.md). Local PostgreSQL 16 only. Contract:
[audit-evidence-v1](../../packages/contracts/audit-evidence-v1.md#retention-sec10-132).

## Behavior

- Schedule `device-audit.audit-evidence-retention.v1`: raw `audit_evidence` bytes
  are eligible at exactly `retention_expires_at` (`now >= expiry`), never earlier.
  Scope is the controller's configured deployment.
- `PostgresRepository.PurgeExpiredAuditEvidence` tombstones and deletes eligible
  records, batch by batch, each batch in one transaction. The controller runs it
  at start and every `--audit-retention-interval` (default 1h; `0` disables).
- The tombstone keeps metadata only (kind, schema, device, recorded SHA-256, size,
  stored/retention/purge times, reason, schedule). It holds no bytes, source
  reference or actor, and states `contents_established: false`.
- Manifests and manifest references stay. Verification reports a tombstoned
  reference as `expired` (`tombstoned_after_retention`), never `verified`.
- Purged evidence reads as `410 evidence_expired`, unknown IDs stay `404`, and a
  purged ID cannot be reused. `GET /console/api/audit-evidence/{id}/tombstone` is a
  viewer read.

## Evidence

| Case | Test |
| --- | --- |
| Inside retention and one second before the boundary purge nothing; the boundary second purges exactly the due record; repeat run purges nothing | `TestAuditEvidenceRetentionPurgesOnlyEligibleRecordsAndLeavesTombstones` |
| Database refuses a delete without a tombstone and a tombstone dated before retention ended; tombstones are immutable | same |
| Interrupted run (delete fails mid-batch) leaves every row and no partial tombstone; a resumed run completes; record inside retention is never touched | same |
| Batch size 1 purges across transactions | same |
| Purged content and metadata return expired, unknown stays not found, wrong device scope refused, no content or source in the tombstone response, manifest rows kept, manifest verification is `evidence_expired` | same |
| Tombstoned reference is expired, a tombstone of another digest is missing, no tombstone is missing | `TestVerifyManifestReportsTombstonedEvidenceAsExpiredNeverVerified` |

## Not shown

- The purge deletes rows in PostgreSQL. Deleted bytes can remain in WAL, free
  pages, backups and replicas until those are rewritten or expire; no secure
  erasure, backup purge or restore-time re-purge is implemented or tested.
- `purged_at` comes from the controller clock, and the database cannot compare it
  with its own clock. A controller with a clock set ahead could purge early.
- The source records (`device_evidence`, predictions, diagnostic results) and
  fleet or cohort analytics derived from `audit_evidence` follow their own
  retention; purged audit evidence leaves those analytics with fewer rows.
- Retention periods are chosen per record by the operator at storage time (up to
  ten years). No per-kind default schedule or approval workflow exists.
- Manifest-referenced evidence cannot be purged before its manifest expires, since
  a manifest expiry never exceeds its evidence retention. Scheduling and
  multi-controller concurrency use `FOR UPDATE SKIP LOCKED` and were not stress
  tested.
