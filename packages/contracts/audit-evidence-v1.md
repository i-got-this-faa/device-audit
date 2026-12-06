# Off-chain audit evidence store v1, AUD01 #119

The controller keeps bounded, immutable snapshots of the signed records an
[audit manifest](audit-v1.md) references, so a manifest digest can be checked
against the exact stored bytes after a restart. Migration
[014](../../infra/database/migrations/014_audit_evidence.sql) adds the table.
The store does not build manifests (#45), verify them (#120) or anchor anything.
Retention enforcement (#132) is described under [Retention](#retention-sec10-132).

## What is stored

A store request names one durable record; the controller reads the bytes itself
and never accepts them from the caller.

| `kind` | Selector | Stored bytes | `evidence_schema_version` |
| --- | --- | --- | --- |
| `telemetry` | `sequence` | The device-signed evidence envelope, re-checked against its accepted request digest | `device-audit.evidence.v1` |
| `prediction` | `prediction_id` | The prediction v2 payload of a persisted assessment, after its evidence and model references are re-verified | `device-audit.prediction.v2` |
| `diagnostic` | `assignment_id` | The device-signed diagnostic result, re-checked against its accepted request digest | `device-audit.diagnostic-result.v1` |

`device_id` is the owner and must match the source. Each object is at most 2 MiB
(`AuditEvidenceMaxBytesV1`, below an audit manifest's 10 MiB reference limit).
A deployment stores each `(device_id, kind, source_reference)` once.
For telemetry, `source_reference` is `telemetry:<sequence>`, so devices can
store their own snapshots for the same sequence. An `evidence_id` identifies
one snapshot across the deployment.
`retention_expires_at` must be in the future and within 10 years (a provisional
sanity bound; the schedule is below). A manifest reference's `sha256`
and `size_bytes` are the stored `sha256` and `size_bytes`. Diagnostic results are a supported manifest reference schema since #45.

## Routes

| Route | Role | Result |
| --- | --- | --- |
| `POST /console/api/audit-evidence` | fresh admin | `201` stored, `200` identical repeat |
| `GET /console/api/audit-evidence/{id}` | viewer | Metadata only, no bytes |
| `GET /console/api/audit-evidence/{id}/content[?device_id=…]` | admin | Exact stored bytes with `Repr-Digest`; `device_id` asserts the owner |
| `GET /console/api/audit-evidence/{id}/tombstone[?device_id=…]` | viewer | Tombstone of purged evidence (`404` when none); no bytes, source reference or actor |

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | Bad shape, unknown kind, retention not in range, unknown parameter |
| 403 | `evidence_wrong_scope` | The evidence belongs to another device than asserted |
| 404 | `evidence_not_found`, `evidence_source_not_found` | No such evidence, or no such source record for this device |
| 409 | `evidence_conflict` | The ID or this device's source is already stored differently |
| 410 | `evidence_expired` | Retention ended, or the bytes were purged and tombstoned; bytes are no longer served |
| 413 | `evidence_too_large` | Over the limit; nothing is stored |
| 500 | `evidence_unavailable` | The source or the stored bytes failed their integrity check; they are not served |
| 503 | | Database unavailable or commit uncertain; repeat the request |

Error bodies carry only the code, never evidence bytes or the owning device.

## Retention, SEC10 #132

Schedule `device-audit.audit-evidence-retention.v1`: each record keeps the
`retention_expires_at` chosen when it was stored. Its raw bytes become eligible
for purge at exactly that instant (`now >= retention_expires_at`) and never
earlier. The controller purges its own deployment's eligible records at start
and every `--audit-retention-interval` (default one hour, `0` disables the
scheduled run), in batches of 100 records per transaction.

A purge writes an immutable `audit_evidence_tombstones` row and deletes the
bytes in one transaction (migration
[020](../../infra/database/migrations/020_audit_evidence_retention.sql)). The
database refuses any delete that has no matching tombstone dated at or after the
end of retention, so an interrupted run leaves each record whole or tombstoned,
and a repeat run purges nothing more. Signed manifests and their reference rows
are kept. A purged evidence ID is never reused.

`AuditEvidenceTombstoneV1` (`device-audit.audit-evidence-tombstone.v1`) holds the
kind, schema, device, the digest and size recorded before the purge, the stored,
retention and purge times, the reason `retention_ended` and the schedule
version. `contents_established` is always `false`: the bytes are gone, so the
tombstone proves neither that they existed in that form nor what they held.
Metadata and content reads of purged evidence return `410 evidence_expired`.
