package controller

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC10 #132: retention enforcement for raw audit evidence.
//
// Schedule (contracts.AuditEvidenceRetentionScheduleV1): each evidence record
// carries the retention_expires_at its operator chose at storage time. Its raw
// bytes become eligible for purge at that exact instant and never earlier. A
// purge writes an immutable tombstone and deletes the bytes in one transaction,
// so an interrupted run leaves every record either intact or tombstoned. Signed
// manifests and their references are not touched.

// AuditRetentionBatchLimit is the default number of records purged per transaction.
const AuditRetentionBatchLimit = 100

// PurgeExpiredAuditEvidence tombstones and deletes the raw bytes of this
// deployment's evidence whose retention ended at or before the controller clock,
// batchLimit records per transaction (AuditRetentionBatchLimit when not
// positive). It returns how many records were purged. It never touches a record
// still inside retention, other deployments, manifests or manifest references.
// A repeat run purges nothing more, and a run cut short by an error or a context
// cancellation keeps every completed batch and purges the rest next time.
func (s *PostgresRepository) PurgeExpiredAuditEvidence(ctx context.Context, batchLimit int) (int, error) {
	if batchLimit <= 0 {
		batchLimit = AuditRetentionBatchLimit
	}
	total := 0
	for {
		purged, err := s.purgeAuditEvidenceBatch(ctx, batchLimit)
		total += purged
		if err != nil {
			return total, err
		}
		if purged < batchLimit {
			return total, nil
		}
	}
}

func (s *PostgresRepository) purgeAuditEvidenceBatch(ctx context.Context, limit int) (int, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := s.now().UTC().Truncate(time.Microsecond)
	rows, err := tx.QueryContext(ctx, `SELECT evidence_id FROM audit_evidence
		WHERE deployment_id=$1 AND retention_expires_at <= $2
		ORDER BY retention_expires_at, evidence_id LIMIT $3 FOR UPDATE SKIP LOCKED`, s.deploymentID, now, limit)
	if err != nil {
		return 0, repositoryUnavailable(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, repositoryUnavailable(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, repositoryUnavailable(err)
	}
	rows.Close()
	for _, id := range ids {
		// The tombstone is written first and keeps only metadata. The delete
		// trigger refuses a delete that has no matching tombstone.
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_evidence_tombstones (deployment_id, evidence_id, kind, schema_version,
			device_id, sha256, size_bytes, stored_at, retention_expires_at, purged_at, reason, schedule_version)
			SELECT deployment_id, evidence_id, kind, schema_version, device_id, sha256, octet_length(content), stored_at,
			       retention_expires_at, $3, $4, $5
			FROM audit_evidence WHERE deployment_id=$1 AND evidence_id=$2 AND retention_expires_at <= $3`,
			s.deploymentID, id, now, contracts.AuditEvidencePurgeReasonRetentionEnded, contracts.AuditEvidenceRetentionScheduleV1); err != nil {
			return 0, repositoryUnavailable(err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM audit_evidence WHERE deployment_id=$1 AND evidence_id=$2 AND retention_expires_at <= $3`,
			s.deploymentID, id, now)
		if err != nil {
			return 0, repositoryUnavailable(err)
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return 0, repositoryUnavailable(errors.New("audit evidence purge changed an unexpected number of rows"))
		}
	}
	if err := repositoryCommit(tx); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// RunAuditRetention purges expired evidence now and then every interval until
// ctx ends. A failed run is logged and retried on the next tick.
func (s *PostgresRepository) RunAuditRetention(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		purged, err := s.PurgeExpiredAuditEvidence(ctx, 0)
		if err == nil {
			// SEC11 #133: record removed devices whose evidence is now fully purged.
			if completed, cerr := s.CompleteDeviceEvidenceCleanups(ctx); cerr != nil && ctx.Err() == nil {
				slog.Warn("device evidence cleanup completion incomplete", "error", cerr)
			} else if completed > 0 {
				slog.Info("removed-device evidence cleanups completed", "completed", completed)
			}
		}
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("audit evidence retention run incomplete; completed batches stay purged and tombstoned", "purged", purged, "error", err)
		case purged > 0:
			slog.Info("audit evidence purged at end of retention", "purged", purged, "schedule", contracts.AuditEvidenceRetentionScheduleV1)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// AuditEvidenceTombstone returns the tombstone of purged evidence. scopeDeviceID,
// when not empty, is the device the caller is entitled to.
func (s *PostgresRepository) AuditEvidenceTombstone(ctx context.Context, evidenceID, scopeDeviceID string) (contracts.AuditEvidenceTombstoneV1, error) {
	return s.auditEvidenceTombstone(ctx, s.db, evidenceID, scopeDeviceID)
}

func (s *PostgresRepository) auditEvidenceTombstone(ctx context.Context, q dbQueryer, evidenceID, scopeDeviceID string) (contracts.AuditEvidenceTombstoneV1, error) {
	if !repositoryIDPattern.MatchString(evidenceID) {
		return contracts.AuditEvidenceTombstoneV1{}, contracts.AuditEvidenceRejectionNotFound
	}
	if scopeDeviceID != "" && !repositoryIDPattern.MatchString(scopeDeviceID) {
		return contracts.AuditEvidenceTombstoneV1{}, contracts.AuditEvidenceRejectionInvalidRequest
	}
	t := contracts.AuditEvidenceTombstoneV1{SchemaVersion: contracts.AuditEvidenceTombstoneV1Version, DeploymentID: s.deploymentID, EvidenceID: evidenceID}
	var kind string
	var digest []byte
	var size int
	err := q.QueryRowContext(ctx, `SELECT kind, schema_version, device_id, sha256, size_bytes, stored_at, retention_expires_at, purged_at, reason, schedule_version
		FROM audit_evidence_tombstones WHERE deployment_id=$1 AND evidence_id=$2`, s.deploymentID, evidenceID).
		Scan(&kind, &t.EvidenceSchemaVersion, &t.DeviceID, &digest, &size, &t.StoredAt, &t.RetentionExpiresAt, &t.PurgedAt, &t.Reason, &t.ScheduleVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return contracts.AuditEvidenceTombstoneV1{}, contracts.AuditEvidenceRejectionNotFound
	}
	if err != nil {
		return contracts.AuditEvidenceTombstoneV1{}, repositoryUnavailable(err)
	}
	if scopeDeviceID != "" && scopeDeviceID != t.DeviceID {
		return contracts.AuditEvidenceTombstoneV1{}, contracts.AuditEvidenceRejectionWrongScope
	}
	t.Kind, t.RecordedSHA256, t.SizeBytes = contracts.AuditEvidenceKindV1(kind), hex.EncodeToString(digest), uint32(size)
	t.StoredAt, t.RetentionExpiresAt, t.PurgedAt = t.StoredAt.UTC(), t.RetentionExpiresAt.UTC(), t.PurgedAt.UTC()
	return t, nil
}

func (s *DeviceStateService) evidenceTombstone(w http.ResponseWriter, r *http.Request) {
	query, err := parseScopedQuery(r, s.repository.deploymentID, false, "device_id")
	if err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			writeAuditEvidenceError(w, contracts.AuditEvidenceRejectionWrongScope)
			return
		}
		writeAuditEvidenceError(w, contracts.AuditEvidenceRejectionInvalidRequest)
		return
	}
	tombstone, err := s.repository.AuditEvidenceTombstone(r.Context(), r.PathValue("id"), query.Get("device_id"))
	if err != nil {
		writeAuditEvidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tombstone)
}
