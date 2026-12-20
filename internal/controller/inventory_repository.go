package controller

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var ErrInventoryConflict = errors.New("inventory revision conflict")
var ErrInventoryInvalid = errors.New("invalid inventory update")
var ErrInventoryRevoked = errors.New("device is revoked")

// UpdateInventory requires caller authorization. The actor must come from that
// authenticated session; inventory metadata is not signed endpoint evidence.
func (s *PostgresRepository) UpdateInventory(ctx context.Context, update contracts.InventoryUpdateV1, issuer, subject string) (contracts.InventoryRecordV1, error) {
	// The group-move namespace is the controller's; see AssertsHardware.
	if err := update.Validate(); err != nil || contracts.IsGroupAssignmentSource(update.SourceReference) {
		return contracts.InventoryRecordV1{}, ErrInventoryInvalid
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.InventoryRecordV1{}, err
	}
	defer tx.Rollback()
	var digest []byte
	var revokedAt *time.Time
	err = tx.QueryRowContext(ctx, `SELECT request_sha256, revoked_at FROM device_enrollments
		WHERE deployment_id=$1 AND device_id=$2 FOR UPDATE`, s.deploymentID, update.DeviceID).Scan(&digest, &revokedAt)
	if err != nil {
		return contracts.InventoryRecordV1{}, repositoryReadError(err)
	}
	if revokedAt != nil {
		return contracts.InventoryRecordV1{}, ErrInventoryRevoked
	}
	var revision uint64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0) FROM inventory_revisions
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, update.DeviceID).Scan(&revision); err != nil {
		return contracts.InventoryRecordV1{}, repositoryUnavailable(err)
	}
	if revision != update.ExpectedRevision {
		return contracts.InventoryRecordV1{}, ErrInventoryConflict
	}
	now := s.now().UTC()
	if update.ObservedAt.After(now) {
		return contracts.InventoryRecordV1{}, ErrInventoryInvalid
	}
	record := contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: s.deploymentID, DeviceID: update.DeviceID,
		Revision: revision + 1, ObservedAt: update.ObservedAt.UTC().Truncate(time.Microsecond), RecordedAt: now.Truncate(time.Microsecond),
		SourceReference: update.SourceReference, EnrollmentSHA256: hex.EncodeToString(digest),
		ActorIssuer: issuer, ActorSubject: subject, Inventory: update.Inventory,
	}
	if err := insertInventoryRevision(ctx, tx, record, digest); err != nil {
		return contracts.InventoryRecordV1{}, err
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.InventoryRecordV1{}, err
	}
	return record, nil
}

// AssignDeviceGroup appends one group-move revision per device whose group
// changes, all in one transaction. The revision copies the latest hardware and
// its observation time, so endpoint reports keep updating it. Every device must
// be enrolled and active.
func (s *PostgresRepository) AssignDeviceGroup(ctx context.Context, request contracts.DeviceGroupAssignmentV1, issuer, subject string) (contracts.DeviceGroupAssignmentResultV1, error) {
	result := contracts.DeviceGroupAssignmentResultV1{SchemaVersion: contracts.DeviceGroupAssignmentV1Version, GroupID: request.GroupID}
	if request.Validate() != nil || issuer == "" || subject == "" {
		return result, ErrInventoryInvalid
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	// Lock in one order so concurrent assignments cannot deadlock.
	devices := slices.Sorted(slices.Values(request.DeviceIDs))
	for _, device := range devices {
		var digest []byte
		var enrolledAt time.Time
		var revokedAt *time.Time
		err := tx.QueryRowContext(ctx, `SELECT request_sha256, enrolled_at, revoked_at FROM device_enrollments
			WHERE deployment_id=$1 AND device_id=$2 FOR UPDATE`, s.deploymentID, device).Scan(&digest, &enrolledAt, &revokedAt)
		if err != nil {
			return result, repositoryReadError(err)
		}
		if revokedAt != nil {
			return result, ErrInventoryRevoked
		}
		latest, err := optionalInventoryRecord(tx.QueryRowContext(ctx, `SELECT `+inventoryRecordColumns+`
			FROM inventory_revisions WHERE deployment_id=$1 AND device_id=$2
			ORDER BY revision DESC LIMIT 1`, s.deploymentID, device))
		if err != nil {
			return result, err
		}
		// Read the clock under the device lock, after any report committed
		// before it. A first revision observes no hardware either, so it dates
		// from enrollment and never makes an earlier report look stale.
		now := s.now().UTC().Truncate(time.Microsecond)
		enrolled := enrolledAt.UTC().Truncate(time.Microsecond)
		if enrolled.After(now) {
			enrolled = now
		}
		record := contracts.InventoryRecordV1{
			SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: s.deploymentID, DeviceID: device,
			Revision: 1, ObservedAt: enrolled, RecordedAt: now,
			SourceReference: contracts.GroupAssignmentConsoleSource,
			ActorIssuer:     issuer, ActorSubject: subject, Inventory: contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		}
		if latest != nil {
			if latest.Inventory.GroupID == request.GroupID {
				result.Unchanged++
				continue
			}
			// A move observes no hardware, so it keeps the hardware's observation
			// time: an endpoint report collected before the move still applies.
			record.Revision, record.Inventory, record.ObservedAt = latest.Revision+1, latest.Inventory, latest.ObservedAt
		} else if request.GroupID == "" {
			result.Unchanged++
			continue
		}
		record.Inventory.GroupID = request.GroupID
		if err := insertInventoryRevision(ctx, tx, record, digest); err != nil {
			return result, err
		}
		result.Changed++
	}
	if err := repositoryCommit(tx); err != nil {
		return result, err
	}
	return result, nil
}

// insertInventoryRevision appends a validated record. The caller holds the
// device enrollment row and has checked the expected revision.
func insertInventoryRevision(ctx context.Context, tx *sql.Tx, record contracts.InventoryRecordV1, enrollmentDigest []byte) error {
	record.EnrollmentSHA256 = hex.EncodeToString(enrollmentDigest)
	if err := record.Validate(); err != nil {
		return ErrInventoryInvalid
	}
	encoded, err := json.Marshal(record.Inventory)
	if err != nil {
		return ErrInventoryInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO inventory_revisions
		(deployment_id, device_id, revision, schema_version, observed_at, recorded_at, source_reference,
		 enrollment_sha256, actor_issuer, actor_subject, inventory)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, record.DeploymentID, record.DeviceID, record.Revision,
		record.SchemaVersion, record.ObservedAt, record.RecordedAt, record.SourceReference, enrollmentDigest,
		record.ActorIssuer, record.ActorSubject, string(encoded))
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// Inventory returns the latest revision when revision is zero, or an exact
// historical revision. It never returns candidate or fixture device metadata.
func (s *PostgresRepository) Inventory(ctx context.Context, deviceID string, revision uint64) (contracts.InventoryRecordV1, error) {
	if !repositoryIDPattern.MatchString(deviceID) || revision > contracts.MaxInventoryRevisionV1 {
		return contracts.InventoryRecordV1{}, ErrInventoryInvalid
	}
	return scanInventoryRecord(s.db.QueryRowContext(ctx, `SELECT `+inventoryRecordColumns+`
		FROM inventory_revisions WHERE deployment_id=$1 AND device_id=$2 AND ($3=0 OR revision=$3)
		ORDER BY revision DESC LIMIT 1`, s.deploymentID, deviceID, revision))
}

// LatestInventories returns the latest durable inventory revision for each
// requested device ID in one query. Devices without a recorded revision are
// omitted from the map. A stored record that fails to decode or validate is
// reported in webconsole.InventoryLookupErrors beside the readable records.
func (s *PostgresRepository) LatestInventories(ctx context.Context, deviceIDs []string) (map[string]contracts.InventoryRecordV1, error) {
	out := make(map[string]contracts.InventoryRecordV1, len(deviceIDs))
	if len(deviceIDs) == 0 {
		return out, nil
	}
	for _, id := range deviceIDs {
		if !repositoryIDPattern.MatchString(id) {
			return nil, ErrInventoryInvalid
		}
	}
	// Order both columns DESC so PostgreSQL scans inventory_revisions_pkey
	// (deployment_id, device_id, revision) backwards without an extra sort.
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ON (device_id) `+inventoryRecordColumns+`
		FROM inventory_revisions
		WHERE deployment_id=$1 AND device_id = ANY($2)
		ORDER BY device_id DESC, revision DESC`, s.deploymentID, deviceIDs)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	unreadable := webconsole.InventoryLookupErrors{}
	for rows.Next() {
		record, err := scanInventoryRecord(rows)
		if err != nil && record.DeviceID == "" {
			return nil, err
		}
		if err != nil {
			unreadable[record.DeviceID] = err
			continue
		}
		out[record.DeviceID] = record
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	if len(unreadable) > 0 {
		return out, unreadable
	}
	return out, nil
}

const inventoryRecordColumns = `schema_version, deployment_id, device_id, revision,
	observed_at, recorded_at, source_reference, enrollment_sha256, actor_issuer, actor_subject, inventory`

type inventoryRecordScanner interface{ Scan(...any) error }

// scanInventoryRecord decodes and validates one row of inventoryRecordColumns.
// After a decode or validation error the record still carries its DeviceID.
func scanInventoryRecord(row inventoryRecordScanner) (contracts.InventoryRecordV1, error) {
	var record contracts.InventoryRecordV1
	var digest, encoded []byte
	err := row.Scan(&record.SchemaVersion, &record.DeploymentID, &record.DeviceID, &record.Revision, &record.ObservedAt,
		&record.RecordedAt, &record.SourceReference, &digest, &record.ActorIssuer, &record.ActorSubject, &encoded)
	if err != nil {
		return contracts.InventoryRecordV1{}, repositoryReadError(err)
	}
	record.EnrollmentSHA256 = hex.EncodeToString(digest)
	record.ObservedAt = record.ObservedAt.UTC()
	record.RecordedAt = record.RecordedAt.UTC()
	if err := json.Unmarshal(encoded, &record.Inventory); err != nil {
		return contracts.InventoryRecordV1{DeviceID: record.DeviceID}, repositoryUnavailable(err)
	}
	if err := record.Validate(); err != nil {
		return contracts.InventoryRecordV1{DeviceID: record.DeviceID}, repositoryUnavailable(err)
	}
	return record, nil
}

// optionalInventoryRecord is scanInventoryRecord with nil for no row.
func optionalInventoryRecord(row *sql.Row) (*contracts.InventoryRecordV1, error) {
	record, err := scanInventoryRecord(row)
	if errors.Is(err, ErrRepositoryNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}
