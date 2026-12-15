package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func compareComponentID(a, b contracts.ComponentV2) int { return strings.Compare(a.ID, b.ID) }

// The enrollment row serializes these reads with both admin edits and ingest.
// Compare with the device's last assertion, but inherit the latest metadata.
func (s *PostgresRepository) recordEndpointInventory(ctx context.Context, tx *sql.Tx, t contracts.TelemetryV2, received time.Time, enrollment []byte, digest string) error {
	components := t.Inventory.Components
	if t.Source != "endpoint" || len(components) == 0 || !slices.Contains(contracts.ControllerCapabilities(), contracts.CapabilityComponentPartNumber) {
		return nil
	}
	slices.SortFunc(components, compareComponentID)
	// Telemetry permits repeated IDs, but inventory requires unambiguous identities.
	for i := 1; i < len(components); i++ {
		if components[i].ID == components[i-1].ID {
			return nil
		}
	}
	var prior []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(corrected_endpoint_components,
		(SELECT inventory->'components' FROM inventory_revisions
		 WHERE deployment_id=$1 AND device_id=$2 AND actor_issuer=$3 ORDER BY revision DESC LIMIT 1))
		FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, t.DeviceID, contracts.EndpointInventoryActorIssuer).Scan(&prior)
	if err != nil {
		return repositoryUnavailable(err)
	}
	if prior != nil {
		var previous []contracts.ComponentV2
		if err := json.Unmarshal(prior, &previous); err != nil {
			return repositoryUnavailable(err)
		}
		slices.SortFunc(previous, compareComponentID)
		if slices.Equal(previous, components) {
			return nil
		}
	}
	var revision uint64
	var raw []byte
	var inventory contracts.InventoryV2
	var recorded time.Time
	var issuer string
	err = tx.QueryRowContext(ctx, `SELECT revision,inventory,recorded_at,actor_issuer FROM inventory_revisions
		WHERE deployment_id=$1 AND device_id=$2 ORDER BY revision DESC LIMIT 1`, s.deploymentID, t.DeviceID).Scan(&revision, &raw, &recorded, &issuer)
	if err == nil {
		if err := json.Unmarshal(raw, &inventory); err != nil {
			return repositoryUnavailable(err)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return repositoryUnavailable(err)
	}
	// Do not let delayed backfill undo an administrator's newer correction.
	if issuer != contracts.EndpointInventoryActorIssuer && recorded.After(received) {
		raw, err := json.Marshal(components)
		if err != nil {
			return ErrInventoryInvalid
		}
		_, err = tx.ExecContext(ctx, `UPDATE device_enrollments SET corrected_endpoint_components=$3
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, t.DeviceID, string(raw))
		if err != nil {
			return repositoryUnavailable(err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET corrected_endpoint_components=NULL
		WHERE deployment_id=$1 AND device_id=$2 AND corrected_endpoint_components IS NOT NULL`, s.deploymentID, t.DeviceID); err != nil {
		return repositoryUnavailable(err)
	}
	inventory.Components = components
	observed := t.CollectedAt.UTC().Truncate(time.Microsecond)
	if observed.After(received) {
		observed = received
	}
	return insertInventoryRevision(ctx, tx, contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: s.deploymentID, DeviceID: t.DeviceID,
		Revision: revision + 1, ObservedAt: observed, RecordedAt: received,
		SourceReference: "evidence:" + digest, ActorIssuer: contracts.EndpointInventoryActorIssuer, ActorSubject: t.DeviceID, Inventory: inventory,
	}, enrollment)
}

// BackfillEndpointInventory drains the finite upgrade queue one enrollment at
// a time. A restart resumes at the first uncommitted device.
func (s *PostgresRepository) BackfillEndpointInventory(ctx context.Context) error {
	for {
		more, err := s.backfillInventoryDevice(ctx)
		if !more || err != nil {
			return err
		}
	}
}

func (s *PostgresRepository) backfillInventoryDevice(ctx context.Context) (bool, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var device string
	var enrollment []byte
	var through int64
	err = tx.QueryRowContext(ctx, `SELECT device_id,request_sha256,inventory_backfill_through FROM device_enrollments
		WHERE deployment_id=$1 AND inventory_backfill_through IS NOT NULL ORDER BY device_id LIMIT 1 FOR UPDATE`, s.deploymentID).Scan(&device, &enrollment, &through)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	// Bound fixture-only histories too. Keep the lock for at most one page.
	const pageSize = 16
	rows, err := tx.QueryContext(ctx, `SELECT sequence,payload_bytes,encode(request_sha256,'hex'),received_at FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND sequence <= $3 ORDER BY sequence DESC LIMIT $4`, s.deploymentID, device, through, pageSize)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	defer rows.Close()
	var next *int64
	for n := 1; rows.Next(); n++ {
		var raw []byte
		var digest string
		var received time.Time
		var seq int64
		if err := rows.Scan(&seq, &raw, &digest, &received); err != nil {
			return false, repositoryUnavailable(err)
		}
		var t contracts.TelemetryV2
		if err := json.Unmarshal(raw, &t); err != nil {
			return false, repositoryUnavailable(err)
		}
		if t.DeviceID != device {
			return false, ErrInventoryInvalid
		}
		if t.Source == "endpoint" {
			if err := rows.Close(); err != nil {
				return false, repositoryUnavailable(err)
			}
			if err := s.recordEndpointInventory(ctx, tx, t, received, enrollment, digest); err != nil {
				return false, err
			}
			break
		}
		if n == pageSize {
			before := seq - 1
			next = &before
		}
	}
	if err := rows.Err(); err != nil {
		return false, repositoryUnavailable(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET inventory_backfill_through=$3 WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, device, next); err != nil {
		return false, repositoryUnavailable(err)
	}
	return true, repositoryCommit(tx)
}
