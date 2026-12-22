package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

func (s *PostgresRepository) ComponentLibrary(ctx context.Context, req contracts.FleetReliabilityRequestV1) (contracts.ComponentLibrary, error) {
	var report contracts.ComponentLibrary
	if err := req.Validate(); err != nil {
		return report, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT d.device_id, COALESCE(n.name,''), i.inventory
 FROM device_enrollments d
 LEFT JOIN device_names n USING (deployment_id,device_id)
 JOIN LATERAL (SELECT inventory FROM inventory_revisions
 WHERE deployment_id=d.deployment_id AND device_id=d.device_id
 ORDER BY revision DESC LIMIT 1) i ON true
 WHERE d.deployment_id=$1 AND d.revoked_at IS NULL`, s.deploymentID)
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer rows.Close()
	var inventory []lifecycle.LibraryInventory
	for rows.Next() {
		var d lifecycle.LibraryInventory
		var raw []byte
		if err := rows.Scan(&d.ID, &d.Name, &raw); err != nil {
			return report, repositoryUnavailable(err)
		}
		if err := json.Unmarshal(raw, &d.Inventory); err != nil {
			return report, repositoryUnavailable(err)
		}
		inventory = append(inventory, d)
	}
	if err := rows.Err(); err != nil {
		return report, repositoryUnavailable(err)
	}
	days, err := s.reliabilityDays(ctx, tx, req)
	report.Pending = errors.Is(err, ErrFleetReliabilityPending)
	if err != nil && !report.Pending {
		return report, err
	}
	if err := repositoryCommit(tx); err != nil {
		return report, err
	}
	report.Current = req.ReliabilityWindowV1
	if req.BaselineWindow != nil {
		report.Previous = *req.BaselineWindow
	}
	report.Entries, err = lifecycle.ComponentLibrary(s.deploymentID, req, inventory, days)
	return report, err
}
