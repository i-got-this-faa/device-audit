package controller

import (
	"context"
	"database/sql"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SavedLifecycleCosts returns the saved currency and repair, upgrade and
// replacement costs of each listed device that has lifecycle inputs. Devices
// without saved inputs are absent.
func (a *LifecycleConsoleAdapter) SavedLifecycleCosts(ctx context.Context, deviceIDs []string) (map[string]contracts.CostAgeInputsV2, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return nil, webconsole.ErrLifecycleStoreUnavailable
	}
	out := make(map[string]contracts.CostAgeInputsV2, len(deviceIDs))
	if len(deviceIDs) == 0 {
		return out, nil
	}
	for _, id := range deviceIDs {
		if !lifecycleOpaqueIDPattern.MatchString(id) {
			return nil, webconsole.ErrLifecycleValidation
		}
	}
	rows, err := a.repo.db.QueryContext(ctx, `SELECT device_id, currency, repair_cost, upgrade_cost, replacement_cost
		FROM device_lifecycle_inputs WHERE deployment_id = $1 AND device_id = ANY($2)`, a.repo.deploymentID, deviceIDs)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var currency sql.NullString
		var in contracts.CostAgeInputsV2
		if err := rows.Scan(&id, &currency, &in.RepairCostMajor, &in.UpgradeCostMajor, &in.ReplacementCostMajor); err != nil {
			return nil, repositoryReadError(err)
		}
		in.Currency = currency.String
		out[id] = in
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}
