package controller

import (
	"context"
	"errors"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ConsoleInsights adapts the repository to the console hardware insights page.
func (s *PostgresRepository) ConsoleInsights() webconsole.InsightsConsole {
	return consoleInsights{repository: s}
}

type consoleInsights struct {
	repository *PostgresRepository
}

// HardwareCatalog lists maker, model, year and hardware class combinations from
// each device's latest inventory revision. Devices without a recorded maker are
// left out.
func (c consoleInsights) HardwareCatalog(ctx context.Context, limit int) ([]webconsole.HardwareCatalogEntry, error) {
	rows, err := c.repository.db.QueryContext(ctx, `WITH latest AS (
		SELECT DISTINCT ON (device_id) device_id, inventory FROM inventory_revisions
		WHERE deployment_id=$1 ORDER BY device_id, revision DESC)
	SELECT inventory->>'manufacturer', COALESCE(inventory->>'model', ''),
		COALESCE((inventory->>'manufacture_year')::integer, 0),
		COALESCE(inventory->>'hardware_class', ''), count(*), min(device_id)
	FROM latest WHERE inventory ? 'manufacturer'
	GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4 LIMIT $2`, c.repository.deploymentID, limit)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	catalog := []webconsole.HardwareCatalogEntry{}
	for rows.Next() {
		var entry webconsole.HardwareCatalogEntry
		if err := rows.Scan(&entry.Manufacturer, &entry.Model, &entry.ManufactureYear, &entry.HardwareClass, &entry.Devices, &entry.ExampleDeviceID); err != nil {
			return nil, repositoryUnavailable(err)
		}
		catalog = append(catalog, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return catalog, nil
}

func (c consoleInsights) FleetReliability(ctx context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error) {
	report, err := c.repository.AggregateFleetReliability(ctx, request)
	switch {
	case errors.Is(err, ErrFleetReliabilityPending):
		return report, webconsole.ErrInsightsPending
	case errors.Is(err, ErrFleetReliabilityTooLarge):
		return report, webconsole.ErrInsightsTooLarge
	}
	return report, err
}
