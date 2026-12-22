package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

// MaxFleetParts bounds the fleet parts view; a fleet with more distinct
// part numbers shows the most common ones.
const MaxFleetParts = pricing.MaxFleetParts

// PartPriceStore keeps public part-price lookups in PostgreSQL.
func (s *PostgresRepository) PartPriceStore() pricing.Store { return partPriceStore{s} }

type partPriceStore struct{ repository *PostgresRepository }

func priceMaker(name string) string {
	if canonical := contracts.ComponentMaker(name); canonical != "" {
		return strings.ToUpper(canonical)
	}
	return strings.ToUpper(name)
}

func (p partPriceStore) LoadPartPrice(ctx context.Context, part pricing.PublicPart, market string) (pricing.SearchResult, bool, error) {
	var raw []byte
	err := p.repository.db.QueryRowContext(ctx, `
SELECT result FROM part_price_results
WHERE deployment_id = $1 AND part_number = $3 AND market = $4
    AND (manufacturer = $2 OR upper($5::jsonb ->> lower(manufacturer)) = $2)
ORDER BY checked_at DESC, manufacturer LIMIT 1`,
		p.repository.deploymentID, priceMaker(part.Manufacturer), strings.ToUpper(part.PartNumber), market, contracts.ComponentMakerAliases()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return pricing.SearchResult{}, false, nil
	}
	if err != nil {
		return pricing.SearchResult{}, false, repositoryUnavailable(err)
	}
	var result pricing.SearchResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return pricing.SearchResult{}, false, repositoryUnavailable(err)
	}
	return result, true, nil
}

func (p partPriceStore) SavePartPrice(ctx context.Context, part pricing.PublicPart, market string, result pricing.SearchResult) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = p.repository.db.ExecContext(ctx, `
INSERT INTO part_price_results (deployment_id, manufacturer, part_number, market, checked_at, result)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (deployment_id, manufacturer, part_number, market)
DO UPDATE SET checked_at = EXCLUDED.checked_at, result = EXCLUDED.result`,
		p.repository.deploymentID, priceMaker(part.Manufacturer), strings.ToUpper(part.PartNumber), market,
		result.CheckedAt.UTC(), raw)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// FleetParts groups current inventory by type, maker and part number or model.
// A repeated part contributes one device and multiple units. Model-only keys
// appear when manually priced. The view is limited to MaxFleetParts.
func (s *PostgresRepository) FleetParts(ctx context.Context, market string) (parts []pricing.FleetPart, truncated bool, err error) {
	return s.PartsForDevice(ctx, market, "")
}

// PartsForDevice reads the current inventory revision, including administrator corrections.
func (s *PostgresRepository) PartsForDevice(ctx context.Context, market, device string) (parts []pricing.FleetPart, truncated bool, err error) {
	rows, err := s.db.QueryContext(ctx, `
WITH latest AS (
	SELECT d.device_id, ir.inventory
	FROM device_enrollments d
	JOIN LATERAL (
		SELECT inventory FROM inventory_revisions
		WHERE deployment_id = d.deployment_id AND device_id = d.device_id
		ORDER BY revision DESC LIMIT 1
	) ir ON true
	WHERE d.deployment_id = $1 AND d.revoked_at IS NULL AND ($3 = '' OR d.device_id = $3)
), components AS (
    SELECT device_id, c, count(*) OVER () AS inventory_count
    FROM latest, jsonb_array_elements(CASE WHEN jsonb_typeof(inventory->'components') = 'array'
                                          THEN inventory->'components' ELSE '[]'::jsonb END) c
), parts AS (
	SELECT upper(coalesce($4::jsonb ->> lower(btrim(c->>'manufacturer')), btrim(c->>'manufacturer'))) AS manufacturer,
        upper(btrim(coalesce(c->>'part_number',''))) AS part_number,
        CASE WHEN coalesce(c->>'part_number','')='' THEN lower(btrim(coalesce(c->>'model',''))) ELSE '' END AS model,
        lower(coalesce(c->>'type', '')) AS type, count(DISTINCT device_id) AS devices,
        count(*) AS quantity, max(inventory_count) AS inventory_count
	FROM components
	WHERE coalesce(btrim(c->>'manufacturer'), '') <> '' AND coalesce(c->>'part_number', c->>'model', '') <> ''
	GROUP BY 1, 2, 3, 4
)
SELECT p.manufacturer, p.part_number, p.model, p.type, p.devices, p.quantity, p.inventory_count, r.result
FROM parts p
LEFT JOIN LATERAL (
    SELECT result FROM part_price_results
    WHERE deployment_id = $1 AND part_number = p.part_number AND market = $2
        AND (manufacturer = p.manufacturer OR upper($4::jsonb ->> lower(manufacturer)) = p.manufacturer)
    ORDER BY checked_at DESC, manufacturer LIMIT 1
) r ON true
ORDER BY p.devices DESC, p.manufacturer, p.part_number, p.model, p.type`, s.deploymentID, market, device, contracts.ComponentMakerAliases())
	if err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()
	parts = []pricing.FleetPart{}
	var ids []string
	searchable := 0
	for rows.Next() {
		var part pricing.FleetPart
		var raw []byte
		if err := rows.Scan(&part.Manufacturer, &part.PartNumber, &part.Model, &part.Type, &part.Devices, &part.Quantity, &part.InventoryCount, &raw); err != nil {
			return nil, false, repositoryUnavailable(err)
		}
		if raw != nil {
			var result pricing.SearchResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return nil, false, repositoryUnavailable(err)
			}
			part.Result = &result
		}
		key, valid := contracts.LibraryKey(contracts.ComponentV2{Type: part.Type, Manufacturer: part.Manufacturer, PartNumber: part.PartNumber, Model: part.Model})
		if pricing.Searchable(part.PublicPart) {
			searchable++
			if searchable > MaxFleetParts {
				truncated = true
				break
			}
		} else if !valid {
			continue
		}
		ids = append(ids, key.ID())
		parts = append(parts, part)
	}
	if err := rows.Err(); err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	rows.Close()
	manual, err := s.manualPrices(ctx, market, ids)
	if err != nil {
		return nil, false, err
	}
	visible := parts[:0]
	for i, part := range parts {
		part.Manual = manual[ids[i]]
		if part.Manual == nil && !pricing.Searchable(part.PublicPart) {
			continue
		}
		if len(visible) == MaxFleetParts {
			truncated = true
			break
		}
		visible = append(visible, part)
	}
	return visible, truncated, nil
}

// ReservePriceAttempt commits before the provider call. Concurrent replicas
// serialize on the deployment's UTC day row, including its first insert.
func (s *PostgresRepository) ReservePriceAttempt(ctx context.Context, limit int) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
INSERT INTO part_price_budget (deployment_id, utc_day, attempts) VALUES ($1, $2, 1)
ON CONFLICT (deployment_id, utc_day) DO UPDATE SET attempts = part_price_budget.attempts + 1
WHERE part_price_budget.attempts < $3`, s.deploymentID, s.now().UTC().Format(time.DateOnly), limit)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *PostgresRepository) PriceAttempts(ctx context.Context) (int, error) {
	var used int
	err := s.db.QueryRowContext(ctx, `SELECT attempts FROM part_price_budget WHERE deployment_id=$1 AND utc_day=$2`, s.deploymentID, s.now().UTC().Format(time.DateOnly)).Scan(&used)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, repositoryUnavailable(err)
	}
	return used, nil
}
