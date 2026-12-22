package controller

import (
	"context"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

func (s *PostgresRepository) SetManualPrice(ctx context.Context, id, market string, amount int64, note, issuer, subject string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO manual_component_prices
        (deployment_id, component_key, market, amount_minor, note, set_by_issuer, set_by_subject, set_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (deployment_id, market, component_key) DO UPDATE SET
            amount_minor=EXCLUDED.amount_minor, note=EXCLUDED.note, set_by_issuer=EXCLUDED.set_by_issuer,
            set_by_subject=EXCLUDED.set_by_subject, set_at=EXCLUDED.set_at`, s.deploymentID, id, market, amount, note, issuer, subject, s.now().UTC())
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *PostgresRepository) RemoveManualPrice(ctx context.Context, id, market string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM manual_component_prices WHERE deployment_id=$1 AND component_key=$2 AND market=$3`, s.deploymentID, id, market)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *PostgresRepository) manualPrices(ctx context.Context, market string, ids []string) (map[string]*pricing.ManualPrice, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT component_key, amount_minor, note, set_at
        FROM manual_component_prices
        WHERE deployment_id=$1 AND market=$2 AND component_key=ANY($3)`, s.deploymentID, market, ids)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	out := make(map[string]*pricing.ManualPrice)
	for rows.Next() {
		var id string
		m := pricing.ManualPrice{Market: market}
		if err := rows.Scan(&id, &m.AmountMinor, &m.Note, &m.SetAt); err != nil {
			return nil, repositoryUnavailable(err)
		}
		out[id] = &m
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return out, nil
}

func (s *PostgresRepository) ComponentPrice(ctx context.Context, key contracts.ComponentKey, market string) (pricing.FleetPart, error) {
	p := pricing.FleetPart{Type: key.Type, Model: key.Model, PublicPart: pricing.PublicPart{Manufacturer: key.Manufacturer, PartNumber: key.PartNumber}}
	manual, err := s.manualPrices(ctx, market, []string{key.ID()})
	if err != nil {
		return p, err
	}
	p.Manual = manual[key.ID()]
	if pricing.Searchable(p.PublicPart) {
		result, found, err := s.PartPriceStore().LoadPartPrice(ctx, p.PublicPart, market)
		if err != nil {
			return p, err
		}
		if found {
			p.Result = &result
		}
	}
	return p, nil
}
