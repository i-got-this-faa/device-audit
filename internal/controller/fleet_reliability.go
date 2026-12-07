package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

var ErrFleetReliabilityPending = errors.New("fleet reliability rollups are pending for the requested window")

const fleetReliabilityBatchSize = 32

// AdvanceFleetReliability commits up to maxBatches of closed UTC day work.
// The deployment's watermark, device cursor, repair queue and findings advance
// in the same transaction. Call again after a restart or when more work arrives.
func (s *PostgresRepository) AdvanceFleetReliability(ctx context.Context, maxBatches int) (bool, error) {
	if maxBatches < 1 {
		return false, fmt.Errorf("fleet reliability batch count must be positive")
	}
	through := reliabilityUTCDate(s.now())
	for range maxBatches {
		worked, err := s.advanceFleetReliabilityBatch(ctx, through)
		if err != nil || !worked {
			return false, err
		}
	}
	return true, nil
}

// RunFleetReliability refreshes history for the configured deployment.
func (s *PostgresRepository) RunFleetReliability(ctx context.Context) {
	for ctx.Err() == nil {
		batchCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		more, err := s.AdvanceFleetReliability(batchCtx, 16)
		cancel()
		delay := time.Minute
		if err != nil && ctx.Err() == nil {
			slog.Warn("fleet reliability rollup batch failed", "error", err)
		} else if more {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func reliabilityUTCDate(t time.Time) time.Time {
	return t.UTC().Truncate(24 * time.Hour)
}

func (s *PostgresRepository) advanceFleetReliabilityBatch(ctx context.Context, through time.Time) (bool, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_reliability_progress (deployment_id, next_day)
		SELECT $1, LEAST($2::date, (
			SELECT (min(enrolled_at) AT TIME ZONE 'UTC')::date FROM device_enrollments WHERE deployment_id=$1
		))
		WHERE NOT EXISTS (SELECT 1 FROM fleet_reliability_progress WHERE deployment_id=$1)
		ON CONFLICT (deployment_id) DO NOTHING`, s.deploymentID, through.Format(time.DateOnly)); err != nil {
		return false, repositoryUnavailable(err)
	}
	var day time.Time
	var lastDevice string
	if err := tx.QueryRowContext(ctx, `SELECT next_day, last_device_id
		FROM fleet_reliability_progress WHERE deployment_id=$1 FOR UPDATE`, s.deploymentID).Scan(&day, &lastDevice); err != nil {
		return false, repositoryUnavailable(err)
	}

	// Work behind the cursor first. Repair only one day in a transaction so
	// queue locks never span the trailing fault window.
	repairDay, devices, err := s.reliabilityRepairs(ctx, tx, day, lastDevice, through)
	if err != nil {
		return false, err
	}
	if len(devices) != 0 {
		return true, s.rebuildReliabilityDays(ctx, tx, repairDay, devices)
	}
	if !day.Before(through) {
		return false, repositoryCommit(tx)
	}

	devices, err = s.reliabilityBackfillDevices(ctx, tx, day, lastDevice)
	if err != nil {
		return false, err
	}
	batchDay := day
	if len(devices) < fleetReliabilityBatchSize {
		day, lastDevice = day.AddDate(0, 0, 1), ""
	} else {
		lastDevice = devices[len(devices)-1]
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fleet_reliability_progress SET next_day=$2, last_device_id=$3
		WHERE deployment_id=$1`, s.deploymentID, day.Format(time.DateOnly), lastDevice); err != nil {
		return false, repositoryUnavailable(err)
	}
	return true, s.rebuildReliabilityDays(ctx, tx, batchDay, devices)
}

func (s *PostgresRepository) reliabilityRepairs(ctx context.Context, tx *sql.Tx, day time.Time, lastDevice string, through time.Time) (time.Time, []string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT day, device_id FROM fleet_reliability_dirty_days
		WHERE deployment_id=$1 AND (day, device_id) <= ($2::date, $3::text)
		  AND day < $4::date
		ORDER BY day, device_id LIMIT $5`, s.deploymentID, day.Format(time.DateOnly), lastDevice, through.Format(time.DateOnly), fleetReliabilityBatchSize)
	if err != nil {
		return time.Time{}, nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var repairDay time.Time
	var devices []string
	for rows.Next() {
		var queuedDay time.Time
		var device string
		if err := rows.Scan(&queuedDay, &device); err != nil {
			return time.Time{}, nil, repositoryUnavailable(err)
		}
		if len(devices) != 0 && !queuedDay.Equal(repairDay) {
			break
		}
		repairDay = queuedDay
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, nil, repositoryUnavailable(err)
	}
	return repairDay, devices, nil
}

func (s *PostgresRepository) reliabilityBackfillDevices(ctx context.Context, tx *sql.Tx, day time.Time, lastDevice string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT device_id FROM (
		SELECT device_id FROM device_evidence WHERE deployment_id=$1 AND collected_at >= $2 AND collected_at < $3 AND device_id > $4
		UNION
		SELECT device_id FROM device_predictions WHERE deployment_id=$1 AND as_of >= $2 AND as_of < $3 AND device_id > $4
		UNION
		SELECT device_id FROM diagnostic_results WHERE deployment_id=$1 AND finished_at >= $2 AND finished_at < $3 AND device_id > $4
		UNION
		SELECT device_id FROM fleet_reliability_dirty_days WHERE deployment_id=$1 AND day=$5::date AND device_id > $4
	) AS devices ORDER BY device_id LIMIT $6`, s.deploymentID, day, day.AddDate(0, 0, 1), lastDevice, day.Format(time.DateOnly), fleetReliabilityBatchSize)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var devices []string
	for rows.Next() {
		var device string
		if err := rows.Scan(&device); err != nil {
			return nil, repositoryUnavailable(err)
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return devices, nil
}

func (s *PostgresRepository) rebuildReliabilityDays(ctx context.Context, tx *sql.Tx, day time.Time, devices []string) error {
	for _, device := range devices {
		// Delete before reading. A concurrent source transaction either commits
		// before this delete or leaves its queue entry for the next pass.
		if _, err := tx.ExecContext(ctx, `DELETE FROM fleet_reliability_dirty_days
			WHERE deployment_id=$1 AND day=$2::date AND device_id=$3`, s.deploymentID, day.Format(time.DateOnly), device); err != nil {
			return repositoryUnavailable(err)
		}
		if err := s.rebuildReliabilityDay(ctx, tx, day, device); err != nil {
			return err
		}
	}
	return repositoryCommit(tx)
}

// AggregateFleetReliability uses daily findings and the enrollment and
// inventory dimensions in one database snapshot. An incomplete or dirty
// window returns an explicit error instead of reporting partial history.
func (s *PostgresRepository) AggregateFleetReliability(ctx context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error) {
	if err := request.Validate(); err != nil {
		return contracts.FleetReliabilityV1{}, err
	}
	days, err := s.readFleetReliabilityDays(ctx, request)
	if err != nil {
		return contracts.FleetReliabilityV1{}, err
	}
	return lifecycle.AggregateFleetReliability(s.deploymentID, request, days)
}

func (s *PostgresRepository) readFleetReliabilityDays(ctx context.Context, request contracts.FleetReliabilityRequestV1) ([]lifecycle.ReliabilityDay, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	current := request.ReliabilityWindowV1
	baseline := contracts.ReliabilityWindowV1{Start: current.Start, End: current.Start}
	if request.BaselineWindow != nil {
		baseline = *request.BaselineWindow
	}
	args := []any{s.deploymentID, current.Start.UTC().Format(time.DateOnly), current.End.UTC().Format(time.DateOnly),
		baseline.Start.UTC().Format(time.DateOnly), baseline.End.UTC().Format(time.DateOnly)}
	var ready bool
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM fleet_reliability_progress WHERE deployment_id=$1 AND next_day >= $3::date)
		AND NOT EXISTS (SELECT 1 FROM fleet_reliability_dirty_days WHERE deployment_id=$1
		    AND (day >= $2::date AND day < $3::date OR day >= $4::date AND day < $5::date))`, args...).Scan(&ready); err != nil {
		return nil, repositoryUnavailable(err)
	}
	if !ready {
		return nil, ErrFleetReliabilityPending
	}
	// Inventory and enrollment are temporal dimensions, joined at read time
	// to sparse daily findings. A metadata assertion never rewrites findings.
	// The latest observation before UTC midnight supplies that day's snapshot.
	rows, err := tx.QueryContext(ctx, `WITH windows (from_day, to_day) AS (
		VALUES ($2::date, $3::date), ($4::date, $5::date)
	)
	SELECT e.device_id, days.day::date, inventory.inventory, COALESCE(r.telemetry_observed, false),
	       r.device_findings, r.component_findings
	FROM windows w
	JOIN device_enrollments e ON e.deployment_id=$1
		AND e.enrolled_at < (w.to_day::timestamp AT TIME ZONE 'UTC')
		AND (e.revoked_at IS NULL OR e.revoked_at > (w.from_day::timestamp AT TIME ZONE 'UTC'))
	CROSS JOIN LATERAL generate_series(
		GREATEST(w.from_day, (e.enrolled_at AT TIME ZONE 'UTC')::date)::timestamp,
		LEAST(w.to_day - 1, ((e.revoked_at - INTERVAL '1 microsecond') AT TIME ZONE 'UTC')::date)::timestamp,
		INTERVAL '1 day') AS days(day)
	LEFT JOIN LATERAL (
		SELECT i.inventory FROM inventory_revisions i
		WHERE i.deployment_id=e.deployment_id AND i.device_id=e.device_id
		  AND i.observed_at < ((days.day + INTERVAL '1 day') AT TIME ZONE 'UTC')
		  AND i.observed_at < COALESCE(e.revoked_at, 'infinity'::timestamptz)
		ORDER BY i.observed_at DESC, i.revision DESC LIMIT 1
	) inventory ON true
	LEFT JOIN fleet_reliability_days r ON r.deployment_id=e.deployment_id AND r.device_id=e.device_id AND r.day=days.day::date`, args...)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var days []lifecycle.ReliabilityDay
	for rows.Next() {
		day := lifecycle.ReliabilityDay{DeploymentID: s.deploymentID}
		var inventory, findings, components []byte
		if err := rows.Scan(&day.DeviceID, &day.Day, &inventory, &day.TelemetryObserved, &findings, &components); err != nil {
			return nil, repositoryUnavailable(err)
		}
		if inventory != nil {
			if err := json.Unmarshal(inventory, &day.Inventory); err != nil {
				return nil, repositoryUnavailable(fmt.Errorf("decode fleet reliability inventory: %w", err))
			}
		}
		if findings != nil {
			if err := json.Unmarshal(findings, &day.DeviceEvidence); err != nil {
				return nil, repositoryUnavailable(fmt.Errorf("decode fleet reliability findings: %w", err))
			}
			if err := attachReliabilityComponents(&day, components); err != nil {
				return nil, err
			}
		}
		days = append(days, day)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return days, repositoryCommit(tx)
}
