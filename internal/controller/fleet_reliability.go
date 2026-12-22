package controller

import (
	"bytes"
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

var (
	ErrFleetReliabilityPending = errors.New("fleet reliability rollups are pending for the requested window")
	// ErrFleetReliabilityTooLarge rejects a report whose windows would expand
	// to more enrolled device-days than one aggregation holds in memory.
	ErrFleetReliabilityTooLarge = errors.New("fleet reliability request exceeds the device-day limit")
)

const (
	fleetReliabilityBatchSize = 32
	// A device-day whose rebuild fails stays dirty, so its windows stay
	// pending, and is retried after this delay instead of blocking other work.
	fleetReliabilityRetryDelay = 15 * time.Minute
)

// fleetReliabilityMaxDeviceDays bounds the device-days one report reads,
// summed over the current and baseline windows. Tests lower it.
var fleetReliabilityMaxDeviceDays int64 = 1_000_000

// AdvanceFleetReliability commits up to maxBatches of closed UTC day work.
// Each batch commits one repair day and one backfill step in separate
// transactions, so a stream of repairs cannot hold the watermark back. The
// watermark, device cursor, repair queue and findings of a step commit together.
// Call again after a restart or when more work arrives.
func (s *PostgresRepository) AdvanceFleetReliability(ctx context.Context, maxBatches int) (bool, error) {
	if maxBatches < 1 {
		return false, fmt.Errorf("fleet reliability batch count must be positive")
	}
	through := reliabilityUTCDate(s.now())
	for range maxBatches {
		repaired, err := s.advanceFleetReliabilityStep(ctx, through, s.reliabilityRepairs)
		if err != nil {
			return false, err
		}
		backfilled, err := s.advanceFleetReliabilityStep(ctx, through, s.reliabilityBackfill)
		if err != nil {
			return false, err
		}
		if !repaired && !backfilled {
			return false, nil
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

// reliabilityCursor is the first incomplete day and the last device rebuilt on it.
type reliabilityCursor struct {
	day        time.Time
	lastDevice string
}

// reliabilityStep selects one day of devices to rebuild under the locked
// progress row. It may move the cursor in the same transaction. worked reports
// progress even when no device is selected.
type reliabilityStep func(ctx context.Context, tx *sql.Tx, cursor reliabilityCursor, through time.Time) (day time.Time, devices []string, worked bool, err error)

func (s *PostgresRepository) advanceFleetReliabilityStep(ctx context.Context, through time.Time, step reliabilityStep) (bool, error) {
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
	var cursor reliabilityCursor
	if err := tx.QueryRowContext(ctx, `SELECT next_day, last_device_id
		FROM fleet_reliability_progress WHERE deployment_id=$1 FOR UPDATE`, s.deploymentID).Scan(&cursor.day, &cursor.lastDevice); err != nil {
		return false, repositoryUnavailable(err)
	}
	day, devices, worked, err := step(ctx, tx, cursor, through)
	if err != nil {
		return false, err
	}
	if !worked {
		return false, repositoryCommit(tx)
	}
	for _, device := range devices {
		// Delete before reading. A concurrent source transaction either commits
		// before this delete or leaves its queue entry for the next pass.
		if _, err := tx.ExecContext(ctx, `DELETE FROM fleet_reliability_dirty_days
			WHERE deployment_id=$1 AND day=$2::date AND device_id=$3`, s.deploymentID, day.Format(time.DateOnly), device); err != nil {
			return false, repositoryUnavailable(err)
		}
		if err := s.rebuildReliabilityDay(ctx, tx, day, device); err != nil {
			if ctx.Err() != nil {
				return false, err
			}
			tx.Rollback()
			return true, s.deferReliabilityDay(ctx, day, device, err)
		}
	}
	return true, repositoryCommit(tx)
}

// deferReliabilityDay keeps a device-day whose rebuild failed dirty and
// retryable, and lets the worker continue with other keys. A transient
// storage error is deferred too; it only delays that key.
func (s *PostgresRepository) deferReliabilityDay(ctx context.Context, day time.Time, device string, cause error) error {
	slog.Warn("fleet reliability device-day rebuild failed; retry deferred",
		"day", day.Format(time.DateOnly), "retry_in", fleetReliabilityRetryDelay, "error", cause)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO fleet_reliability_dirty_days (deployment_id, day, device_id, retry_after)
		VALUES ($1, $2::date, $3, $4)
		ON CONFLICT (deployment_id, day, device_id) DO UPDATE SET retry_after=EXCLUDED.retry_after`,
		s.deploymentID, day.Format(time.DateOnly), device, s.now().Add(fleetReliabilityRetryDelay)); err != nil {
		return repositoryUnavailable(errors.Join(cause, err))
	}
	return nil
}

// reliabilityRepairs selects queued keys behind the cursor, oldest first, and
// repairs only that key's day so queue locks never span the trailing fault window.
func (s *PostgresRepository) reliabilityRepairs(ctx context.Context, tx *sql.Tx, cursor reliabilityCursor, through time.Time) (time.Time, []string, bool, error) {
	rows, err := tx.QueryContext(ctx, `WITH ready AS (
			SELECT day, device_id, queued_at FROM fleet_reliability_dirty_days
			WHERE deployment_id=$1 AND (day, device_id) <= ($2::date, $3::text) AND day < $4::date
			  AND (retry_after IS NULL OR retry_after <= $6)
		)
		SELECT r.day, r.device_id FROM ready r
		WHERE r.day = (SELECT day FROM ready ORDER BY queued_at, day, device_id LIMIT 1)
		ORDER BY r.queued_at, r.device_id LIMIT $5`,
		s.deploymentID, cursor.day.Format(time.DateOnly), cursor.lastDevice, through.Format(time.DateOnly),
		fleetReliabilityBatchSize, s.now())
	if err != nil {
		return time.Time{}, nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()
	var day time.Time
	var devices []string
	for rows.Next() {
		var device string
		if err := rows.Scan(&day, &device); err != nil {
			return time.Time{}, nil, false, repositoryUnavailable(err)
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, nil, false, repositoryUnavailable(err)
	}
	return day, devices, len(devices) != 0, nil
}

// reliabilityBackfill selects the next devices with sources on the cursor day
// and moves the cursor past them. A device with a deferred key on that day is
// skipped; the key keeps the day pending and is repaired once its retry is due.
func (s *PostgresRepository) reliabilityBackfill(ctx context.Context, tx *sql.Tx, cursor reliabilityCursor, through time.Time) (time.Time, []string, bool, error) {
	day := cursor.day
	if !day.Before(through) {
		return time.Time{}, nil, false, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT device_id FROM (
		SELECT device_id FROM device_evidence WHERE deployment_id=$1 AND collected_at >= $2 AND collected_at < $3 AND device_id > $4
		UNION
		SELECT device_id FROM device_predictions WHERE deployment_id=$1 AND as_of >= $2 AND as_of < $3 AND device_id > $4
		UNION
		SELECT device_id FROM diagnostic_results WHERE deployment_id=$1 AND finished_at >= $2 AND finished_at < $3 AND device_id > $4
		UNION
		SELECT device_id FROM fleet_reliability_dirty_days WHERE deployment_id=$1 AND day=$5::date AND device_id > $4
	) AS devices
	WHERE NOT EXISTS (SELECT 1 FROM fleet_reliability_dirty_days d
		WHERE d.deployment_id=$1 AND d.day=$5::date AND d.device_id=devices.device_id AND d.retry_after > $7)
	ORDER BY device_id LIMIT $6`, s.deploymentID, day, day.AddDate(0, 0, 1), cursor.lastDevice, day.Format(time.DateOnly),
		fleetReliabilityBatchSize, s.now())
	if err != nil {
		return time.Time{}, nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()
	var devices []string
	for rows.Next() {
		var device string
		if err := rows.Scan(&device); err != nil {
			return time.Time{}, nil, false, repositoryUnavailable(err)
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, nil, false, repositoryUnavailable(err)
	}
	next := reliabilityCursor{day: day.AddDate(0, 0, 1)}
	if len(devices) == fleetReliabilityBatchSize {
		next = reliabilityCursor{day: day, lastDevice: devices[len(devices)-1]}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fleet_reliability_progress SET next_day=$2, last_device_id=$3
		WHERE deployment_id=$1`, s.deploymentID, next.day.Format(time.DateOnly), next.lastDevice); err != nil {
		return time.Time{}, nil, false, repositoryUnavailable(err)
	}
	return day, devices, true, nil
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
	days, err := s.reliabilityDays(ctx, tx, request)
	if err != nil {
		return nil, err
	}
	return days, repositoryCommit(tx)
}

func (s *PostgresRepository) reliabilityDays(ctx context.Context, tx *sql.Tx, request contracts.FleetReliabilityRequestV1) ([]lifecycle.ReliabilityDay, error) {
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
	// Count before reading so one long window on a large fleet is rejected
	// before any row is decoded. Both reads use this snapshot.
	var deviceDays int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) `+fleetReliabilityDeviceDays, args...).Scan(&deviceDays); err != nil {
		return nil, repositoryUnavailable(err)
	}
	if deviceDays > fleetReliabilityMaxDeviceDays {
		return nil, ErrFleetReliabilityTooLarge
	}
	// Inventory and enrollment are temporal dimensions, joined at read time
	// to sparse daily findings. A metadata assertion never rewrites findings.
	// The latest observation before UTC midnight supplies that day's snapshot.
	rows, err := tx.QueryContext(ctx, `SELECT e.device_id, days.day::date, inventory.inventory,
		COALESCE(r.telemetry_observed, false), r.device_findings, r.component_findings, r.wear_readings `+fleetReliabilityDeviceDays+`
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
	days := make([]lifecycle.ReliabilityDay, 0, deviceDays)
	// Consecutive days usually share one inventory revision. Decode it once.
	var lastInventory []byte
	var decoded *contracts.InventoryV2
	for rows.Next() {
		day := lifecycle.ReliabilityDay{DeploymentID: s.deploymentID}
		var inventory, findings, components, wear []byte
		if err := rows.Scan(&day.DeviceID, &day.Day, &inventory, &day.TelemetryObserved, &findings, &components, &wear); err != nil {
			return nil, repositoryUnavailable(err)
		}
		if inventory != nil {
			if !bytes.Equal(inventory, lastInventory) {
				decoded = nil
				if err := json.Unmarshal(inventory, &decoded); err != nil {
					return nil, repositoryUnavailable(fmt.Errorf("decode fleet reliability inventory: %w", err))
				}
				lastInventory = inventory
			}
			day.Inventory = decoded
		}
		if findings != nil {
			if err := json.Unmarshal(findings, &day.DeviceEvidence); err != nil {
				return nil, repositoryUnavailable(fmt.Errorf("decode fleet reliability findings: %w", err))
			}
			if err := attachReliabilityComponents(&day, components); err != nil {
				return nil, err
			}
			if err := json.Unmarshal(wear, &day.Wear); err != nil {
				return nil, repositoryUnavailable(fmt.Errorf("decode fleet reliability wear readings: %w", err))
			}
		}
		days = append(days, day)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return days, nil
}

// fleetReliabilityDeviceDays expands each enrollment to its device-days in
// the current ($2..$3) and baseline ($4..$5) windows.
const fleetReliabilityDeviceDays = `FROM (VALUES ($2::date, $3::date), ($4::date, $5::date)) AS w (from_day, to_day)
	JOIN device_enrollments e ON e.deployment_id=$1
		AND e.enrolled_at < (w.to_day::timestamp AT TIME ZONE 'UTC')
		AND (e.revoked_at IS NULL OR e.revoked_at > (w.from_day::timestamp AT TIME ZONE 'UTC'))
	CROSS JOIN LATERAL generate_series(
		GREATEST(w.from_day, (e.enrolled_at AT TIME ZONE 'UTC')::date)::timestamp,
		LEAST(w.to_day - 1, ((e.revoked_at - INTERVAL '1 microsecond') AT TIME ZONE 'UTC')::date)::timestamp,
		INTERVAL '1 day') AS days(day)`
