package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// ConditionWear returns each device's daily wear gauge readings from the
// fleet reliability rollup on or after the from date, keyed by device and
// gauge. The rollup covers closed UTC days only, so today is never included.
func (c consoleDevices) ConditionWear(ctx context.Context, deviceIDs []string, from time.Time) (map[string]map[string][]lifecycle.WearPoint, error) {
	out := make(map[string]map[string][]lifecycle.WearPoint)
	if len(deviceIDs) == 0 {
		return out, nil
	}
	for _, id := range deviceIDs {
		if !repositoryIDPattern.MatchString(id) {
			return nil, consoleDeviceError(ErrDeviceStateInvalid)
		}
	}
	rows, err := c.repository.db.QueryContext(ctx, `SELECT device_id, day, wear_readings FROM fleet_reliability_days
		WHERE deployment_id=$1 AND device_id = ANY($2) AND day >= $3::date AND wear_readings <> '{}'::jsonb
		ORDER BY device_id, day`, c.repository.deploymentID, deviceIDs, from.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, consoleDeviceError(repositoryUnavailable(err))
	}
	defer rows.Close()
	for rows.Next() {
		var device string
		var day time.Time
		var raw []byte
		if err := rows.Scan(&device, &day, &raw); err != nil {
			return nil, consoleDeviceError(repositoryUnavailable(err))
		}
		var readings map[string]float64
		if err := json.Unmarshal(raw, &readings); err != nil {
			return nil, consoleDeviceError(repositoryUnavailable(fmt.Errorf("decode wear readings: %w", err)))
		}
		for gauge, value := range readings {
			if !contracts.ValidReliabilityWearReading(gauge, value) {
				continue
			}
			if out[device] == nil {
				out[device] = make(map[string][]lifecycle.WearPoint)
			}
			out[device][gauge] = append(out[device][gauge], lifecycle.WearPoint{Day: day.UTC(), Value: value})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, consoleDeviceError(repositoryUnavailable(err))
	}
	return out, nil
}
