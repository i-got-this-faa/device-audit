package controller

import (
	"context"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// ConditionWear reads only this deployment's requested devices from the from
// date, skips days queued for a rebuild, keeps known gauges, and orders each
// gauge's readings by day.
func TestConditionWearReadsDailyGauges(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	insert := func(deployment, day, device, wear string) {
		t.Helper()
		if _, err := b.db.ExecContext(ctx, `INSERT INTO fleet_reliability_days
			(deployment_id, day, device_id, telemetry_observed, device_findings, component_findings, wear_readings)
			VALUES ($1, $2::date, $3, true, '{}', '{}', $4::jsonb)`, deployment, day, device, wear); err != nil {
			t.Fatal(err)
		}
	}
	deployment := b.repo.deploymentID
	insert(deployment, "2026-11-02", "lab:a", `{"battery_health": 79, "storage_endurance_used": 12, "unknown_gauge": 5}`)
	insert(deployment, "2026-11-01", "lab:a", `{"battery_health": 80}`)
	insert(deployment, "2026-10-01", "lab:a", `{"battery_health": 90}`) // before from
	insert(deployment, "2026-11-01", "lab:b", `{}`)
	insert(deployment, "2026-11-01", "lab:c", `{"battery_health": 50}`) // not requested
	insert(deployment, "2026-11-03", "lab:a", `{"battery_health": 99}`) // queued for a rebuild
	if _, err := b.db.ExecContext(ctx, `INSERT INTO fleet_reliability_dirty_days (deployment_id, day, device_id)
		VALUES ($1, '2026-11-03', 'lab:a')`, deployment); err != nil {
		t.Fatal(err)
	}
	insert("deployment:other", "2026-11-01", "lab:a", `{"battery_health": 10}`)

	// The console reader the controller hands to the auth service must expose
	// the wear history, or the condition plan silently drops its projections.
	reader, ok := b.repo.ConsoleDevices().(interface {
		ConditionWear(context.Context, []string, time.Time) (map[string]map[string][]lifecycle.WearPoint, error)
	})
	if !ok {
		t.Fatal("console devices do not read wear history")
	}
	got, err := reader.ConditionWear(ctx, []string{"lab:a", "lab:b"}, time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	battery := got["lab:a"][c.ReliabilityGaugeBatteryHealth]
	if len(got) != 1 || len(got["lab:a"]) != 2 || len(battery) != 2 ||
		battery[0].Value != 80 || !battery[0].Day.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) || battery[1].Value != 79 ||
		len(got["lab:a"][c.ReliabilityGaugeStorageEndurance]) != 1 {
		t.Fatalf("wear = %+v", got)
	}
	if _, err := (consoleDevices{b.repo}).ConditionWear(ctx, []string{"bad id"}, time.Now()); err == nil {
		t.Fatal("an invalid device ID was read")
	}
}
