package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

func fleetReliabilityRequest(start, end time.Time) contracts.FleetReliabilityRequestV1 {
	return contracts.FleetReliabilityRequestV1{
		SchemaVersion:       contracts.FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: contracts.ReliabilityWindowV1{Start: start, End: end},
		GroupBy:             contracts.ReliabilityByManufacturerModelYear, MinCohortDevices: 1, MinObservedDeviceDays: 1,
	}
}

func writeReliabilityInventory(t *testing.T, repo *PostgresRepository, device string, observedAt time.Time, after uint64, maker string) {
	t.Helper()
	update := inventoryUpdate(device, observedAt)
	update.ExpectedRevision = after
	update.Inventory.Manufacturer, update.Inventory.Model, update.Inventory.ManufactureYear = maker, "synthetic model", 2024
	update.Inventory.Components = []contracts.ComponentV2{{ID: "storage:disk-0", Type: "storage", Model: "synthetic drive", Manufacturer: maker}}
	if _, err := repo.UpdateInventory(context.Background(), update, "test:issuer", "test:actor"); err != nil {
		t.Fatal(err)
	}
}

func finishReliabilityRollups(t *testing.T, repo *PostgresRepository) {
	t.Helper()
	if more, err := repo.AdvanceFleetReliability(context.Background(), 128); err != nil || more {
		t.Fatalf("advance fleet reliability: more=%v err=%v", more, err)
	}
}

func TestFleetReliabilityPointInTimeInventoryAndResume(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:synthetic-reliability"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	day := func(offset int) time.Time { return start.AddDate(0, 0, offset) }
	// The first day has no inventory. Each following revision is effective
	// only from its own UTC day, even when the same disk ID is reused.
	acceptTelemetrySample(t, b, device, keys, 2, start.Add(13*time.Hour), nil)
	b.clock.Advance(day(1).Sub(b.clock.Now()))
	writeReliabilityInventory(t, b.repo, device, day(1), 0, "synthetic old")
	worn := reliabilityTestCondition(110)
	acceptTelemetrySampleWithCondition(t, b, device, keys, 3, day(1).Add(time.Hour), nil, worn)
	acceptTelemetrySampleWithCondition(t, b, device, keys, 4, day(1).Add(2*time.Hour), nil, worn)
	b.clock.Advance(day(2).Sub(b.clock.Now()))
	writeReliabilityInventory(t, b.repo, device, day(2), 1, "synthetic new")
	acceptTelemetrySampleWithCondition(t, b, device, keys, 5, day(2).Add(time.Hour), nil, reliabilityTestCondition(10))
	b.clock.Advance(day(4).Sub(b.clock.Now()))
	request := fleetReliabilityRequest(start, day(4))
	if more, err := b.repo.AdvanceFleetReliability(ctx, 1); err != nil || !more {
		t.Fatalf("first batch: more=%v err=%v", more, err)
	}
	if _, err := b.repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("incomplete history returned %v", err)
	}

	reopened, err := database.Open(ctx, b.url)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	repo, err := NewPostgresRepository(ctx, reopened, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	finishReliabilityRollups(t, repo)
	report, err := repo.AggregateFleetReliability(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if report.Fleet.EnrolledDevices != 1 || report.Fleet.MissingMetadataDevices != 1 ||
		report.Fleet.AnyIssue.ObservedDeviceDays != 3 || report.Fleet.AnyIssue.IssueDeviceDays != 1 ||
		len(report.Cohorts) != 2 {
		t.Fatalf("unexpected fleet reliability: %+v", report)
	}
	newer, older := report.Cohorts[0], report.Cohorts[1]
	if newer.Key.Manufacturer != "synthetic new" || newer.Summary.AnyIssue.IssueDeviceDays != 0 ||
		older.Key.Manufacturer != "synthetic old" || older.Summary.AnyIssue.ObservedDeviceDays != 1 || older.Summary.AnyIssue.IssueDeviceDays != 1 {
		t.Fatalf("unexpected point-in-time attribution: %+v", report.Cohorts)
	}
	offsetRequest := request
	offset := time.FixedZone("synthetic offset", -5*60*60)
	offsetRequest.Start, offsetRequest.End = start.In(offset), day(4).In(offset)
	offsetReport, err := repo.AggregateFleetReliability(ctx, offsetRequest)
	if err != nil || !reflect.DeepEqual(report.Fleet, offsetReport.Fleet) {
		t.Fatalf("offset changed UTC window: %+v err=%v", offsetReport, err)
	}
	componentRequest := request
	componentRequest.GroupBy = contracts.ReliabilityByComponentMakerModel
	componentReport, err := repo.AggregateFleetReliability(ctx, componentRequest)
	if err != nil || len(componentReport.Cohorts) != 2 || componentReport.Cohorts[1].Summary.AnyIssue.IssueDeviceDays != 1 ||
		componentReport.Fleet.AnyIssue.ObservedDeviceDays != 2 || componentReport.Fleet.MissingMetadataDevices != 1 {
		t.Fatalf("component attribution: %+v err=%v", componentReport, err)
	}
	finishReliabilityRollups(t, repo)
	repeated, err := repo.AggregateFleetReliability(ctx, request)
	if err != nil || !reflect.DeepEqual(report, repeated) {
		t.Fatalf("idempotent retry changed report: %+v err=%v", repeated, err)
	}
	// Rebuilding every rolled device-day from unchanged sources rewrites
	// identical rows and an identical report.
	rolledRows := func() string {
		t.Helper()
		var rows string
		if err := b.db.QueryRow(`SELECT COALESCE(string_agg(concat_ws('|', day, device_id, telemetry_observed,
			device_findings::text, component_findings::text, wear_readings::text), E'\n' ORDER BY day, device_id), '')
			FROM fleet_reliability_days WHERE deployment_id=$1`, repo.deploymentID).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rolled := rolledRows()
	if _, err := b.db.Exec(`INSERT INTO fleet_reliability_dirty_days (deployment_id, day, device_id)
		SELECT deployment_id, day, device_id FROM fleet_reliability_days WHERE deployment_id=$1
		ON CONFLICT DO NOTHING`, repo.deploymentID); err != nil {
		t.Fatal(err)
	}
	finishReliabilityRollups(t, repo)
	rebuilt, err := repo.AggregateFleetReliability(ctx, request)
	if err != nil || rolled == "" || rolledRows() != rolled || !reflect.DeepEqual(report, rebuilt) {
		t.Fatalf("forced rebuild changed rollups or report: %+v err=%v", rebuilt, err)
	}

	// A corrupt synthetic source defers only its own device-day. The key stays
	// dirty, so a window that includes it stays pending, but the worker drains
	// the rest of its queue and an earlier window still reports.
	if _, err := b.db.Exec(`INSERT INTO device_evidence
		(deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
		VALUES ($1,$2,999,'{}','{}',sha256('{}'::bytea),$3,$3)`,
		repo.deploymentID, device, day(3).Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	finishReliabilityRollups(t, repo)
	if _, err := repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("failed repair lost its invalidation: %v", err)
	}
	if _, err := repo.AggregateFleetReliability(ctx, fleetReliabilityRequest(start, day(3))); err != nil {
		t.Fatalf("deferred repair blocked an unrelated window: %v", err)
	}
	if _, err := b.db.Exec(`DELETE FROM device_evidence WHERE deployment_id=$1 AND device_id=$2 AND sequence=999`,
		repo.deploymentID, device); err != nil {
		t.Fatal(err)
	}
	finishReliabilityRollups(t, repo)
	if _, err := repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("deferred repair retried before its delay: %v", err)
	}
	b.clock.Advance(fleetReliabilityRetryDelay)

	// A fresh signature can carry an older collection. Its arrival dirties
	// the already rolled day and changes only that day's observation count.
	acceptTelemetrySample(t, b, device, keys, 6, day(3).Add(23*time.Hour), nil)
	if _, err := repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("stale history returned %v", err)
	}
	finishReliabilityRollups(t, repo)
	repaired, err := repo.AggregateFleetReliability(ctx, request)
	if err != nil || repaired.Fleet.AnyIssue.ObservedDeviceDays != 4 || repaired.Fleet.AnyIssue.IssueDeviceDays != 1 {
		t.Fatalf("late repair: %+v err=%v", repaired, err)
	}
}

func TestFleetReliabilityScopedRepairAndQuery(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:synthetic-shared-id"
	const otherScope = "deployment:synthetic-other"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	end := start.AddDate(0, 0, 1)
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic local")
	acceptTelemetrySample(t, b, device, keys, 2, start.Add(13*time.Hour), nil)
	b.clock.Advance(end.Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)

	// The production constructor binds one deployment per database. Relax the
	// singleton in this isolated test to exercise overlapping synthetic IDs.
	if _, err := b.db.Exec(`ALTER TABLE controller_deployments DROP CONSTRAINT controller_deployments_pkey,
		DROP CONSTRAINT controller_deployments_singleton_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`INSERT INTO controller_deployments (singleton, deployment_id) VALUES (false, $1)`, otherScope); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`INSERT INTO enrollment_challenges
		SELECT $2, id, device_id, signing_key_id, authorization_reference, created_at, expires_at, consumed_at
		FROM enrollment_challenges WHERE deployment_id=$1 AND device_id=$3`, b.repo.deploymentID, otherScope, device); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`INSERT INTO device_enrollments
		(deployment_id, device_id, signing_key_id, public_key, challenge_id, envelope, request_sha256, enrolled_at, last_sequence)
		SELECT $2, device_id, signing_key_id, public_key, challenge_id, envelope, request_sha256, enrolled_at, last_sequence
		FROM device_enrollments WHERE deployment_id=$1 AND device_id=$3`, b.repo.deploymentID, otherScope, device); err != nil {
		t.Fatal(err)
	}
	other := &PostgresRepository{db: b.db, deploymentID: otherScope, now: b.clock.Now}
	writeReliabilityInventory(t, other, device, start, 0, "synthetic foreign")
	if _, err := b.db.Exec(`INSERT INTO device_evidence
		(deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
		SELECT $2, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at
		FROM device_evidence WHERE deployment_id=$1 AND device_id=$3`, b.repo.deploymentID, otherScope, device); err != nil {
		t.Fatal(err)
	}

	req := fleetReliabilityRequest(start, end)
	for _, repo := range []*PostgresRepository{b.repo, other} {
		finishReliabilityRollups(t, repo)
	}
	// The same device and day can be pending in only one deployment.
	if _, err := b.db.Exec(`DELETE FROM device_evidence WHERE deployment_id=$1 AND device_id=$2`, otherScope, device); err != nil {
		t.Fatal(err)
	}
	if _, err := other.AggregateFleetReliability(ctx, req); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("foreign report escaped its own invalidation: %v", err)
	}
	report, err := b.repo.AggregateFleetReliability(ctx, req)
	if err != nil || len(report.Cohorts) != 1 || report.Cohorts[0].Key.Manufacturer != "synthetic local" ||
		report.Fleet.AnyIssue.ObservedDeviceDays != 1 {
		t.Fatalf("foreign dirty data affected scoped report: %+v err=%v", report, err)
	}
	finishReliabilityRollups(t, other)
	report, err = other.AggregateFleetReliability(ctx, req)
	if err != nil || len(report.Cohorts) != 1 || report.Cohorts[0].Key.Manufacturer != "synthetic foreign" ||
		report.Fleet.AnyIssue.ObservedDeviceDays != 0 {
		t.Fatalf("scoped repair retained foreign coverage: %+v err=%v", report, err)
	}
}

func reliabilityTestCondition(wear float64) *contracts.ConditionV1 {
	return &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries:     []contracts.BatteryConditionV1{},
		Storage: []contracts.StorageConditionV1{{
			ID: "disk-0", MediaType: "ssd", BusType: "nvme",
			PercentageUsed: &contracts.MetricV2{Value: &wear, Unit: "percent"},
		}},
	}
}

func TestFleetReliabilityLayersFromDurableSources(t *testing.T) {
	const device = "device:synthetic-layers"
	b := newForecastDiagnosticBed(t, device)
	ctx := context.Background()
	start := reliabilityUTCDate(b.startDay.AddDate(0, 0, 27))
	at := start.Add(12*time.Hour + 20*time.Minute)
	b.clock.Advance(at.Sub(b.clock.Now()))
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic layers")
	b.assess(t, b.repo, device, at, forecastDegradedSMART)
	prediction, err := b.repo.LatestDevicePrediction(ctx, device)
	if err != nil || prediction.Record.Health.Status != "degraded" {
		t.Fatalf("synthetic forecast setup: health=%+v err=%v", prediction.Record.Health, err)
	}

	// Synthetic condition and structured reports in addition to signed fixture
	// samples, using the same direct database convention as FaultHistory tests.
	insertSample := func(sequence int, collected time.Time) {
		t.Helper()
		temp := 80.0
		sample := contracts.TelemetryV2{
			SchemaVersion: contracts.TelemetryV2Version, DeviceID: device, CollectedAt: collected, Source: "endpoint",
			Metrics:   contracts.MetricsV2{DiskUsedPercent: &contracts.MetricV2{Value: &temp, Unit: "percent"}},
			Inventory: contracts.InventoryV2{Components: []contracts.ComponentV2{}}, LogReferences: []contracts.LogReferenceV2{},
			Condition: reliabilityTestCondition(110),
			ErrorSummaries: []contracts.ErrorSummaryV1{{
				Log: "System", Provider: "stornvme", ProviderSHA256: sha256DigestHex([]byte("synthetic provider")),
				EventID: 129, Level: 2, RecordCount: 1, WindowStart: collected.Add(-time.Minute), WindowEnd: collected,
				DigestSHA256: sha256DigestHex([]byte(collected.Format(time.RFC3339))),
			}},
		}
		sample.Condition.Storage[0].TemperatureC = &contracts.MetricV2{Value: &temp, Unit: "celsius"}
		payload, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`INSERT INTO device_evidence
			(deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
			VALUES ($1,$2,$3,'{}',$4,sha256($4),$5,$5)`, b.repo.deploymentID, device, sequence, payload, collected); err != nil {
			t.Fatal(err)
		}
	}
	insertSample(100, at.Add(time.Minute))
	b.clock.Advance(2 * time.Minute)
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x58}, ed25519.SeedSize))
	component := "storage:disk-0"
	assignment, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID: "assignment:synthetic-layers", DeviceID: device, ProbeID: contracts.DiagnosticProbeStorageHealthV1,
		Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &component},
		Budget:    contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096}, ExpiresInSeconds: 300,
	}, diagKey, workflows.Actor(b.actor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, device, time.Minute); err != nil {
		t.Fatal(err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"fixture":"synthetic storage probe result"}`), nil
	})
	result, err := workflows.ExecuteAssignedToResult(ctx, runner, assignment.SignedAssignment, diagKey.Public().(ed25519.PublicKey),
		b.devices[device].signing, b.repo.deploymentID, device, "boot:synthetic", "ref:synthetic", 102, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	end := start.AddDate(0, 0, 1)
	b.clock.Advance(end.Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)
	request := fleetReliabilityRequest(start, end)
	report, err := b.repo.AggregateFleetReliability(ctx, request)
	if err != nil || report.Fleet.Layers[2].IssueDeviceDays != 0 || report.Fleet.Layers[3].ObservedDeviceDays != 0 {
		t.Fatalf("isolated report or unaudited manual receipt counted as an issue: %+v err=%v", report, err)
	}
	insertSample(103, start.Add(-time.Hour))
	if _, err := b.repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("late fault evidence did not invalidate the later day: %v", err)
	}
	finishReliabilityRollups(t, b.repo)
	report, err = b.repo.AggregateFleetReliability(ctx, request)
	if err != nil || report.Fleet.Layers[2].IssueDeviceDays != 1 || report.Fleet.Layers[3].ObservedDeviceDays != 0 {
		t.Fatalf("late fault repair: %+v err=%v", report, err)
	}
	if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{
		SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "audit:synthetic-layers", Kind: contracts.AuditEvidenceDiagnostic,
		DeviceID: device, AssignmentID: result.AssignmentID, RetentionExpiresAt: end.AddDate(0, 0, 30),
	}, b.actor); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("late audit receipt did not invalidate original day: %v", err)
	}
	finishReliabilityRollups(t, b.repo)
	report, err = b.repo.AggregateFleetReliability(ctx, request)
	if err != nil || report.Fleet.AnyIssue.ObservedDeviceDays != 1 || report.Fleet.AnyIssue.IssueDeviceDays != 1 {
		t.Fatalf("multi-layer daily deduplication: %+v err=%v", report, err)
	}
	for _, layer := range report.Fleet.Layers {
		if layer.IssueDeviceDays != 1 {
			t.Errorf("missing %s finding: %+v", layer.Layer, layer)
		}
	}
}

func TestFleetReliabilityKeepsCounterFindingsForRemovedDrive(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:synthetic-removed-drive"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now()).AddDate(0, 0, 1)
	b.clock.Advance(start.Sub(b.clock.Now()))
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic removed")
	// Warning-temperature time rises from 5 to 6 minutes, then the drive is
	// absent from the day's final condition snapshot.
	for i, minutes := range []float64{5, 6} {
		condition := reliabilityTestCondition(10)
		condition.Storage[0].WarningTemperatureMinutes = &contracts.MetricV2{Value: &minutes, Unit: "minutes"}
		acceptTelemetrySampleWithCondition(t, b, device, keys, uint64(2+i), start.Add(time.Duration(i+1)*time.Hour), nil, condition)
	}
	removed := reliabilityTestCondition(10)
	removed.Storage = []contracts.StorageConditionV1{}
	acceptTelemetrySampleWithCondition(t, b, device, keys, 4, start.Add(3*time.Hour), nil, removed)
	end := start.AddDate(0, 0, 1)
	b.clock.Advance(end.Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)
	report, err := b.repo.AggregateFleetReliability(ctx, fleetReliabilityRequest(start, end))
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range report.Fleet.Layers {
		if layer.Layer == contracts.ReliabilityWear && layer.IssueDeviceDays != 1 {
			t.Fatalf("removed drive lost its counter finding: %+v", layer)
		}
	}
}

func TestFleetReliabilityRejectsOversizedReport(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	enrollTestDevice(t, b, "device:synthetic-oversized")
	start := reliabilityUTCDate(b.clock.Now())
	end := start.AddDate(0, 0, 3)
	b.clock.Advance(end.Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)
	request := fleetReliabilityRequest(start, end)
	limit := fleetReliabilityMaxDeviceDays
	t.Cleanup(func() { fleetReliabilityMaxDeviceDays = limit })
	fleetReliabilityMaxDeviceDays = 3
	if _, err := b.repo.AggregateFleetReliability(ctx, request); err != nil {
		t.Fatalf("report at the device-day limit: %v", err)
	}
	fleetReliabilityMaxDeviceDays = 2
	if _, err := b.repo.AggregateFleetReliability(ctx, request); !errors.Is(err, ErrFleetReliabilityTooLarge) {
		t.Fatalf("oversized report returned %v", err)
	}
}

func TestFleetReliabilityRepairsDoNotHoldWatermark(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:synthetic-watermark"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	day := func(offset int) time.Time { return start.AddDate(0, 0, offset) }
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic watermark")
	acceptTelemetrySample(t, b, device, keys, 2, start.Add(time.Hour), nil)
	b.clock.Advance(day(2).Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)

	// A late sample queues repairs behind the cursor, and day 2 closes.
	acceptTelemetrySample(t, b, device, keys, 3, start.Add(2*time.Hour), nil)
	b.clock.Advance(day(3).Sub(b.clock.Now()))
	if more, err := b.repo.AdvanceFleetReliability(ctx, 1); err != nil || !more {
		t.Fatalf("one batch: more=%v err=%v", more, err)
	}
	if _, err := b.repo.AggregateFleetReliability(ctx, fleetReliabilityRequest(day(2), day(3))); err != nil {
		t.Fatalf("queued repairs held the watermark back: %v", err)
	}
	if _, err := b.repo.AggregateFleetReliability(ctx, fleetReliabilityRequest(start, day(3))); !errors.Is(err, ErrFleetReliabilityPending) {
		t.Fatalf("unrepaired day reported: %v", err)
	}
	finishReliabilityRollups(t, b.repo)
	if _, err := b.repo.AggregateFleetReliability(ctx, fleetReliabilityRequest(start, day(3))); err != nil {
		t.Fatal(err)
	}
}

// Two signed condition samples 28 days apart flow through ingestion, the
// daily rollup and aggregation into a cause and a replacement projection.
func TestFleetReliabilityBreakdownCausesAndWearProjection(t *testing.T) {
	b := newEnrollmentTestBed(t)
	const device = "device:synthetic-wear"
	keys := enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic wear")
	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, start.Add(time.Hour), nil, reliabilityTestCondition(82))
	acceptTelemetrySampleWithCondition(t, b, device, keys, 3, start.AddDate(0, 0, 28).Add(time.Hour), nil, reliabilityTestCondition(96))
	b.clock.Advance(start.AddDate(0, 0, 30).Add(time.Hour).Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)

	report, err := b.repo.AggregateFleetReliability(context.Background(), fleetReliabilityRequest(start, start.AddDate(0, 0, 30)))
	if err != nil {
		t.Fatal(err)
	}
	breakdown := report.FleetBreakdown
	storage := slices.IndexFunc(breakdown.Hardware, func(h contracts.ReliabilityHardwareV1) bool { return h.Category == "storage" })
	if storage < 0 || breakdown.Hardware[storage].IssueDeviceDays != 2 || breakdown.Hardware[storage].AffectedDevices != 1 ||
		!slices.Contains(breakdown.Hardware[storage].Causes, contracts.ReliabilityCauseV1{Cause: "percentage_used", IssueDeviceDays: 2}) {
		t.Fatalf("hardware breakdown: %+v", breakdown.Hardware)
	}
	// 14 points in 28 days is 0.5 per day; 4 points of headroom remain.
	wantMonths := 4 / (0.5 * contracts.ReliabilityDaysPerMonth)
	if len(breakdown.Wear) != 1 {
		t.Fatalf("wear: %+v", breakdown.Wear)
	}
	wear := breakdown.Wear[0]
	if wear.Gauge != contracts.ReliabilityGaugeStorageEndurance || wear.MeasuredDevices != 1 || wear.ProjectedDevices != 1 ||
		wear.Status != contracts.ReliabilityComplete || wear.MedianReading == nil || *wear.MedianReading != 96 ||
		wear.MedianMonthsToThreshold == nil || math.Abs(*wear.MedianMonthsToThreshold-wantMonths) > 1e-9 ||
		wear.SoonestMonthsToThreshold == nil || *wear.SoonestMonthsToThreshold != *wear.MedianMonthsToThreshold {
		t.Fatalf("wear projection: %+v months=%v", wear, wear.MedianMonthsToThreshold)
	}
	if len(report.Cohorts) != 1 || !reflect.DeepEqual(report.Cohorts[0].Breakdown, breakdown) {
		t.Fatalf("cohort breakdown differs from the single-device fleet: %+v", report.Cohorts)
	}
}

// Wear readings feed replacement projections, so a fixture sample's condition
// never becomes one: a fixture-only day has none, and a mixed day keeps the
// endpoint's reading even when the fixture sample is later.
func TestFleetReliabilityWearReadingsComeFromEndpointSamples(t *testing.T) {
	b := newEnrollmentTestBed(t)
	const device = "device:synthetic-fixture-wear"
	enrollTestDevice(t, b, device)
	start := reliabilityUTCDate(b.clock.Now())
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic fixture wear")
	insert := func(sequence int, collected time.Time, source string, wear float64) {
		t.Helper()
		used := 50.0
		sample := contracts.TelemetryV2{
			SchemaVersion: contracts.TelemetryV2Version, DeviceID: device, CollectedAt: collected, Source: source,
			Metrics:   contracts.MetricsV2{DiskUsedPercent: &contracts.MetricV2{Value: &used, Unit: "percent"}},
			Inventory: contracts.InventoryV2{Components: []contracts.ComponentV2{}}, LogReferences: []contracts.LogReferenceV2{},
			Condition: reliabilityTestCondition(wear),
		}
		payload, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`INSERT INTO device_evidence
			(deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
			VALUES ($1,$2,$3,'{}',$4,sha256($4),$5,$5)`, b.repo.deploymentID, device, sequence, payload, collected); err != nil {
			t.Fatal(err)
		}
	}
	insert(100, start.Add(time.Hour), "endpoint", 40)
	insert(101, start.Add(2*time.Hour), "fixture", 99)
	insert(102, start.AddDate(0, 0, 1).Add(time.Hour), "fixture", 99)
	b.clock.Advance(start.AddDate(0, 0, 30).Add(time.Hour).Sub(b.clock.Now()))
	finishReliabilityRollups(t, b.repo)

	rows, err := b.db.Query(`SELECT day, wear_readings::text FROM fleet_reliability_days
		WHERE deployment_id=$1 AND device_id=$2 ORDER BY day`, b.repo.deploymentID, device)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var day time.Time
		var wear string
		if err := rows.Scan(&day, &wear); err != nil {
			t.Fatal(err)
		}
		got[day.UTC().Format(time.DateOnly)] = wear
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	first, second := start.Format(time.DateOnly), start.AddDate(0, 0, 1).Format(time.DateOnly)
	if got[first] != `{"storage_endurance_used": 40}` || got[second] != "{}" {
		t.Fatalf("wear readings by day: %v", got)
	}
}
