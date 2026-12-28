package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Inventory is what a backup promises about the database. A restore recomputes
// it from the restored database and refuses to continue on any difference.
type Inventory struct {
	ServerVersionNum int               `json:"server_version_num"`
	SchemaVersion    int               `json:"schema_version"`
	Migrations       []MigrationRecord `json:"migrations"`
	Tables           []TableInventory  `json:"tables"`
	Counters         []Counter         `json:"counters"`
	Sequences        []SequenceState   `json:"sequences"`
	Artifacts        []ArtifactRecord  `json:"model_artifacts"`
}

// MigrationRecord is one applied schema migration.
type MigrationRecord struct {
	Version int    `json:"version"`
	Name    string `json:"name"`
}

// TableInventory holds an exact row count and a digest of every row. The digest
// is the SHA-256 of the sorted per-row SHA-256 values, so it does not depend on
// physical row order.
type TableInventory struct {
	Name   string `json:"name"`
	Group  string `json:"group"`
	Rows   int64  `json:"rows"`
	SHA256 string `json:"sha256"`
}

// Counter summarizes a monotonic sequence column. Evidence sequence numbers and
// controller assignment counters must come back exactly, or a device could
// replay an old sequence or a controller could reissue one.
type Counter struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	Rows   int64  `json:"rows"`
	Max    string `json:"max"`
	Sum    string `json:"sum"`
}

// SequenceState is a PostgreSQL identity or serial sequence. These are not
// transactional, so a restore must reach at least the recorded value.
type SequenceState struct {
	Name      string `json:"name"`
	LastValue *int64 `json:"last_value"`
}

// ArtifactRecord names one model artifact by digest.
type ArtifactRecord struct {
	DeploymentID string `json:"deployment_id"`
	ModelVersion string `json:"model_version"`
	SHA256       string `json:"sha256"`
	Bytes        int64  `json:"bytes"`
}

type counterSpec struct{ table, column string }

// counterColumns are the columns that hold sequence state. A schema that drops
// or renames one fails the inventory loudly instead of skipping it.
var counterColumns = []counterSpec{
	{"telemetry_samples", "sequence"},
	{"device_enrollments", "last_sequence"},
	{"device_evidence", "sequence"},
	{"federated_updates", "sequence"},
	{"diagnostic_controller_sequences", "last_sequence"},
	{"diagnostic_assignments", "assignment_sequence"},
	{"diagnostic_results", "sequence"},
}

type digestSpec struct{ table, content, digest, what string }

// digestChecks are stored digests that must equal the SHA-256 of stored content.
var digestChecks = []digestSpec{
	{"model_artifacts", "artifact", "artifact_sha256", "model artifact"},
	{"audit_evidence", "content", "sha256", "audit evidence"},
}

var tableGroups = map[string]string{
	"controller_deployments": "identity", "console_role_bindings": "identity", "enrollment_challenges": "identity",
	"device_enrollments": "identity", "bootstrap_tokens": "identity", "enrollment_network_challenges": "identity",
	"device_network_bindings": "identity", "enrollment_settings": "identity", "enrollment_installers": "identity",
	"device_revocation_events": "identity", "device_key_history": "identity",
	"device_lifecycle_events": "identity", "device_evidence_cleanup": "identity", "devices": "identity", "device_names": "identity", "device_agents": "identity", "hardware_identity": "identity", "hardware_changes": "identity",

	"device_evidence": "evidence", "audit_evidence": "evidence", "audit_evidence_tombstones": "evidence",
	"telemetry_samples": "evidence", "inventory_revisions": "evidence", "device_lifecycle_inputs": "evidence",

	"federated_rounds": "records", "federated_round_participants": "records", "federated_round_events": "records",
	"model_updates": "records", "federated_updates": "records", "federated_aggregations": "records",
	"audit_reports": "records", "audit_manifests": "records", "audit_manifest_evidence": "records",
	"audit_anchor_requests": "records", "audit_anchor_transactions": "records", "audit_anchor_attempts": "records",
	"audit_anchor_receipts": "records", "device_predictions": "records", "forecast_diagnostic_triggers": "records",
	"diagnostic_controller_sequences": "records", "diagnostic_assignments": "records", "diagnostic_results": "records",
	"diagnostic_assignment_events": "records", "model_evaluations": "records", "model_promotions": "records",
	"manual_component_prices": "records", "alerts": "records", "alert_events": "records", "alert_event_sequences": "records",
	"agent_update_policy": "records", "agent_update_devices": "records", "agent_updates": "records",
	"feedback_schedules": "records", "feedback_schedule_devices": "records", "feedback_answers": "records",

	"model_artifacts": "models", "model_approvals": "models", "model_references": "models",
}

func tableGroup(name string) string {
	if group, ok := tableGroups[name]; ok {
		return group
	}
	return "other"
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// pinSession fixes every setting that changes how a row prints, so the digests
// agree between the source and the restored host.
func pinSession(ctx context.Context, tx querier) error {
	for _, statement := range []string{
		`SET LOCAL TIME ZONE 'UTC'`,
		`SET LOCAL extra_float_digits = 3`,
		`SET LOCAL bytea_output = 'hex'`,
		`SET LOCAL DateStyle = 'ISO, MDY'`,
		`SET LOCAL IntervalStyle = 'postgres'`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("pin session setting: %w", err)
		}
	}
	return nil
}

func collectInventory(ctx context.Context, tx querier) (Inventory, error) {
	var inv Inventory
	if err := pinSession(ctx, tx); err != nil {
		return inv, err
	}
	var versionText string
	if err := tx.QueryRowContext(ctx, `SHOW server_version_num`).Scan(&versionText); err != nil {
		return inv, fmt.Errorf("read server version: %w", err)
	}
	version, err := strconv.Atoi(versionText)
	if err != nil {
		return inv, fmt.Errorf("parse server version %q: %w", versionText, err)
	}
	inv.ServerVersionNum = version

	if err := foreignSchemas(ctx, tx); err != nil {
		return inv, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return inv, fmt.Errorf("read migration ledger: %w", err)
	}
	for rows.Next() {
		var record MigrationRecord
		if err := rows.Scan(&record.Version, &record.Name); err != nil {
			rows.Close()
			return inv, err
		}
		inv.Migrations = append(inv.Migrations, record)
		inv.SchemaVersion = record.Version
	}
	if err := closeRows(rows); err != nil {
		return inv, err
	}
	if len(inv.Migrations) == 0 {
		return inv, errors.New("database has no applied migrations; start the controller once or restore a backup before taking one")
	}

	tables, err := listTables(ctx, tx)
	if err != nil {
		return inv, err
	}
	for _, table := range tables {
		entry, err := inventoryTable(ctx, tx, table)
		if err != nil {
			return inv, fmt.Errorf("inventory table %s: %w", table, err)
		}
		inv.Tables = append(inv.Tables, entry)
	}
	present := make(map[string]bool, len(tables))
	for _, table := range tables {
		present[table] = true
	}
	for _, spec := range counterColumns {
		if !present[spec.table] {
			return inv, fmt.Errorf("counter table %s is missing from the schema", spec.table)
		}
		counter, err := inventoryCounter(ctx, tx, spec)
		if err != nil {
			return inv, fmt.Errorf("inventory counter %s.%s: %w", spec.table, spec.column, err)
		}
		inv.Counters = append(inv.Counters, counter)
	}
	if inv.Sequences, err = inventorySequences(ctx, tx); err != nil {
		return inv, err
	}
	if inv.Artifacts, err = inventoryArtifacts(ctx, tx); err != nil {
		return inv, err
	}
	return inv, nil
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	return err
}

func foreignSchemas(ctx context.Context, tx querier) error {
	rows, err := tx.QueryContext(ctx, `SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname NOT IN ('public', 'information_schema') AND n.nspname NOT LIKE 'pg\_%'
		AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f') ORDER BY 1 LIMIT 5`)
	if err != nil {
		return fmt.Errorf("list schemas: %w", err)
	}
	var found []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		found = append(found, name)
	}
	if err := closeRows(rows); err != nil {
		return err
	}
	if len(found) > 0 {
		return fmt.Errorf("the database holds objects outside the public schema (%v); this backup covers only the controller's public schema", found)
	}
	return nil
}

func listTables(ctx context.Context, tx querier) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, name)
	}
	return tables, closeRows(rows)
}

func inventoryTable(ctx context.Context, tx querier, table string) (TableInventory, error) {
	identifier := pgx.Identifier{table}.Sanitize()
	rows, err := tx.QueryContext(ctx, `SELECT encode(sha256(convert_to(t::text, 'UTF8')), 'hex') FROM `+identifier+` t ORDER BY 1`)
	if err != nil {
		return TableInventory{}, err
	}
	digest := sha256.New()
	var count int64
	for rows.Next() {
		var rowDigest string
		if err := rows.Scan(&rowDigest); err != nil {
			rows.Close()
			return TableInventory{}, err
		}
		if count > 0 {
			digest.Write([]byte{','})
		}
		digest.Write([]byte(rowDigest))
		count++
	}
	if err := closeRows(rows); err != nil {
		return TableInventory{}, err
	}
	return TableInventory{Name: table, Group: tableGroup(table), Rows: count, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
}

func inventoryCounter(ctx context.Context, tx querier, spec counterSpec) (Counter, error) {
	table, column := pgx.Identifier{spec.table}.Sanitize(), pgx.Identifier{spec.column}.Sanitize()
	counter := Counter{Table: spec.table, Column: spec.column}
	err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(max(`+column+`), 0)::text, coalesce(sum(`+column+`), 0)::text FROM `+table).
		Scan(&counter.Rows, &counter.Max, &counter.Sum)
	return counter, err
}

func inventorySequences(ctx context.Context, tx querier) ([]SequenceState, error) {
	rows, err := tx.QueryContext(ctx, `SELECT schemaname || '.' || sequencename, last_value FROM pg_sequences WHERE schemaname = 'public' ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("read sequences: %w", err)
	}
	var sequences []SequenceState
	for rows.Next() {
		var state SequenceState
		var last sql.NullInt64
		if err := rows.Scan(&state.Name, &last); err != nil {
			rows.Close()
			return nil, err
		}
		if last.Valid {
			state.LastValue = &last.Int64
		}
		sequences = append(sequences, state)
	}
	return sequences, closeRows(rows)
}

// inventoryArtifacts lists every model artifact and refuses one whose stored
// digest is not the digest of its bytes.
func inventoryArtifacts(ctx context.Context, tx querier) ([]ArtifactRecord, error) {
	rows, err := tx.QueryContext(ctx, `SELECT deployment_id, model_version, encode(artifact_sha256, 'hex'),
		encode(sha256(artifact), 'hex'), octet_length(artifact) FROM model_artifacts ORDER BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("read model artifacts: %w", err)
	}
	var artifacts []ArtifactRecord
	var bad []string
	for rows.Next() {
		var record ArtifactRecord
		var actual string
		if err := rows.Scan(&record.DeploymentID, &record.ModelVersion, &record.SHA256, &actual, &record.Bytes); err != nil {
			rows.Close()
			return nil, err
		}
		if actual != record.SHA256 {
			bad = append(bad, record.DeploymentID+"/"+record.ModelVersion)
		}
		artifacts = append(artifacts, record)
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("model artifact digest does not match its bytes for %v", bad)
	}
	return artifacts, nil
}

// checkStoredDigests verifies every digestChecks pair in the connected database.
func checkStoredDigests(ctx context.Context, tx querier) error {
	for _, spec := range digestChecks {
		var bad int64
		query := `SELECT count(*) FROM ` + pgx.Identifier{spec.table}.Sanitize() + ` WHERE sha256(` +
			pgx.Identifier{spec.content}.Sanitize() + `) <> ` + pgx.Identifier{spec.digest}.Sanitize()
		if err := tx.QueryRowContext(ctx, query).Scan(&bad); err != nil {
			return fmt.Errorf("check %s digests: %w", spec.what, err)
		}
		if bad != 0 {
			return fmt.Errorf("%d %s row(s) in %s do not match their stored digest", bad, spec.what, spec.table)
		}
	}
	return nil
}

// compareInventory lists every difference between the promised inventory and
// the one recomputed on the restored database.
func compareInventory(want, got Inventory) []string {
	var problems []string
	if want.SchemaVersion != got.SchemaVersion {
		problems = append(problems, fmt.Sprintf("schema version %d, backup recorded %d", got.SchemaVersion, want.SchemaVersion))
	}
	if !equalMigrations(want.Migrations, got.Migrations) {
		problems = append(problems, "migration ledger differs from the backup")
	}
	gotTables := make(map[string]TableInventory, len(got.Tables))
	for _, table := range got.Tables {
		gotTables[table.Name] = table
	}
	wantTables := make(map[string]bool, len(want.Tables))
	for _, table := range want.Tables {
		wantTables[table.Name] = true
		actual, ok := gotTables[table.Name]
		switch {
		case !ok:
			problems = append(problems, "table "+table.Name+" is missing after restore")
		case actual.Rows != table.Rows:
			problems = append(problems, fmt.Sprintf("table %s has %d rows, backup recorded %d", table.Name, actual.Rows, table.Rows))
		case actual.SHA256 != table.SHA256:
			problems = append(problems, fmt.Sprintf("table %s content digest differs from the backup", table.Name))
		}
	}
	for _, table := range got.Tables {
		if !wantTables[table.Name] {
			problems = append(problems, "unexpected table "+table.Name+" after restore")
		}
	}
	gotCounters := make(map[string]Counter, len(got.Counters))
	for _, counter := range got.Counters {
		gotCounters[counter.Table+"."+counter.Column] = counter
	}
	for _, counter := range want.Counters {
		actual, ok := gotCounters[counter.Table+"."+counter.Column]
		if !ok || actual != counter {
			problems = append(problems, fmt.Sprintf("counter %s.%s is %+v, backup recorded %+v", counter.Table, counter.Column, actual, counter))
		}
	}
	gotSequences := make(map[string]*int64, len(got.Sequences))
	for _, sequence := range got.Sequences {
		gotSequences[sequence.Name] = sequence.LastValue
	}
	for _, sequence := range want.Sequences {
		actual, ok := gotSequences[sequence.Name]
		switch {
		case !ok:
			problems = append(problems, "sequence "+sequence.Name+" is missing after restore")
		case sequence.LastValue != nil && (actual == nil || *actual < *sequence.LastValue):
			problems = append(problems, "sequence "+sequence.Name+" is behind the backup and could reissue an identifier")
		}
	}
	if len(want.Artifacts) != len(got.Artifacts) {
		problems = append(problems, fmt.Sprintf("%d model artifacts after restore, backup recorded %d", len(got.Artifacts), len(want.Artifacts)))
	} else {
		for index := range want.Artifacts {
			if want.Artifacts[index] != got.Artifacts[index] {
				problems = append(problems, fmt.Sprintf("model artifact %s/%s differs from the backup", want.Artifacts[index].DeploymentID, want.Artifacts[index].ModelVersion))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

func equalMigrations(a, b []MigrationRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if a[index] != b[index] {
			return false
		}
	}
	return true
}
