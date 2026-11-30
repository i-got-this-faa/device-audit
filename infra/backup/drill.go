package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
)

// ErrDrillFailed is returned with a report whose Pass is false.
var ErrDrillFailed = errors.New("disaster recovery drill failed")

// drillCategory is one kind of state a recovered controller must hold. Every
// table named must hold at least one row in the backup, or the drill fails
// before it touches the target: an empty category means the source deployment
// was never exercised, and a restore of nothing proves nothing.
type drillCategory struct {
	name     string
	tables   []string
	counters []counterSpec
	why      string
}

var drillCategories = []drillCategory{
	{name: "identity", tables: []string{"controller_deployments", "device_enrollments", "device_network_bindings", "device_key_history"},
		why: "controller deployment, enrolled devices, network bindings and key history"},
	{name: "counters", counters: []counterSpec{{"device_enrollments", "last_sequence"}, {"device_evidence", "sequence"}},
		why: "device sequence high-water marks and accepted evidence sequences"},
	{name: "rounds", tables: []string{"federated_rounds", "federated_round_participants", "federated_round_events"},
		why: "federated round records and their lifecycle events"},
	{name: "reports", tables: []string{"audit_manifests", "audit_manifest_evidence"},
		why: "signed audit manifests and the evidence they cite"},
	{name: "evidence", tables: []string{"device_evidence", "audit_evidence"},
		why: "device evidence and stored audit evidence"},
	{name: "receipts", tables: []string{"audit_anchor_requests", "audit_anchor_transactions", "audit_anchor_receipts"},
		why: "chain anchor requests, transactions and receipt observations"},
	{name: "denied_devices", tables: []string{"device_lifecycle_events"},
		why: "retired devices, which must stay denied after recovery"},
}

// DrillOptions selects the backup and the clean host a drill restores to.
type DrillOptions struct {
	BackupDir      string
	PassphraseFile string
	DatabaseURL    string // an existing, empty database on the clean host
	SecretsDir     string
	ConfigDir      string
	StateDir       string
	PGBinDir       string

	// SourceDatabaseURL is optional. When the source database is still
	// reachable, the drill counts the rows written after the backup snapshot.
	SourceDatabaseURL string
	// MaxRestore and MaxBackupAge fail the drill when exceeded. Zero records
	// the measurement without a limit. MaxBackupAge is the recovery point: with
	// the source lost, everything written after the snapshot is gone.
	MaxRestore   time.Duration
	MaxBackupAge time.Duration

	// JournalDir is the live revocation journal. The drill fails when it is
	// missing, does not verify, or does not contain the backup's recorded head.
	// MaxJournalAge fails the drill when the journal's last entry is older; the
	// controller writes a checkpoint at least that often. Zero records the age
	// without a limit.
	JournalDir    string
	MaxJournalAge time.Duration
	Replayer      Replayer

	Now func() time.Time
	Log io.Writer
}

// CategoryResult is one required category compared between the backup and the
// restored host.
type CategoryResult struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Rows           int64    `json:"rows"`
	Missing        []string `json:"missing,omitempty"`
	BackupSHA256   string   `json:"backup_sha256"`
	RestoredSHA256 string   `json:"restored_sha256,omitempty"`
	Match          bool     `json:"match"`
}

// DrillReport is the evidence a drill records. It carries counts, digests and
// durations only.
type DrillReport struct {
	StartedAt        string           `json:"started_at"`
	BackupCreatedAt  string           `json:"backup_created_at"`
	DeploymentID     string           `json:"deployment_id"`
	BackupAgeSeconds float64          `json:"backup_age_seconds"`
	MaxBackupAge     float64          `json:"max_backup_age_seconds,omitempty"`
	RestoreSeconds   float64          `json:"restore_seconds"`
	MaxRestore       float64          `json:"max_restore_seconds,omitempty"`
	Categories       []CategoryResult `json:"categories"`
	// RowsAfterSnapshot maps a table to the rows the source holds beyond the
	// backup; it is present only when SourceDatabaseURL was given.
	RowsAfterSnapshot map[string]int64 `json:"source_rows_after_snapshot,omitempty"`
	JournalAgeSeconds float64          `json:"journal_age_seconds"`
	MaxJournalAge     float64          `json:"max_journal_age_seconds,omitempty"`
	Restore           *Report          `json:"restore,omitempty"`
	Failures          []string         `json:"failures,omitempty"`
	Pass              bool             `json:"pass"`
}

func tableByName(inv Inventory) map[string]TableInventory {
	out := make(map[string]TableInventory, len(inv.Tables))
	for _, table := range inv.Tables {
		out[table.Name] = table
	}
	return out
}

func counterByName(inv Inventory, spec counterSpec) (Counter, bool) {
	for _, counter := range inv.Counters {
		if counter.Table == spec.table && counter.Column == spec.column {
			return counter, true
		}
	}
	return Counter{}, false
}

// evaluateCategory summarizes one category of an inventory: its row total, any
// required state that is absent, and a digest over every table digest and
// counter it covers.
func evaluateCategory(inv Inventory, category drillCategory) CategoryResult {
	result := CategoryResult{Name: category.name, Description: category.why}
	tables := tableByName(inv)
	hash := sha256.New()
	for _, name := range category.tables {
		table, ok := tables[name]
		switch {
		case !ok:
			result.Missing = append(result.Missing, name+" (table absent)")
		case table.Rows == 0:
			result.Missing = append(result.Missing, name+" (no rows)")
		}
		fmt.Fprintf(hash, "table %s %d %s\n", name, table.Rows, table.SHA256)
		result.Rows += table.Rows
	}
	for _, spec := range category.counters {
		counter, ok := counterByName(inv, spec)
		label := spec.table + "." + spec.column
		switch {
		case !ok:
			result.Missing = append(result.Missing, label+" (counter absent)")
		case counter.Rows == 0 || counter.Max == "" || counter.Max == "0":
			result.Missing = append(result.Missing, label+" (no sequence above zero)")
		}
		fmt.Fprintf(hash, "counter %s %d %s %s\n", label, counter.Rows, counter.Max, counter.Sum)
		result.Rows += counter.Rows
	}
	result.BackupSHA256 = hex.EncodeToString(hash.Sum(nil))
	return result
}

// drillState evaluates every required category of an inventory.
func drillState(inv Inventory) []CategoryResult {
	results := make([]CategoryResult, 0, len(drillCategories))
	for _, category := range drillCategories {
		results = append(results, evaluateCategory(inv, category))
	}
	return results
}

func readInventory(ctx context.Context, db *sql.DB) (Inventory, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Inventory{}, err
	}
	defer tx.Rollback()
	return collectInventory(ctx, tx)
}

// Drill restores a backup to a clean host and proves the recovered state. It
// refuses before touching the target when the backup lacks any required
// category, restores with the full restore checks, then recomputes every
// category from the restored database and compares it with the backup. It
// records elapsed restore time, the age of the backup (the data-loss bound when
// the source is gone) and, when the source is reachable, the rows the backup
// does not hold. The returned report is always set; a non-nil error wrapping
// ErrDrillFailed means Pass is false.
func Drill(ctx context.Context, options DrillOptions) (*DrillReport, error) {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	report := &DrillReport{StartedAt: started.UTC().Format(time.RFC3339)}
	if options.MaxRestore > 0 {
		report.MaxRestore = options.MaxRestore.Seconds()
	}
	if options.MaxBackupAge > 0 {
		report.MaxBackupAge = options.MaxBackupAge.Seconds()
	}
	if options.MaxJournalAge > 0 {
		report.MaxJournalAge = options.MaxJournalAge.Seconds()
	}
	fail := func(format string, args ...any) {
		report.Failures = append(report.Failures, fmt.Sprintf(format, args...))
	}
	finish := func() (*DrillReport, error) {
		report.Pass = len(report.Failures) == 0
		if !report.Pass {
			return report, fmt.Errorf("%w:\n  - %s", ErrDrillFailed, strings.Join(report.Failures, "\n  - "))
		}
		return report, nil
	}

	logf(options.Log, "drill: verifying backup %s", options.BackupDir)
	manifest, err := Verify(ctx, VerifyOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile})
	if err != nil {
		return nil, err
	}
	report.BackupCreatedAt, report.DeploymentID = manifest.CreatedAt, manifest.DeploymentID
	created, err := time.Parse(time.RFC3339, manifest.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("backup creation time %q: %w", manifest.CreatedAt, err)
	}
	if age := started.Sub(created); age >= 0 {
		report.BackupAgeSeconds = age.Seconds()
	} else {
		fail("the backup is dated %s, after the drill started at %s: check both clocks", manifest.CreatedAt, report.StartedAt)
	}
	if options.MaxBackupAge > 0 && started.Sub(created) > options.MaxBackupAge {
		fail("the backup is %s old, over the %s data-loss bound", started.Sub(created).Round(time.Second), options.MaxBackupAge)
	}

	report.Categories = drillState(manifest.Inventory)
	for _, category := range report.Categories {
		if len(category.Missing) > 0 {
			fail("required state %q is missing from the backup: %s", category.Name, strings.Join(category.Missing, ", "))
		}
	}
	// The revocation journal is a required input: a drill that cannot show the
	// journal proves nothing about revocation after recovery.
	if options.JournalDir == "" || options.Replayer == nil {
		fail("no revocation journal was given to the drill: a restore without it re-admits every device revoked after the backup")
	} else if _, err := os.Stat(filepath.Join(options.JournalDir, revocationjournal.FileName)); err != nil {
		fail("the revocation journal is missing: %v", err)
	}
	if options.SourceDatabaseURL != "" {
		if delta, err := rowsAfterSnapshot(ctx, options.SourceDatabaseURL, manifest.Inventory); err != nil {
			fail("source database could not be compared with the backup: %v", err)
		} else {
			report.RowsAfterSnapshot = delta
		}
	}
	if len(report.Failures) > 0 && (hasMissing(report.Categories) || options.JournalDir == "" || options.Replayer == nil) {
		logf(options.Log, "drill: required state is missing; the target was not touched")
		return finish()
	}

	logf(options.Log, "drill: restoring to the clean host")
	restoreStarted := now()
	restored, err := Restore(ctx, RestoreOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile, DatabaseURL: options.DatabaseURL,
		SecretsDir: options.SecretsDir, ConfigDir: options.ConfigDir, StateDir: options.StateDir, PGBinDir: options.PGBinDir, Log: options.Log,
		JournalDir: options.JournalDir, Replayer: options.Replayer})
	report.RestoreSeconds = now().Sub(restoreStarted).Seconds()
	if err != nil {
		fail("restore failed: %v", err)
		return finish()
	}
	report.Restore = restored
	if restored.Journal != nil {
		headAt, parseErr := time.Parse(time.RFC3339, restored.Journal.HeadAt)
		if parseErr != nil {
			fail("revocation journal head time %q: %v", restored.Journal.HeadAt, parseErr)
		} else {
			age := started.Sub(headAt)
			report.JournalAgeSeconds = age.Seconds()
			if age < -time.Minute {
				fail("the revocation journal's last entry is dated after the drill started: check the clocks")
			}
			if options.MaxJournalAge > 0 && age > options.MaxJournalAge {
				fail("the revocation journal's last entry is %s old, over the %s bound: the controller is not writing checkpoints, or the journal is stale", age.Round(time.Second), options.MaxJournalAge)
			}
		}
	}
	if options.MaxRestore > 0 && now().Sub(restoreStarted) > options.MaxRestore {
		fail("restore took %s, over the %s bound", now().Sub(restoreStarted).Round(time.Millisecond), options.MaxRestore)
	}

	db, err := database.Open(ctx, options.DatabaseURL)
	if err != nil {
		fail("restored database could not be reopened: %v", err)
		return finish()
	}
	defer db.Close()
	recovered, err := readInventory(ctx, db)
	if err != nil {
		fail("restored database could not be read: %v", err)
		return finish()
	}
	after := drillState(recovered)
	if restored.Journal != nil && journalChangedState(restored.Journal) {
		// A replayed revocation changes identity rows on purpose. Compare those
		// categories with the verified pre-replay inventory instead.
		before := drillState(restored.verified)
		for i := range after {
			if after[i].Name == "identity" || after[i].Name == "denied_devices" {
				after[i] = before[i]
			}
		}
	}
	for i := range report.Categories {
		report.Categories[i].RestoredSHA256 = after[i].BackupSHA256
		report.Categories[i].Match = after[i].BackupSHA256 == report.Categories[i].BackupSHA256 && len(after[i].Missing) == 0
		if !report.Categories[i].Match {
			fail("category %q differs after restore (backup %s, restored %s)", report.Categories[i].Name, report.Categories[i].BackupSHA256, after[i].BackupSHA256)
		}
	}
	return finish()
}

func journalChangedState(journal *JournalReport) bool {
	for name, count := range journal.Applied {
		if count > 0 && strings.HasSuffix(name, "_applied") {
			return true
		}
	}
	return false
}

func hasMissing(categories []CategoryResult) bool {
	for _, category := range categories {
		if len(category.Missing) > 0 {
			return true
		}
	}
	return false
}

// rowsAfterSnapshot counts, per table, the rows the live source holds beyond
// the backup. A negative difference is reported too, since deleted rows are
// also a difference from the backup.
func rowsAfterSnapshot(ctx context.Context, sourceURL string, backed Inventory) (map[string]int64, error) {
	db, err := database.Open(ctx, sourceURL)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	live, err := readInventory(ctx, db)
	if err != nil {
		return nil, err
	}
	was := tableByName(backed)
	delta := map[string]int64{}
	for _, table := range live.Tables {
		if difference := table.Rows - was[table.Name].Rows; difference != 0 {
			delta[table.Name] = difference
		}
	}
	return delta, nil
}
