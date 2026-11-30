package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
)

// RestoreOptions selects a backup and the clean host it is restored to.
type RestoreOptions struct {
	BackupDir      string
	PassphraseFile string
	DatabaseURL    string // an existing, empty database
	SecretsDir     string // must not exist, or be an empty directory
	ConfigDir      string
	StateDir       string
	PGBinDir       string
	Log            io.Writer
}

// Report is the evidence a successful restore prints.
type Report struct {
	BackupCreatedAt string           `json:"backup_created_at"`
	DeploymentID    string           `json:"deployment_id"`
	SchemaVersion   int              `json:"schema_version"`
	Tables          int              `json:"tables_verified"`
	Rows            int64            `json:"rows_verified"`
	Counters        []Counter        `json:"counters_verified"`
	Artifacts       []ArtifactRecord `json:"model_artifacts_verified"`
	Files           map[string]int   `json:"files_installed"`
	// SessionsRevoked and LoginTransactionsClosed count console credentials that
	// were live in the backup and are closed by the restore.
	SessionsRevoked         int64 `json:"console_sessions_revoked"`
	LoginTransactionsClosed int64 `json:"console_login_transactions_closed"`
}

func targetPrepared(path string) error {
	if path == "" {
		return errors.New("secrets, config and state target directories are all required")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("target directory %s must be an absolute path", path)
	}
	entries, err := os.ReadDir(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		parent, statErr := os.Stat(filepath.Dir(path))
		if statErr != nil || !parent.IsDir() {
			return fmt.Errorf("parent of %s does not exist", path)
		}
		return nil
	case err != nil:
		return fmt.Errorf("target directory %s: %w", path, err)
	case len(entries) > 0:
		return fmt.Errorf("target directory %s is not empty: a restore never overwrites files", path)
	}
	return nil
}

// Restore rebuilds a controller's data on a clean host. Nothing is installed
// unless every check passes: the backup is fully verified first, the database
// is restored in one transaction, the restored inventory must equal the
// manifest, and only then are the files moved into place. When the restored
// database fails verification it is emptied again.
func Restore(ctx context.Context, options RestoreOptions) (report *Report, err error) {
	targets := map[string]string{componentSecrets: options.SecretsDir, componentConfig: options.ConfigDir, componentState: options.StateDir}
	for _, name := range componentOrder[1:] {
		if err := targetPrepared(targets[name]); err != nil {
			return nil, err
		}
	}
	pgRestore, err := pgBinary(options.PGBinDir, "pg_restore")
	if err != nil {
		return nil, err
	}
	environment, err := pgEnvironment(options.DatabaseURL)
	if err != nil {
		return nil, err
	}
	logf(options.Log, "verifying backup %s", options.BackupDir)
	backup, err := openBackup(ctx, VerifyOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile})
	if err != nil {
		return nil, err
	}
	manifest := backup.manifest

	db, err := database.Open(ctx, options.DatabaseURL)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := emptyDatabase(ctx, db); err != nil {
		return nil, err
	}
	var versionText string
	if err := db.QueryRowContext(ctx, `SHOW server_version_num`).Scan(&versionText); err != nil {
		return nil, err
	}
	var targetVersion int
	if _, err := fmt.Sscanf(versionText, "%d", &targetVersion); err != nil || targetVersion/10000 < manifest.Inventory.ServerVersionNum/10000 {
		return nil, fmt.Errorf("restore target is PostgreSQL %s but the backup came from server version %d: restore to the same or a newer major version", versionText, manifest.Inventory.ServerVersionNum)
	}

	// Stage the files next to their targets so the final step is a rename.
	staged := map[string]string{}
	defer func() {
		for _, path := range staged {
			_ = os.RemoveAll(path)
		}
	}()
	for _, name := range componentOrder[1:] {
		component, _ := manifest.component(name)
		stage, err := os.MkdirTemp(filepath.Dir(targets[name]), "."+filepath.Base(targets[name])+".restoring-")
		if err != nil {
			return nil, err
		}
		staged[name] = stage
		if err := os.Remove(stage); err != nil {
			return nil, err
		}
		if err := backup.extract(component, stage); err != nil {
			return nil, err
		}
		if problems := diffEntries(component.Files, mustScan(stage)); len(problems) > 0 {
			return nil, fmt.Errorf("restored %s files differ from the backup: %s", name, problems[0])
		}
		logf(options.Log, "%s: %d entries staged", name, len(component.Files))
	}

	dumped, _ := manifest.component(componentDatabase)
	dumpFile, err := os.Open(filepath.Join(backup.dir, dumped.File))
	if err != nil {
		return nil, err
	}
	defer dumpFile.Close()
	pipeReader, pipeWriter := io.Pipe()
	go func() {
		_, openErr := openSealed(dumpFile, backup.aead, componentDatabase, pipeWriter)
		_ = pipeWriter.CloseWithError(openErr)
	}()
	restoreArgs := []string{"--single-transaction", "--exit-on-error", "--no-owner", "--no-privileges", "--dbname=" + environmentValue(environment, "PGDATABASE")}
	logf(options.Log, "restoring database in one transaction")
	if err := runPG(ctx, pgRestore, restoreArgs, environment, pipeReader, io.Discard); err != nil {
		_ = pipeReader.Close()
		return nil, fmt.Errorf("restore database (nothing was applied): %w", err)
	}
	_ = pipeReader.Close()

	emptied := false
	defer func() {
		if err != nil && !emptied {
			emptied = true
			if cleanErr := emptyRestoredDatabase(db); cleanErr != nil {
				err = fmt.Errorf("%w; additionally the partly verified database could not be emptied, drop and recreate it: %v", err, cleanErr)
			}
		}
	}()
	report, err = verifyRestored(ctx, db, manifest)
	if err != nil {
		return nil, err
	}

	// The backup holds console sessions and login transactions that were live when
	// it was taken. Restoring them would let a stolen session cookie or an
	// in-flight sign-in work on the new host. Close them after the inventory has
	// been verified, so the verification still compares the backup's own rows.
	if err := closeConsoleCredentials(ctx, db, report); err != nil {
		return nil, err
	}

	var installed []string
	rollback := func() {
		for _, name := range installed {
			_ = os.RemoveAll(targets[name])
		}
	}
	for _, name := range componentOrder[1:] {
		if err := os.Remove(targets[name]); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollback()
			return nil, err
		}
		if err := os.Rename(staged[name], targets[name]); err != nil {
			rollback()
			return nil, fmt.Errorf("install %s: %w", name, err)
		}
		installed = append(installed, name)
		delete(staged, name)
	}
	report.BackupCreatedAt, report.DeploymentID = manifest.CreatedAt, manifest.DeploymentID
	report.Files = map[string]int{}
	for _, name := range componentOrder[1:] {
		component, _ := manifest.component(name)
		report.Files[name] = len(component.Files)
	}
	logf(options.Log, "restore verified and installed")
	return report, nil
}

func mustScan(root string) []FileEntry {
	entries, err := scanDir(root)
	if err != nil {
		return []FileEntry{{Path: "unreadable: " + err.Error()}}
	}
	return entries
}

func environmentValue(environment []string, key string) string {
	for _, entry := range environment {
		if value, ok := strings.CutPrefix(entry, key+"="); ok {
			return value
		}
	}
	return ""
}

func (b *verified) extract(component Component, dest string) error {
	file, err := os.Open(filepath.Join(b.dir, component.File))
	if err != nil {
		return err
	}
	defer file.Close()
	pipeReader, pipeWriter := io.Pipe()
	go func() {
		_, openErr := openSealed(file, b.aead, component.Name, pipeWriter)
		_ = pipeWriter.CloseWithError(openErr)
	}()
	extractErr := extractTar(pipeReader, dest, os.FileMode(component.RootMode))
	_, _ = io.Copy(io.Discard, pipeReader)
	_ = pipeReader.Close()
	if extractErr != nil {
		return fmt.Errorf("extract %s: %w", component.Name, extractErr)
	}
	return nil
}

// verifyRestored recomputes the inventory in one snapshot and compares it with
// the manifest.
func verifyRestored(ctx context.Context, db *sql.DB, manifest Manifest) (*Report, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	got, err := collectInventory(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("restored database failed verification: %w", err)
	}
	if err := checkStoredDigests(ctx, tx); err != nil {
		return nil, fmt.Errorf("restored database failed verification: %w", err)
	}
	if problems := compareInventory(manifest.Inventory, got); len(problems) > 0 {
		shown := problems
		if len(shown) > 10 {
			shown = append(shown[:10:10], fmt.Sprintf("and %d more", len(problems)-10))
		}
		return nil, fmt.Errorf("restored database does not match the backup inventory, refusing to start a partly recovered service:\n  - %s", strings.Join(shown, "\n  - "))
	}
	report := &Report{SchemaVersion: got.SchemaVersion, Tables: len(got.Tables), Counters: got.Counters, Artifacts: got.Artifacts}
	for _, table := range got.Tables {
		report.Rows += table.Rows
	}
	return report, nil
}

// closeConsoleCredentials revokes every live console session and consumes every
// open login transaction in the restored database, in one transaction.
func closeConsoleCredentials(ctx context.Context, db *sql.DB, report *Report) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sessions, err := tx.ExecContext(ctx, `UPDATE console_sessions SET revoked_at = now() WHERE revoked_at IS NULL`)
	if err != nil {
		return fmt.Errorf("revoke restored console sessions: %w", err)
	}
	logins, err := tx.ExecContext(ctx, `UPDATE console_login_transactions SET consumed_at = now() WHERE consumed_at IS NULL`)
	if err != nil {
		return fmt.Errorf("close restored login transactions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if report.SessionsRevoked, err = sessions.RowsAffected(); err != nil {
		return err
	}
	report.LoginTransactionsClosed, err = logins.RowsAffected()
	return err
}

// emptyRestoredDatabase returns a database that this tool just filled, and
// found empty before it started, to empty.
func emptyRestoredDatabase(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := db.ExecContext(ctx, `DROP SCHEMA public CASCADE`); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `CREATE SCHEMA public`)
	return err
}
