// Command device-audit-backup creates, verifies and restores consistent
// Device Audit backups. See docs/operations/backup-restore.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/i-got-this-faa/device-audit/infra/backup"
)

const usage = `usage:
  device-audit-backup backup  --out DIR --secrets-dir DIR --config-dir DIR --state-dir DIR --passphrase-file FILE
  device-audit-backup verify  --backup DIR --passphrase-file FILE
  device-audit-backup restore --backup DIR --secrets-dir DIR --config-dir DIR --state-dir DIR --passphrase-file FILE

The database URL is read from --database-url-file or DEVICE_AUDIT_DATABASE_URL,
never from an argument. backup and restore need the PostgreSQL client tools
(pg_dump, pg_restore) of the same or a newer major version as the server;
--pg-bin-dir or DEVICE_AUDIT_PG_BIN_DIR names their directory.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "device-audit-backup:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	command := flag.NewFlagSet(args[0], flag.ContinueOnError)
	var (
		out, backupDir, secrets, config, state string
		passphrase, urlFile, pgBin             string
	)
	command.StringVar(&out, "out", "", "backup directory to create (must not exist)")
	command.StringVar(&backupDir, "backup", "", "backup directory to verify or restore")
	command.StringVar(&secrets, "secrets-dir", "", "secrets directory")
	command.StringVar(&config, "config-dir", "", "config directory")
	command.StringVar(&state, "state-dir", "", "controller state directory")
	command.StringVar(&passphrase, "passphrase-file", "", "file holding the backup passphrase (mode 0600)")
	command.StringVar(&urlFile, "database-url-file", "", "file holding the database URL")
	command.StringVar(&pgBin, "pg-bin-dir", os.Getenv("DEVICE_AUDIT_PG_BIN_DIR"), "directory with pg_dump and pg_restore")
	if err := command.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "backup":
		databaseURL, err := databaseURL(urlFile)
		if err != nil {
			return err
		}
		manifest, err := backup.Backup(ctx, backup.Options{DatabaseURL: databaseURL, SecretsDir: secrets, ConfigDir: config, StateDir: state,
			OutDir: out, PassphraseFile: passphrase, PGBinDir: pgBin, Log: os.Stderr})
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"backup": out, "created_at": manifest.CreatedAt, "deployment_id": manifest.DeploymentID,
			"schema_version": manifest.Inventory.SchemaVersion, "tables": len(manifest.Inventory.Tables), "model_artifacts": len(manifest.Inventory.Artifacts)})
	case "verify":
		manifest, err := backup.Verify(ctx, backup.VerifyOptions{BackupDir: backupDir, PassphraseFile: passphrase})
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"verified": backupDir, "created_at": manifest.CreatedAt, "deployment_id": manifest.DeploymentID, "schema_version": manifest.Inventory.SchemaVersion})
	case "restore":
		databaseURL, err := databaseURL(urlFile)
		if err != nil {
			return err
		}
		report, err := backup.Restore(ctx, backup.RestoreOptions{BackupDir: backupDir, PassphraseFile: passphrase, DatabaseURL: databaseURL,
			SecretsDir: secrets, ConfigDir: config, StateDir: state, PGBinDir: pgBin, Log: os.Stderr})
		if err != nil {
			return err
		}
		return printJSON(report)
	}
	return errors.New(usage)
}

func databaseURL(file string) (string, error) {
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if value := os.Getenv("DEVICE_AUDIT_DATABASE_URL"); value != "" {
		return value, nil
	}
	return "", errors.New("set DEVICE_AUDIT_DATABASE_URL or --database-url-file")
}

func printJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
