// Package backup creates and restores consistent Device Audit backups.
//
// A backup is one directory of sealed files and a signed manifest. The
// PostgreSQL dump is taken from a single exported snapshot, so the inventory in
// the manifest describes exactly the rows in the dump. The secrets, config and
// state directories are archived beside it. Every component is encrypted and
// authenticated under a passphrase the operator keeps apart from the backup.
// A restore verifies all of it, rebuilds an empty database, recomputes the
// inventory, and installs the files only when everything matches.
package backup

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
)

// Options selects what a backup reads and where it writes.
type Options struct {
	DatabaseURL string
	SecretsDir  string
	ConfigDir   string
	StateDir    string
	OutDir      string // must not exist; created with mode 0700
	// JournalDir is the revocation journal directory. When set, the backup
	// records the journal's head, so a restore can refuse a journal that lost
	// entries since. It is read, never copied or changed.
	JournalDir     string
	PassphraseFile string
	PGBinDir       string
	Now            func() time.Time
	Log            io.Writer
}

type countingHash struct {
	h hash.Hash
	n int64
}

func newCountingHash() *countingHash { return &countingHash{h: sha256.New()} }

func (c *countingHash) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.h.Write(p)
}

func (c *countingHash) sum() string { return hex.EncodeToString(c.h.Sum(nil)) }

func logf(w io.Writer, format string, args ...any) {
	if w != nil {
		fmt.Fprintf(w, format+"\n", args...)
	}
}

// sealComponent runs produce into a new sealed file and returns the manifest
// component with its digests filled in.
func sealComponent(dir, name string, aead cipher.AEAD, produce func(io.Writer) error) (Component, error) {
	component := Component{Name: name, File: sealedName(name)}
	file, err := os.OpenFile(filepath.Join(dir, component.File), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return component, err
	}
	cipherHash, plainHash := newCountingHash(), newCountingHash()
	writer, err := newSealWriter(io.MultiWriter(file, cipherHash), aead, name)
	if err != nil {
		file.Close()
		return component, err
	}
	produceErr := produce(io.MultiWriter(writer, plainHash))
	if produceErr == nil {
		produceErr = writer.Close()
	}
	closeErr := file.Close()
	if produceErr != nil {
		return component, produceErr
	}
	if closeErr != nil {
		return component, closeErr
	}
	component.CiphertextSHA256, component.CiphertextBytes = cipherHash.sum(), cipherHash.n
	component.PlaintextSHA256, component.PlaintextBytes = plainHash.sum(), plainHash.n
	return component, nil
}

// Backup writes a complete backup to options.OutDir. On any failure it removes
// the directory, so a partial backup never looks usable.
func Backup(ctx context.Context, options Options) (manifest *Manifest, err error) {
	passphrase, err := readPassphrase(options.PassphraseFile)
	if err != nil {
		return nil, err
	}
	roots := map[string]string{componentSecrets: options.SecretsDir, componentConfig: options.ConfigDir, componentState: options.StateDir}
	for _, name := range componentOrder[1:] {
		if roots[name] == "" {
			return nil, fmt.Errorf("the %s directory is required", name)
		}
		if err := checkRequired(name, roots[name]); err != nil {
			return nil, err
		}
	}
	if options.OutDir == "" {
		return nil, errors.New("an output directory is required")
	}
	pgDump, err := pgBinary(options.PGBinDir, "pg_dump")
	if err != nil {
		return nil, err
	}
	environment, err := pgEnvironment(options.DatabaseURL)
	if err != nil {
		return nil, err
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	if err := os.Mkdir(options.OutDir, 0o700); err != nil {
		return nil, fmt.Errorf("create backup directory (it must not exist): %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(options.OutDir)
		}
	}()

	kdf, err := newKDF()
	if err != nil {
		return nil, err
	}
	keys, err := deriveKeys(passphrase, kdf)
	if err != nil {
		return nil, err
	}
	aead, err := keys.aead()
	if err != nil {
		return nil, err
	}

	db, err := database.Open(ctx, options.DatabaseURL)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin snapshot: %w", err)
	}
	defer tx.Rollback()
	var snapshot string
	if err := tx.QueryRowContext(ctx, `SELECT pg_export_snapshot()`).Scan(&snapshot); err != nil {
		return nil, fmt.Errorf("export snapshot: %w", err)
	}
	var deploymentID string
	if err := tx.QueryRowContext(ctx, `SELECT deployment_id FROM controller_deployments`).Scan(&deploymentID); err != nil {
		return nil, fmt.Errorf("the database has no controller deployment to back up: %w", err)
	}
	// The journal is read after the snapshot exists: it is written before each
	// database commit, so its head is at or past everything the snapshot holds.
	var journalHead *revocationjournal.Head
	if options.JournalDir != "" {
		contents, err := readJournal(options.JournalDir, filepath.Join(options.SecretsDir, "ack.key"))
		if err != nil {
			return nil, err
		}
		if contents.DeploymentID != deploymentID {
			return nil, fmt.Errorf("the revocation journal belongs to deployment %q, not %q", contents.DeploymentID, deploymentID)
		}
		journalHead = &contents.Head
		logf(options.Log, "revocation journal: %d entries, head %d", len(contents.Entries), contents.Head.Seq)
	}
	inventory, err := collectInventory(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := checkStoredDigests(ctx, tx); err != nil {
		return nil, err
	}
	logf(options.Log, "inventory: schema version %d, %d tables, %d model artifacts", inventory.SchemaVersion, len(inventory.Tables), len(inventory.Artifacts))

	manifest = &Manifest{Format: FormatVersion, CreatedAt: now().UTC().Format(time.RFC3339), DeploymentID: deploymentID, KDF: kdf, Inventory: inventory, Journal: journalHead}
	dumpArgs := []string{"--format=custom", "--no-owner", "--no-privileges", "--snapshot=" + snapshot}
	dumped, err := sealComponent(options.OutDir, componentDatabase, aead, func(w io.Writer) error {
		return runPG(ctx, pgDump, dumpArgs, environment, nil, w)
	})
	if err != nil {
		return nil, fmt.Errorf("dump database: %w", err)
	}
	manifest.Components = append(manifest.Components, dumped)
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return nil, err
	}
	logf(options.Log, "database: %d bytes sealed", dumped.CiphertextBytes)

	for _, name := range componentOrder[1:] {
		root := roots[name]
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		var entries []FileEntry
		component, err := sealComponent(options.OutDir, name, aead, func(w io.Writer) error {
			var archiveErr error
			entries, archiveErr = archiveDir(root, w)
			return archiveErr
		})
		if err != nil {
			return nil, fmt.Errorf("archive %s: %w", name, err)
		}
		component.RootMode, component.Files = uint32(info.Mode().Perm()), entries
		if err := checkRequiredEntries(name, entries); err != nil {
			return nil, err
		}
		after, err := scanDir(root)
		if err != nil {
			return nil, err
		}
		if problems := diffEntries(entries, after); len(problems) > 0 {
			return nil, fmt.Errorf("%s directory changed while it was backed up (%s); stop the writer and retry", name, problems[0])
		}
		manifest.Components = append(manifest.Components, component)
		logf(options.Log, "%s: %d entries sealed", name, len(entries))
	}

	data, err := encodeManifest(*manifest)
	if err != nil {
		return nil, err
	}
	// The manifest comes last: a backup without it never validates.
	if err := os.WriteFile(filepath.Join(options.OutDir, manifestFile), data, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(options.OutDir, macFile), []byte(keys.sign(data)+"\n"), 0o600); err != nil {
		return nil, err
	}
	if _, err := Verify(ctx, VerifyOptions{BackupDir: options.OutDir, PassphraseFile: options.PassphraseFile}); err != nil {
		return nil, fmt.Errorf("the new backup failed its own verification: %w", err)
	}
	logf(options.Log, "backup verified: %s", options.OutDir)
	return manifest, nil
}
