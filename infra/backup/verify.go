package backup

import (
	"archive/tar"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// VerifyOptions selects a backup to check without touching any database.
type VerifyOptions struct {
	BackupDir      string
	PassphraseFile string
}

// verified is a backup whose manifest, digests and contents have all been
// checked with the operator's passphrase.
type verified struct {
	dir      string
	manifest Manifest
	aead     cipher.AEAD
}

// Verify checks that a backup is complete, authentic and decryptable: the
// manifest signature, every component digest, every component's contents, and
// the presence of every required file. It reads no database.
func Verify(ctx context.Context, options VerifyOptions) (*Manifest, error) {
	backup, err := openBackup(ctx, options)
	if err != nil {
		return nil, err
	}
	return &backup.manifest, nil
}

func openBackup(ctx context.Context, options VerifyOptions) (*verified, error) {
	passphrase, err := readPassphrase(options.PassphraseFile)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(options.BackupDir, manifestFile))
	if err != nil {
		return nil, fmt.Errorf("backup is incomplete: %w", err)
	}
	signature, err := os.ReadFile(filepath.Join(options.BackupDir, macFile))
	if err != nil {
		return nil, fmt.Errorf("backup is incomplete: %w", err)
	}
	// The salt is needed before the signature can be checked, so read it from
	// the unauthenticated manifest. A forged salt only yields a signature
	// mismatch below.
	preliminary, err := decodeManifest(data)
	if err != nil {
		return nil, err
	}
	keys, err := deriveKeys(passphrase, preliminary.KDF)
	if err != nil {
		return nil, err
	}
	if !keys.verify(data, string(signature)) {
		return nil, errors.New("manifest signature is wrong: the passphrase is incorrect or the manifest was altered")
	}
	manifest := preliminary
	aead, err := keys.aead()
	if err != nil {
		return nil, err
	}

	expected := map[string]bool{manifestFile: true, macFile: true}
	for _, component := range manifest.Components {
		expected[component.File] = true
	}
	entries, err := os.ReadDir(options.BackupDir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, fmt.Errorf("backup directory holds an unexpected file %q", entry.Name())
		}
	}
	for _, name := range componentOrder {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		component, _ := manifest.component(name)
		if err := verifyComponent(options.BackupDir, component, aead); err != nil {
			return nil, err
		}
	}
	if err := verifyInventoryShape(manifest.Inventory); err != nil {
		return nil, err
	}
	return &verified{dir: options.BackupDir, manifest: manifest, aead: aead}, nil
}

func verifyInventoryShape(inv Inventory) error {
	if inv.SchemaVersion < 1 || len(inv.Migrations) == 0 || inv.Migrations[len(inv.Migrations)-1].Version != inv.SchemaVersion {
		return errors.New("manifest inventory has no consistent schema version")
	}
	if len(inv.Tables) == 0 {
		return errors.New("manifest inventory lists no tables")
	}
	return nil
}

func verifyComponent(dir string, component Component, aead cipher.AEAD) error {
	path := filepath.Join(dir, component.File)
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("backup component %s is missing: %w", component.Name, err)
	}
	defer file.Close()
	cipherHash := newCountingHash()
	reader := io.TeeReader(file, cipherHash)
	plainHash := newCountingHash()
	var contents []FileEntry
	switch component.Name {
	case componentDatabase:
		magic := &prefixCapture{limit: 5}
		if _, err := openSealed(reader, aead, component.Name, io.MultiWriter(plainHash, magic)); err != nil {
			return err
		}
		if string(magic.data) != "PGDMP" {
			return errors.New("database component is not a PostgreSQL custom-format dump")
		}
	default:
		pipeReader, pipeWriter := io.Pipe()
		scanned := make(chan error, 1)
		go func() {
			entries, err := scanTar(pipeReader)
			contents = entries
			_, _ = io.Copy(io.Discard, pipeReader)
			scanned <- err
		}()
		_, openErr := openSealed(reader, aead, component.Name, io.MultiWriter(plainHash, pipeWriter))
		_ = pipeWriter.CloseWithError(openErr)
		scanErr := <-scanned
		if openErr != nil {
			return openErr
		}
		if scanErr != nil {
			return fmt.Errorf("component %s archive: %w", component.Name, scanErr)
		}
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return err
	}
	if cipherHash.sum() != component.CiphertextSHA256 || cipherHash.n != component.CiphertextBytes {
		return fmt.Errorf("backup component %s does not match the manifest (file replaced, truncated or corrupted)", component.Name)
	}
	if plainHash.sum() != component.PlaintextSHA256 || plainHash.n != component.PlaintextBytes {
		return fmt.Errorf("backup component %s decrypts to different content than the manifest records", component.Name)
	}
	if component.Name != componentDatabase {
		if problems := diffEntries(component.Files, contents); len(problems) > 0 {
			return fmt.Errorf("backup component %s contents differ from the manifest: %s", component.Name, problems[0])
		}
		if err := checkRequiredEntries(component.Name, component.Files); err != nil {
			return err
		}
	}
	return nil
}

type prefixCapture struct {
	data  []byte
	limit int
}

func (p *prefixCapture) Write(b []byte) (int, error) {
	if room := p.limit - len(p.data); room > 0 {
		if len(b) < room {
			room = len(b)
		}
		p.data = append(p.data, b[:room]...)
	}
	return len(b), nil
}

// scanTar lists a tar archive and hashes each file without writing it anywhere.
func scanTar(in io.Reader) ([]FileEntry, error) {
	reader := tar.NewReader(in)
	var entries []FileEntry
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		entry := FileEntry{Path: header.Name, Mode: uint32(os.FileMode(header.Mode).Perm())}
		switch header.Typeflag {
		case tar.TypeDir:
			entry.Path = strings.TrimSuffix(entry.Path, "/")
			entry.Type = "dir"
		case tar.TypeReg:
			entry.Type = "file"
			digest := sha256.New()
			copied, err := io.Copy(digest, io.LimitReader(reader, maxFileBytes+1))
			if err != nil {
				return nil, err
			}
			entry.Size, entry.SHA256 = copied, hex.EncodeToString(digest.Sum(nil))
		default:
			return nil, fmt.Errorf("entry %q has unsupported type %q", header.Name, string(header.Typeflag))
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}
