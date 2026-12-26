package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Unpack only the signed snapshot into a new directory under the service's
// private identity ACL. No archive name can choose a destination path.
func unpackWindowsUpdate(dir *os.Root, listed contracts.AgentReleaseFileV1, dest string) error {
	f, err := dir.Open(updateAgentFile)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, listed.Size+1))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != listed.Size || hex.EncodeToString(sum[:]) != listed.SHA256 {
		return contracts.ErrUntrustedAgentRelease
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return contracts.ErrInvalidAgentRelease
	}
	allowed := map[string]int64{
		"device-audit-windows-amd64.zip": contracts.MaxAgentBytesV1,
		"provenance.json":                16 << 10, "provenance.p7s": 64 << 10, "signer.sha256": 64,
		"Distribution.ps1": 256 << 10, "Update-DeviceAudit.ps1": 256 << 10, "Start-AgentUpdate.ps1": 64 << 10,
	}
	if len(archive.File) != len(allowed) {
		return contracts.ErrInvalidAgentRelease
	}
	for _, entry := range archive.File {
		limit, ok := allowed[entry.Name]
		if !ok || !entry.Mode().IsRegular() || entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > uint64(limit) {
			return contracts.ErrInvalidAgentRelease
		}
		delete(allowed, entry.Name)
		if err := extractUpdateFile(entry, filepath.Join(dest, entry.Name), limit); err != nil {
			return err
		}
	}
	return nil
}

func extractUpdateFile(entry *zip.File, path string, limit int64) error {
	src, err := entry.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if n > limit {
		err = contracts.ErrInvalidAgentRelease
	}
	return errors.Join(err, dst.Close())
}
