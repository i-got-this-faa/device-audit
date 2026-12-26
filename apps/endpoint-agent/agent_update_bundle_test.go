package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestWindowsUpdateUnpacksOnlyPinnedPackage(t *testing.T) {
	for _, tc := range []struct {
		name, entry string
		tamper      bool
	}{
		{"valid", "Start-AgentUpdate.ps1", false},
		{"duplicate", "Distribution.ps1", false},
		{"traversal", "../Start-AgentUpdate.ps1", false},
		{"different case", "start-agentupdate.ps1", false},
		{"changed since download", "Start-AgentUpdate.ps1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			for _, name := range []string{"device-audit-windows-amd64.zip", "Distribution.ps1", "Update-DeviceAudit.ps1", "provenance.json", "provenance.p7s", "signer.sha256", tc.entry} {
				f, err := w.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte(name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(buf.Bytes())
			listed := contracts.AgentReleaseFileV1{Target: "windows-amd64", Size: int64(buf.Len()), SHA256: hex.EncodeToString(sum[:])}
			if tc.tamper {
				buf.Bytes()[0] ^= 1
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if err := root.WriteFile(updateAgentFile, buf.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			stage := t.TempDir()
			err = unpackWindowsUpdate(root, listed, stage)
			if tc.name != "valid" {
				if err == nil {
					t.Fatal("accepted invalid package")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(stage, tc.entry))
			if err != nil || string(got) != tc.entry {
				t.Fatalf("launcher %q: %v", got, err)
			}
		})
	}
}
