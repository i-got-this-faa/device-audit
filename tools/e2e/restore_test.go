//go:build linux

package e2e

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// pgBinDir finds the directory holding pg_dump and pg_restore.
func pgBinDir(t testing.TB) string {
	t.Helper()
	if dir := os.Getenv("DEVICE_AUDIT_PG_BIN_DIR"); dir != "" {
		return dir
	}
	if dirs, _ := filepath.Glob("/usr/lib/postgresql/*/bin"); len(dirs) > 0 {
		sort.Strings(dirs)
		return dirs[len(dirs)-1]
	}
	path, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Fatal("pg_dump is required for the backup journey; set DEVICE_AUDIT_PG_BIN_DIR")
	}
	return filepath.Dir(path)
}

// restoreStack backs up s with the real backup binary, verifies the backup,
// restores it into an empty database and empty directories, and returns a stack
// that serves the restored deployment on the same ports. The caller has stopped
// s's controller, and s's relay keeps serving both.
func restoreStack(t *testing.T, s *stack) *stack {
	t.Helper()
	bin := pgBinDir(t)
	passphrase := filepath.Join(s.root, "backup-passphrase")
	writeFile(t, passphrase, []byte("e2e-passphrase-long-enough-0123456789"), 0o600)
	urlFile := filepath.Join(s.root, "database-url")
	writeFile(t, urlFile, []byte(s.dbURL), 0o600)
	must(t, os.MkdirAll(filepath.Join(s.root, "backups"), 0o700))
	backupDir := filepath.Join(s.root, "backups", "one")
	s.run(s.bins.backup, nil, "backup", "--out", backupDir, "--secrets-dir", s.secrets, "--config-dir", s.config, "--state-dir", s.state,
		"--passphrase-file", passphrase, "--database-url-file", urlFile, "--pg-bin-dir", bin, "--journal-dir", s.journal)
	s.run(s.bins.backup, nil, "verify", "--backup", backupDir, "--passphrase-file", passphrase)

	// A wrong passphrase must stop the restore before it touches the database.
	wrong := filepath.Join(s.root, "wrong-passphrase")
	writeFile(t, wrong, []byte("a-different-passphrase-0123456789"), 0o600)
	if _, _, err := s.exec(s.bins.backup, nil, nil, "verify", "--backup", backupDir, "--passphrase-file", wrong); err == nil {
		t.Fatal("backup verified under the wrong passphrase")
	}

	r := &stack{t: t, bins: s.bins, procs: map[string]*proc{}, controllerPort: s.controllerPort, relayPort: s.relayPort,
		controllerCert: s.controllerCert, relayCert: s.relayCert, meshKey: s.meshKey, github: s.github, trustFile: s.trustFile, admin: s.admin}
	r.root = filepath.Join(s.root, "restored")
	r.logs = filepath.Join(r.root, "logs")
	r.secrets, r.config, r.state = filepath.Join(r.root, "secrets"), filepath.Join(r.root, "config"), filepath.Join(r.root, "state")
	// The restored controller continues the journal the old one wrote.
	r.journal = s.journal
	must(t, os.MkdirAll(r.logs, 0o700))
	parsed, err := url.Parse(s.dbURL)
	must(t, err)
	r.createDatabase(strings.TrimSuffix(s.dbURL, parsed.Path), "restored")
	restoreURL := filepath.Join(r.root, "database-url")
	writeFile(t, restoreURL, []byte(r.dbURL), 0o600)
	out := s.run(s.bins.backup, nil, "restore", "--backup", backupDir, "--secrets-dir", r.secrets, "--config-dir", r.config, "--state-dir", r.state,
		"--passphrase-file", passphrase, "--database-url-file", restoreURL, "--pg-bin-dir", bin, "--journal-dir", s.journal)
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("restore report is not JSON: %v: %s", err, out)
	}
	t.Cleanup(r.shutdown)
	return r
}
