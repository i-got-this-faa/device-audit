package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
)

const testPassphrase = "a long test passphrase, not a secret"

// proofEnvironment returns the source database URL and the PostgreSQL client
// directory. Without TEST_DATABASE_URL the proof is skipped; with
// DEVICE_AUDIT_RESTORE_PROOF=1 missing client tools fail instead of skipping.
func proofEnvironment(t *testing.T) (string, string) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	binDir := os.Getenv("DEVICE_AUDIT_PG_BIN_DIR")
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := pgBinary(binDir, tool); err != nil {
			if os.Getenv("DEVICE_AUDIT_RESTORE_PROOF") == "1" {
				t.Fatalf("restore proof needs the PostgreSQL client tools: %v", err)
			}
			t.Skipf("PostgreSQL client tools unavailable: %v", err)
		}
	}
	return databaseURL, binDir
}

// scratchDatabase creates an empty database and returns its URL.
func scratchDatabase(t *testing.T, base string) string {
	t.Helper()
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	admin := *parsed
	admin.Path = "/postgres"
	adminDB, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("device_audit_backup_%d", time.Now().UnixNano())
	if _, err := adminDB.Exec(`CREATE DATABASE "` + name + `"`); err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = adminDB.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, name)
		_, _ = adminDB.Exec(`DROP DATABASE IF EXISTS "` + name + `"`)
		adminDB.Close()
	})
	scratch := *parsed
	scratch.Path = "/" + name
	return scratch.String()
}

func openDB(t *testing.T, databaseURL string) *sql.DB {
	t.Helper()
	db, err := database.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// seedDeployment fills the tables the backup must carry: identity and key
// history, evidence and sequence state, rounds with identity-column events,
// audit evidence and two model artifacts.
func seedDeployment(t *testing.T, db *sql.DB) {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, query)
		}
	}
	exec(`INSERT INTO controller_deployments (deployment_id) VALUES ('deployment:restore')`)
	exec(`INSERT INTO console_role_bindings (issuer, subject, role) VALUES ('https://issuer.example', 'admin-1', 'admin')`)
	// A live administrator session and an unconsumed login transaction at backup time.
	exec(`INSERT INTO console_sessions (id_digest,csrf_token,issuer,subject,role,created_at,authenticated_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES (sha256('live-session'::bytea),'csrf','https://issuer.example','admin-1','admin',now(),now(),now(),now()+interval '1 hour',now()+interval '8 hours')`)
	exec(`INSERT INTO console_login_transactions (state_digest,nonce,code_verifier,return_to,created_at,expires_at)
		VALUES (sha256('live-state'::bytea),'n','v','/',now(),now()+interval '1 hour')`)
	for index, device := range []string{"device:one", "device:two"} {
		challenge := strings.Repeat(fmt.Sprintf("%x", index+1), 64)
		key := "ed25519:" + strings.Repeat(fmt.Sprintf("%x", index+3), 64)
		exec(`INSERT INTO enrollment_challenges (deployment_id,id,device_id,signing_key_id,authorization_reference,created_at,expires_at,consumed_at)
			VALUES ('deployment:restore',$1,$2,$3,'authorization:restore','2026-10-24T12:00:00Z','2026-10-24T12:10:00Z','2026-10-24T12:01:00Z')`, challenge, device, key)
		exec(`INSERT INTO device_enrollments (deployment_id,device_id,signing_key_id,public_key,challenge_id,envelope,request_sha256,enrolled_at,last_sequence)
			VALUES ('deployment:restore',$1,$2,decode(repeat('ef',32),'hex'),$3,'{}',decode(repeat('ab',32),'hex'),'2026-10-24T12:01:00Z',$4)`, device, key, challenge, 40+index)
		for sequence := 2; sequence < 6; sequence++ {
			exec(`INSERT INTO device_evidence (deployment_id,device_id,sequence,envelope,payload_bytes,request_sha256,collected_at,received_at)
				VALUES ('deployment:restore',$1,$2,'{"n":1}',$3,decode(repeat('cd',32),'hex'),'2026-10-24T12:02:00Z','2026-10-24T12:02:01Z')`, device, sequence, []byte(fmt.Sprintf("payload %s %d", device, sequence)))
		}
		exec(`INSERT INTO diagnostic_controller_sequences (deployment_id,device_id,last_sequence) VALUES ('deployment:restore',$1,$2)`, device, 7+index)
	}
	exec(`UPDATE device_enrollments SET revoked_at = '2026-10-25T00:00:00Z' WHERE device_id = 'device:two'`)
	exec(`UPDATE device_key_history SET ended_at = '2026-10-25T00:00:00Z', end_reason = 'revoked' WHERE device_id = 'device:two'`)
	for _, version := range []string{"model-1", "model-2"} {
		artifact := bytes.Repeat([]byte(version), 5000)
		sum := sha256.Sum256(artifact)
		exec(`INSERT INTO model_artifacts (deployment_id,model_version,artifact_sha256,manifest,artifact,source_reference,uploaded_at,actor_issuer,actor_subject)
			VALUES ('deployment:restore',$1,$2,'{"v":1}',$3,'source:test','2026-10-26T00:00:00Z','https://issuer.example','admin-1')`, version, sum[:], artifact)
	}
	artifact := bytes.Repeat([]byte("model-1"), 5000)
	sum := sha256.Sum256(artifact)
	exec(`INSERT INTO federated_rounds (deployment_id,round_id,candidate_id,base_model_version,base_model_sha256,opened_at,deadline,record,status)
		VALUES ('deployment:restore','round-1','candidate-1','model-1',$1,'2026-10-27T00:00:00Z','2026-10-28T00:00:00Z','{"round":1}','open')`, sum[:])
	for range 3 {
		exec(`INSERT INTO federated_round_events (deployment_id,round_id,from_status,to_status,reason,at,actor_issuer,actor_subject)
			VALUES ('deployment:restore','round-1',NULL,'open','opened','2026-10-27T00:00:00Z','https://issuer.example','admin-1')`)
	}
	for index := range 2 {
		content := []byte(fmt.Sprintf("audit evidence %d", index))
		contentSum := sha256.Sum256(content)
		exec(`INSERT INTO audit_evidence (deployment_id,evidence_id,kind,schema_version,device_id,source_ref,content,sha256,stored_at,retention_expires_at,actor_issuer,actor_subject)
			VALUES ('deployment:restore',$1,'telemetry','v1','device:one',$2,$3,$4,'2026-10-26T00:00:00Z','2027-10-26T00:00:00Z','https://issuer.example','admin-1')`,
			fmt.Sprintf("evidence-%d", index), fmt.Sprintf("source-%d", index), content, contentSum[:])
	}
}

type host struct {
	secrets, config, state string
}

func newHost(t *testing.T, root string) host {
	t.Helper()
	return host{filepath.Join(root, "secrets"), filepath.Join(root, "config"), filepath.Join(root, "state")}
}

func seedHost(t *testing.T, h host) {
	t.Helper()
	writeTree(t, h.secrets, map[string]string{"ack.key": "ack", "audit.key": "audit", "diagnostic.key": "diagnostic", "relay-node.key": "relay",
		"model-publisher.pub": "publisher", "controller.crt": "cert", "controller.key": "certkey"})
	writeTree(t, h.config, map[string]string{"chain-descriptor.json": "{}", "derp-region.json": "{}", "relay-admission.json": "{}"})
	writeTree(t, h.state, map[string]string{"mesh/identity.json": `{"key":"mesh"}`, "mesh/peers/a": "peer"})
}

func writePassphrase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(path, []byte(testPassphrase+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type fixture struct {
	sourceURL, binDir, passphrase string
	source                        *sql.DB
	host                          host
	backupDir                     string
}

func makeBackup(t *testing.T) fixture {
	t.Helper()
	base, binDir := proofEnvironment(t)
	sourceURL := scratchDatabase(t, base)
	source := openDB(t, sourceURL)
	if _, err := database.Migrate(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, source)
	root := t.TempDir()
	f := fixture{sourceURL: sourceURL, binDir: binDir, passphrase: writePassphrase(t), source: source, host: newHost(t, filepath.Join(root, "source")), backupDir: filepath.Join(root, "backup")}
	seedHost(t, f.host)
	var log bytes.Buffer
	if _, err := Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: f.host.secrets, ConfigDir: f.host.config, StateDir: f.host.state,
		OutDir: f.backupDir, PassphraseFile: f.passphrase, PGBinDir: binDir, Log: &log}); err != nil {
		t.Fatalf("backup: %v\n%s", err, log.String())
	}
	return f
}

func (f fixture) restoreOptions(t *testing.T, targetURL string) (RestoreOptions, host) {
	t.Helper()
	target := newHost(t, filepath.Join(t.TempDir(), "clean"))
	if err := os.MkdirAll(filepath.Dir(target.secrets), 0o700); err != nil {
		t.Fatal(err)
	}
	return RestoreOptions{BackupDir: f.backupDir, PassphraseFile: f.passphrase, DatabaseURL: targetURL, SecretsDir: target.secrets,
		ConfigDir: target.config, StateDir: target.state, PGBinDir: f.binDir,
		// These tests are about the backup itself; the journal has its own tests.
		AcceptMissingJournal: true}, target
}

func assertNothingInstalled(t *testing.T, h host) {
	t.Helper()
	for _, dir := range []string{h.secrets, h.config, h.state} {
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%s exists after a refused restore", dir)
		}
		matches, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), ".*.restoring-*"))
		if len(matches) > 0 {
			t.Errorf("staging left behind: %v", matches)
		}
	}
}

func tableCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestCleanHostRestoreRebuildsVerifiedInventory(t *testing.T) {
	f := makeBackup(t)
	targetURL := scratchDatabase(t, f.sourceURL)
	options, target := f.restoreOptions(t, targetURL)
	var log bytes.Buffer
	options.Log = &log
	report, err := Restore(context.Background(), options)
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, log.String())
	}
	if report.SchemaVersion < 21 || report.Tables < 40 || report.Rows == 0 || len(report.Artifacts) != 2 || report.DeploymentID != "deployment:restore" {
		t.Fatalf("report: %+v", report)
	}
	for _, name := range []string{"ack.key", "audit.key", "diagnostic.key", "relay-node.key", "model-publisher.pub", "controller.key"} {
		want, _ := os.ReadFile(filepath.Join(f.host.secrets, name))
		got, err := os.ReadFile(filepath.Join(target.secrets, name))
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("secret %s not restored: %v", name, err)
		}
	}
	for _, pair := range [][2]string{{f.host.secrets, target.secrets}, {f.host.config, target.config}, {f.host.state, target.state}} {
		if problems := diffEntries(mustScan(pair[0]), mustScan(pair[1])); len(problems) > 0 {
			t.Fatalf("restored files differ: %v", problems)
		}
	}

	restored := openDB(t, targetURL)
	// Independent of the tool's own digests: spot-check the facts that matter.
	var lastSequence, diagnosticSequence, artifacts, keyHistory, events int64
	var ended sql.NullTime
	if err := restored.QueryRow(`SELECT (SELECT last_sequence FROM device_enrollments WHERE device_id='device:one'),
		(SELECT last_sequence FROM diagnostic_controller_sequences WHERE device_id='device:two'),
		(SELECT count(*) FROM model_artifacts WHERE sha256(artifact) = artifact_sha256),
		(SELECT count(*) FROM device_key_history), (SELECT count(*) FROM federated_round_events),
		(SELECT ended_at FROM device_key_history WHERE device_id='device:two')`).Scan(&lastSequence, &diagnosticSequence, &artifacts, &keyHistory, &events, &ended); err != nil {
		t.Fatal(err)
	}
	if lastSequence != 40 || diagnosticSequence != 8 || artifacts != 2 || keyHistory != 2 || events != 3 || !ended.Valid {
		t.Fatalf("restored facts: %d %d %d %d %d %v", lastSequence, diagnosticSequence, artifacts, keyHistory, events, ended)
	}
	// SEC: a restore must not revive console sessions or login transactions that
	// were live when the backup was taken (FIX06S #67).
	var liveSessions, openLogins int
	if err := restored.QueryRow(`SELECT (SELECT count(*) FROM console_sessions WHERE revoked_at IS NULL),
		(SELECT count(*) FROM console_login_transactions WHERE consumed_at IS NULL)`).Scan(&liveSessions, &openLogins); err != nil {
		t.Fatal(err)
	}
	if liveSessions != 0 || openLogins != 0 || report.SessionsRevoked != 1 || report.LoginTransactionsClosed != 1 {
		t.Fatalf("restore revived credentials: sessions=%d logins=%d report=%+v", liveSessions, openLogins, report)
	}
	// The restored identity sequence continues past the highest issued id.
	if _, err := restored.Exec(`INSERT INTO federated_round_events (deployment_id,round_id,from_status,to_status,reason,at,actor_issuer,actor_subject)
		VALUES ('deployment:restore','round-1',NULL,'open','opened','2026-10-27T00:00:00Z','https://issuer.example','admin-1')`); err != nil {
		t.Fatalf("restored identity sequence reissued an id: %v", err)
	}
	// Forward-only migrations see a current schema, so a controller starts without changes.
	if status, err := database.CurrentStatus(context.Background(), restored); err != nil || len(status.Pending) != 0 {
		t.Fatalf("restored schema is not current: %+v %v", status, err)
	}
	// The immutability triggers came back: the restore did not weaken append-only evidence.
	if _, err := restored.Exec(`UPDATE audit_evidence SET source_ref = 'changed'`); err == nil {
		t.Fatal("audit evidence became mutable after restore")
	}
	// A second restore of the same backup into a populated database is refused.
	options2, target2 := f.restoreOptions(t, targetURL)
	if _, err := Restore(context.Background(), options2); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("restore into a populated database: %v", err)
	}
	assertNothingInstalled(t, target2)
}

func TestRestoreFailsExplicitlyForMissingOrInconsistentComponents(t *testing.T) {
	f := makeBackup(t)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(f.backupDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	clone := func(t *testing.T) fixture {
		copyDir := filepath.Join(t.TempDir(), "backup")
		if err := os.Mkdir(copyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		entries, _ := os.ReadDir(f.backupDir)
		for _, entry := range entries {
			if err := os.WriteFile(filepath.Join(copyDir, entry.Name()), read(entry.Name()), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		clone := f
		clone.backupDir = copyDir
		return clone
	}
	// resign rewrites the manifest and signs it with the real passphrase, which
	// models a backup that is authentic but internally inconsistent.
	resign := func(t *testing.T, c fixture, change func(*Manifest)) {
		manifest, err := decodeManifest(read(manifestFile))
		if err != nil {
			t.Fatal(err)
		}
		change(&manifest)
		data, err := encodeManifest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := deriveKeys([]byte(testPassphrase), manifest.KDF)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.backupDir, manifestFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.backupDir, macFile), []byte(keys.sign(data)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name   string
		mutate func(t *testing.T, c fixture)
		want   string
		// refusedAfterRestore marks failures only the restored database can reveal.
		refusedAfterRestore bool
	}{
		{"database component deleted", func(t *testing.T, c fixture) { os.Remove(filepath.Join(c.backupDir, sealedName(componentDatabase))) }, "database is missing", false},
		{"secrets component deleted", func(t *testing.T, c fixture) { os.Remove(filepath.Join(c.backupDir, sealedName(componentSecrets))) }, "secrets is missing", false},
		{"state component deleted", func(t *testing.T, c fixture) { os.Remove(filepath.Join(c.backupDir, sealedName(componentState))) }, "state is missing", false},
		{"manifest deleted", func(t *testing.T, c fixture) { os.Remove(filepath.Join(c.backupDir, manifestFile)) }, "backup is incomplete", false},
		{"signature deleted", func(t *testing.T, c fixture) { os.Remove(filepath.Join(c.backupDir, macFile)) }, "backup is incomplete", false},
		{"database flipped bit", func(t *testing.T, c fixture) {
			path := filepath.Join(c.backupDir, sealedName(componentDatabase))
			data, _ := os.ReadFile(path)
			data[len(data)/2] ^= 1
			os.WriteFile(path, data, 0o600)
		}, "authentication failed", false},
		{"config truncated", func(t *testing.T, c fixture) {
			path := filepath.Join(c.backupDir, sealedName(componentConfig))
			data, _ := os.ReadFile(path)
			os.WriteFile(path, data[:len(data)-5], 0o600)
		}, "config", false},
		{"component replaced by another backup's", func(t *testing.T, c fixture) {
			other := makeBackup(t)
			data, _ := os.ReadFile(filepath.Join(other.backupDir, sealedName(componentSecrets)))
			os.WriteFile(filepath.Join(c.backupDir, sealedName(componentSecrets)), data, 0o600)
		}, "authentication failed", false},
		{"manifest edited without resigning", func(t *testing.T, c fixture) {
			data := read(manifestFile)
			os.WriteFile(filepath.Join(c.backupDir, manifestFile), bytes.Replace(data, []byte(`"deployment_id": "deployment:restore"`), []byte(`"deployment_id": "deployment:other"`), 1), 0o600)
		}, "manifest signature is wrong", false},
		{"unexpected extra file", func(t *testing.T, c fixture) {
			os.WriteFile(filepath.Join(c.backupDir, "notes.txt"), []byte("x"), 0o600)
		}, "unexpected file", false},
		{"secrets lack a required key", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				for index := range m.Components {
					if m.Components[index].Name == componentSecrets {
						var kept []FileEntry
						for _, entry := range m.Components[index].Files {
							if entry.Path != "audit.key" {
								kept = append(kept, entry)
							}
						}
						m.Components[index].Files = kept
					}
				}
			})
		}, "audit.key", false},
		{"inventory promises a row count the dump does not have", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				for index := range m.Inventory.Tables {
					if m.Inventory.Tables[index].Name == "device_evidence" {
						m.Inventory.Tables[index].Rows++
					}
				}
			})
		}, "table device_evidence has 8 rows, backup recorded 9", true},
		{"inventory promises a counter the dump does not have", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				for index := range m.Inventory.Counters {
					if m.Inventory.Counters[index].Table == "device_enrollments" {
						m.Inventory.Counters[index].Max = "999"
					}
				}
			})
		}, "counter device_enrollments.last_sequence", true},
		{"inventory promises a model artifact the dump does not have", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				m.Inventory.Artifacts = append(m.Inventory.Artifacts, ArtifactRecord{DeploymentID: "deployment:restore", ModelVersion: "model-9", SHA256: strings.Repeat("0", 64), Bytes: 1})
			})
		}, "backup recorded 3", true},
		{"inventory promises a different schema version", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				m.Inventory.Migrations = m.Inventory.Migrations[:len(m.Inventory.Migrations)-1]
				m.Inventory.SchemaVersion--
			})
		}, "schema version", true},
		{"inventory promises a table content digest the dump does not have", func(t *testing.T, c fixture) {
			resign(t, c, func(m *Manifest) {
				for index := range m.Inventory.Tables {
					if m.Inventory.Tables[index].Name == "device_key_history" {
						m.Inventory.Tables[index].SHA256 = strings.Repeat("a", 64)
					}
				}
			})
		}, "table device_key_history content digest differs", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := clone(t)
			test.mutate(t, c)
			targetURL := scratchDatabase(t, f.sourceURL)
			options, target := c.restoreOptions(t, targetURL)
			_, err := Restore(context.Background(), options)
			if err == nil {
				t.Fatal("restore of a damaged backup succeeded")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not mention %q", err, test.want)
			}
			assertNothingInstalled(t, target)
			if tables := tableCount(t, openDB(t, targetURL)); tables != 0 {
				t.Fatalf("a refused restore left %d objects in the database", tables)
			}
			if _, err := Verify(context.Background(), VerifyOptions{BackupDir: c.backupDir, PassphraseFile: c.passphrase}); err == nil && !test.refusedAfterRestore {
				t.Fatal("verify accepted a backup that restore refused")
			}
		})
	}

	t.Run("wrong passphrase", func(t *testing.T) {
		wrong := filepath.Join(t.TempDir(), "wrong")
		os.WriteFile(wrong, []byte("another passphrase of length\n"), 0o600)
		options, target := f.restoreOptions(t, scratchDatabase(t, f.sourceURL))
		options.PassphraseFile = wrong
		if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "signature is wrong") {
			t.Fatalf("wrong passphrase: %v", err)
		}
		assertNothingInstalled(t, target)
	})
	t.Run("non-empty target directory", func(t *testing.T) {
		options, _ := f.restoreOptions(t, scratchDatabase(t, f.sourceURL))
		writeTree(t, options.SecretsDir, map[string]string{"existing.key": "x"})
		if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "never overwrites") {
			t.Fatalf("restore over existing secrets: %v", err)
		}
		if data, _ := os.ReadFile(filepath.Join(options.SecretsDir, "existing.key")); string(data) != "x" {
			t.Fatal("existing file was touched")
		}
	})
	t.Run("restore leaves the source backup usable", func(t *testing.T) {
		if _, err := Verify(context.Background(), VerifyOptions{BackupDir: f.backupDir, PassphraseFile: f.passphrase}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestBackupRefusesIncompleteHostAndLeavesNothing(t *testing.T) {
	base, binDir := proofEnvironment(t)
	sourceURL := scratchDatabase(t, base)
	source := openDB(t, sourceURL)
	if _, err := database.Migrate(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, source)
	root := t.TempDir()
	h := newHost(t, root)
	seedHost(t, h)
	os.Remove(filepath.Join(h.secrets, "audit.key"))
	os.RemoveAll(filepath.Join(h.state, "mesh"))
	out := filepath.Join(root, "backup")
	_, err := Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: h.secrets, ConfigDir: h.config, StateDir: h.state, OutDir: out, PassphraseFile: writePassphrase(t), PGBinDir: binDir})
	if err == nil || !strings.Contains(err.Error(), "audit.key") {
		t.Fatalf("incomplete secrets accepted: %v", err)
	}
	seedHost(t, h)
	os.RemoveAll(filepath.Join(h.state, "mesh"))
	_, err = Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: h.secrets, ConfigDir: h.config, StateDir: h.state, OutDir: out, PassphraseFile: writePassphrase(t), PGBinDir: binDir})
	if err == nil || !strings.Contains(err.Error(), "mesh") {
		t.Fatalf("missing mesh identity accepted: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a failed backup left a directory behind")
	}
}

func TestBackupRefusesCorruptModelArtifactAndEmptyDatabase(t *testing.T) {
	base, binDir := proofEnvironment(t)
	root := t.TempDir()
	h := newHost(t, root)
	seedHost(t, h)
	run := func(url string) error {
		_, err := Backup(context.Background(), Options{DatabaseURL: url, SecretsDir: h.secrets, ConfigDir: h.config, StateDir: h.state,
			OutDir: filepath.Join(t.TempDir(), "backup"), PassphraseFile: writePassphrase(t), PGBinDir: binDir})
		return err
	}
	if err := run(scratchDatabase(t, base)); err == nil {
		t.Fatal("an empty, unmigrated database was backed up")
	}
	sourceURL := scratchDatabase(t, base)
	source := openDB(t, sourceURL)
	if _, err := database.Migrate(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, source)
	// A stored digest that does not describe the bytes. Disabling the immutability
	// trigger models storage corruption that bypassed the application.
	for _, statement := range []string{`ALTER TABLE model_artifacts DISABLE TRIGGER model_artifacts_immutable`,
		`UPDATE model_artifacts SET artifact = artifact || '\x00'::bytea WHERE model_version = 'model-2'`} {
		if _, err := source.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(sourceURL); err == nil || !strings.Contains(err.Error(), "model artifact digest") {
		t.Fatalf("corrupt model artifact backed up: %v", err)
	}
}

// TestSnapshotIgnoresWritesAfterItStarts shows the dump and inventory share one
// snapshot: rows committed after the snapshot is exported are in neither.
func TestSnapshotIgnoresWritesAfterItStarts(t *testing.T) {
	base, binDir := proofEnvironment(t)
	sourceURL := scratchDatabase(t, base)
	source := openDB(t, sourceURL)
	if _, err := database.Migrate(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, source)
	ctx := context.Background()
	tx, err := source.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var snapshot string
	if err := tx.QueryRow(`SELECT pg_export_snapshot()`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`UPDATE device_enrollments SET last_sequence = last_sequence + 100`); err != nil {
		t.Fatal(err)
	}
	pgDump, _ := pgBinary(binDir, "pg_dump")
	environment, _ := pgEnvironment(sourceURL)
	var dump bytes.Buffer
	if err := runPG(ctx, pgDump, []string{"--format=custom", "--snapshot=" + snapshot}, environment, nil, &dump); err != nil {
		t.Fatal(err)
	}
	inv, err := collectInventory(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, counter := range inv.Counters {
		if counter.Table == "device_enrollments" && counter.Max != "41" {
			t.Fatalf("inventory saw a write after the snapshot: %+v", counter)
		}
	}
	targetURL := scratchDatabase(t, base)
	pgRestore, _ := pgBinary(binDir, "pg_restore")
	targetEnvironment, _ := pgEnvironment(targetURL)
	if err := runPG(ctx, pgRestore, []string{"--single-transaction", "--exit-on-error", "--dbname=" + environmentValue(targetEnvironment, "PGDATABASE")}, targetEnvironment, bytes.NewReader(dump.Bytes()), io.Discard); err != nil {
		t.Fatal(err)
	}
	var maxSequence int64
	if err := openDB(t, targetURL).QueryRow(`SELECT max(last_sequence) FROM device_enrollments`).Scan(&maxSequence); err != nil || maxSequence != 41 {
		t.Fatalf("dump saw a write after the snapshot: %d %v", maxSequence, err)
	}
}
