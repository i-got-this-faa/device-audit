package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

func TestLocalRetentionKeepPurgeRepeatAndOffline(t *testing.T) {
	source, err := os.ReadFile("retention.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(source, []byte("net/http")) || bytes.Contains(source, []byte("enrollmentClient")) || bytes.Contains(source, []byte("Dial")) {
		t.Fatal("local retention reaches the network")
	}

	t.Run("keep twice", func(t *testing.T) {
		configPath, id, before := writeRetentionFixture(t, false)
		bootstrap := bytes.TrimSpace(mustRead(t, enrollmentBootstrap(t, configPath)))
		first, err := applyLocalRetention(configPath, retentionKeep)
		if err != nil {
			t.Fatal(err)
		}
		second, err := applyLocalRetention(configPath, retentionKeep)
		if err != nil {
			t.Fatal(err)
		}
		if first.Policy != retentionKeep || second.Policy != retentionKeep || first.Keys != retentionRetained || first.Model != retentionRetained || first.QueuedEvidence != retentionRetained {
			t.Fatalf("keep record: %+v then %+v", first, second)
		}
		if !bytes.Equal(before, mustRead(t, keyPath(t, configPath))) {
			t.Fatal("keep removed local keys")
		}
		if !bytes.Equal(bootstrap, bytes.TrimSpace(mustRead(t, enrollmentBootstrap(t, configPath)))) {
			t.Fatal("offline keep changed the bootstrap file")
		}
		assertClass(t, configPath, id, true)
		if _, err := time.Parse(time.RFC3339, second.AppliedAt); err != nil {
			t.Fatal(err)
		}
		decision, err := planReinstall(configPath)
		if err != nil || decision != reinstallResume {
			t.Fatalf("retained reinstall: %s %v", decision, err)
		}
	})

	t.Run("purge twice", func(t *testing.T) {
		configPath, id, before := writeRetentionFixture(t, false)
		if len(before) == 0 {
			t.Fatal("fixture has no key")
		}
		first, err := applyLocalRetention(configPath, retentionPurge)
		if err != nil {
			t.Fatal(err)
		}
		second, err := applyLocalRetention(configPath, retentionPurge)
		if err != nil {
			t.Fatal(err)
		}
		if first.Policy != retentionPurge || second.Keys != retentionPurged || second.Model != retentionPurged || second.QueuedEvidence != retentionPurged {
			t.Fatalf("purge record: %+v then %+v", first, second)
		}
		if _, err := os.Lstat(keyPath(t, configPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("purge left local keys: %v", err)
		}
		assertClass(t, configPath, id, false)
		decision, err := planReinstall(configPath)
		if err != nil || decision != reinstallEnroll {
			t.Fatalf("purged reinstall: %s %v", decision, err)
		}
		if _, err := applyLocalRetention(configPath, retentionKeep); err == nil || !strings.Contains(err.Error(), "cannot be restored") {
			t.Fatalf("keep after purge: %v", err)
		}
	})
}

func TestLocalRetentionRefusesRunningWorkerAndForeignFiles(t *testing.T) {
	configPath, _, _ := writeRetentionFixture(t, false)
	cfg := readRetentionConfig(t, configPath)
	queued := filepath.Join(cfg.EvidenceDir, "spool-0000000000000002.json")
	lock, err := os.OpenFile(filepath.Join(cfg.EvidenceDir, "spool.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockSpoolFile(lock); err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := applyLocalRetention(configPath, retentionPurge); err == nil || !strings.Contains(err.Error(), "worker still running") {
		t.Fatalf("running worker: %v", err)
	}
	if _, err := os.Stat(queued); err != nil {
		t.Fatal("uninstall changed the queue while a worker held the spool lock")
	}
	if _, err := os.Stat(retentionPath(configPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote a retention record while a worker was running")
	}

	lock.Close()
	foreign := filepath.Join(cfg.EvidenceDir, "notes.txt")
	if err := os.WriteFile(foreign, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRetention(configPath, retentionPurge); err == nil || !strings.Contains(err.Error(), "not an endpoint file") {
		t.Fatalf("foreign file: %v", err)
	}
	if _, err := os.Stat(keyPath(t, configPath)); err != nil {
		t.Fatal("refused purge removed local keys")
	}

	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "model")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(other, "manifest.json")
	for _, name := range []string{"manifest.json", "artifact.json", "publisher.pem", "evaluation.json"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Inference.ManifestFile = outside
	cfg.Inference.ArtifactFile = filepath.Join(other, "artifact.json")
	cfg.Inference.PublisherKeyFile = filepath.Join(other, "publisher.pem")
	cfg.Inference.EvaluationFile = filepath.Join(other, "evaluation.json")
	rewritten := filepath.Join(filepath.Dir(configPath), "service.json")
	writeJSON(t, rewritten, cfg)
	if _, err := applyLocalRetention(rewritten, retentionPurge); err == nil || !strings.Contains(err.Error(), "model directory") {
		t.Fatalf("model path: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("refused purge removed another application's model file")
	}
	if _, err := os.Stat(keyPath(t, rewritten)); err != nil {
		t.Fatal("refused model purge removed local keys")
	}
}

func TestPurgeAcceptsOnlyUpdaterDownloads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string // a trailing slash marks a directory
		ok    bool
	}{
		{"after an update", []string{"update/"}, true},
		{"interrupted update", []string{"update/agent", "update/agent.part", "update/request.json", "update/request.json.new", "update/package-123/provenance.json"}, true},
		{"foreign file", []string{"update/notes.txt"}, false},
		{"foreign directory", []string{"update/photos/"}, false},
		{"download name used by a directory", []string{"update/agent/"}, false},
		{"update is a file", []string{"update"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configPath, _, _ := writeRetentionFixture(t, false)
			state := readRetentionConfig(t, configPath).StateDir
			for _, name := range tc.paths {
				path := filepath.Join(state, name)
				if strings.HasSuffix(name, "/") {
					if err := os.MkdirAll(path, 0o700); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := applyLocalRetention(configPath, retentionPurge)
			_, keyErr := os.Stat(keyPath(t, configPath))
			if tc.ok && (err != nil || !errors.Is(keyErr, os.ErrNotExist)) {
				t.Fatalf("purge refused updater files: %v, keys %v", err, keyErr)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "not an endpoint file") || keyErr != nil) {
				t.Fatalf("purge accepted a foreign entry: %v, keys %v", err, keyErr)
			}
		})
	}
}

func TestPurgeRemovesRotationJournalWithKeys(t *testing.T) {
	configPath, _, _ := writeRetentionFixture(t, false)
	cfg := readRetentionConfig(t, configPath)
	payload := []byte("sealed-journal")
	var purged []string
	for _, name := range []string{rotationJournalFile, rotationJournalTemp, keyFile + ".tmp", receiptFile + ".tmp"} {
		path := filepath.Join(cfg.StateDir, name)
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		purged = append(purged, path)
	}
	keptPath, _, _ := writeRetentionFixture(t, false)
	keptJournal := filepath.Join(readRetentionConfig(t, keptPath).StateDir, rotationJournalFile)
	if err := os.WriteFile(keptJournal, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRetention(keptPath, retentionKeep); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(keptJournal); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("keep changed the rotation journal: %v %q", err, got)
	}
	if _, err := applyLocalRetention(configPath, retentionPurge); err != nil {
		t.Fatal(err)
	}
	purged = append(purged, keyPath(t, configPath))
	for _, path := range purged {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("purge left %s: %v", path, err)
		}
	}
	decision, err := planReinstall(configPath)
	if err != nil || decision != reinstallEnroll {
		t.Fatalf("reinstall after purged journal: %s %v", decision, err)
	}
}

func TestRetentionHoldsSpoolLockUntilFinished(t *testing.T) {
	configPath, _, _ := writeRetentionFixture(t, false)
	cfg := readRetentionConfig(t, configPath)
	lockPath := filepath.Join(cfg.EvidenceDir, "spool.lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	held, created, err := holdStoppedWorkerLock(cfg.EvidenceDir)
	if err != nil || held == nil || !created {
		t.Fatalf("created lock: file=%v created=%v err=%v", held, created, err)
	}
	other, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if lockSpoolFile(other) == nil {
		t.Fatal("a second worker acquired the spool lock")
	}
	other.Close()
	held.Close()
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	if _, err := applyLocalRetention(configPath, retentionPurge); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary spool lock remained: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.EvidenceDir, "service.log")); err != nil {
		t.Fatal(err)
	}
}

func TestInstallRootForImage(t *testing.T) {
	slot := "release-" + strings.Repeat("ab", 16)
	image := filepath.Join("Program Files", "DeviceAudit", slot, "endpoint-agent.exe")
	root := installRootForImage(image)
	if filepath.Base(root) != "DeviceAudit" {
		t.Fatalf("release slot root: %s", root)
	}
	plain := filepath.Join("Program Files", "DeviceAudit", "endpoint-agent.exe")
	if filepath.Base(installRootForImage(plain)) != "DeviceAudit" {
		t.Fatal(installRootForImage(plain))
	}
	if filepath.Base(filepath.Join(installRootForImage(plain), "model")) != "model" {
		t.Fatal("model directory")
	}
}

func TestReinstallCannotReviveServerRetiredAdmission(t *testing.T) {
	configPath, id, before := writeRetentionFixture(t, false)
	cfg := readRetentionConfig(t, configPath)
	if err := recordAdmissionEnded(cfg.EvidenceDir); err != nil {
		t.Fatal(err)
	}
	if err := finishDelivery(cfg.EvidenceDir, fmt.Errorf("spool sequence 2 retained: %w", errAdmissionEnded), t.Logf); !errors.Is(err, errAdmissionEnded) {
		t.Fatal(err)
	}
	marker := mustRead(t, filepath.Join(cfg.EvidenceDir, admissionEndedFile))
	if bytes.Contains(marker, []byte("device:")) || bytes.Contains(marker, []byte(id.signing.Seed())) {
		t.Fatal("admission ended record contains a device identifier or key")
	}
	if _, err := planReinstall(configPath); !errors.Is(err, errAdmissionEnded) {
		t.Fatalf("reinstall of a server-ended identity: %v", err)
	}
	kept, err := applyLocalRetention(configPath, retentionKeep)
	if err != nil || kept.Policy != retentionKeep {
		t.Fatalf("keep of an ended identity: %+v %v", kept, err)
	}
	if !bytes.Equal(before, mustRead(t, keyPath(t, configPath))) || !bytes.Equal(marker, mustRead(t, filepath.Join(cfg.EvidenceDir, admissionEndedFile))) {
		t.Fatal("keep cleared the ended identity")
	}
	called := false
	err = runServicePipelineWithInference(context.Background(), cfg, func(telemetry.SamplingConfig) telemetry.Scheduler {
		called = true
		return telemetry.Scheduler{}
	}, t.Logf, nil)
	if !errors.Is(err, errAdmissionEnded) || called {
		t.Fatalf("collection resumed after server-ended admission: called=%v err=%v", called, err)
	}
	if !serviceShouldStopCleanly(err) {
		t.Fatal("ended admission would be restarted as a pipeline failure")
	}

	blockedDir := t.TempDir()
	if err := finishDelivery(blockedDir, fmt.Errorf("wrap: %w", errDeliveryBlocked), t.Logf); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(blockedDir, admissionEndedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a blocked delivery ended admission")
	}

	purgedPath, purgedID, _ := writeRetentionFixture(t, true)
	if _, err := applyLocalRetention(purgedPath, retentionPurge); err != nil {
		t.Fatal(err)
	}
	decision, err := planReinstall(purgedPath)
	if err != nil || decision != reinstallEnroll {
		t.Fatalf("purged ended identity: %s %v", decision, err)
	}
	assertNoPrivateMaterial(t, purgedID, bytes.Join(remainingBytes(t, purgedPath), nil))
	if _, err := os.Stat(filepath.Join(readRetentionConfig(t, purgedPath).EvidenceDir, admissionEndedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("purge left the ended-admission marker beside a new enrollment")
	}
}

func writeRetentionFixture(t *testing.T, ended bool) (string, *identity, []byte) {
	t.Helper()
	store, identityPath, id, _ := admittedStore(t)
	cfg := testServiceConfig(t, identityPath)
	model, err := endpointModelDir()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(model) != "model" || filepath.Dir(model) != filepath.Dir(resolved) {
		t.Fatalf("refusing to seed a model directory outside the test image: %s", model)
	}
	if err := os.RemoveAll(model); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(model, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(model) })
	for _, name := range []string{"manifest.json", "artifact.json", "publisher.pem", "evaluation.json"} {
		if err := os.WriteFile(filepath.Join(model, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Inference = &inferenceConfig{
		ManifestFile: filepath.Join(model, "manifest.json"), ArtifactFile: filepath.Join(model, "artifact.json"),
		PublisherKeyFile: filepath.Join(model, "publisher.pem"), EvaluationFile: filepath.Join(model, "evaluation.json"),
		EvaluationSHA256: strings.Repeat("ab", 32),
	}
	bootstrap := filepath.Join(t.TempDir(), "bootstrap.json")
	if err := os.WriteFile(bootstrap, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := "https://127.0.0.1:9"
	cfg.Enrollment = &serviceEnrollment{Origin: origin, BootstrapFile: bootstrap}
	if err := os.WriteFile(filepath.Join(identityPath, "inference-slot-1-manifest.json"), []byte("slot"), 0o600); err != nil ||
		os.WriteFile(filepath.Join(identityPath, "mesh-address"), []byte("127.0.0.1:1"), 0o600) != nil ||
		os.WriteFile(filepath.Join(identityPath, "diagnostic-active.json"), []byte("job"), 0o600) != nil ||
		os.WriteFile(filepath.Join(identityPath, "federated-update-"+strings.Repeat("ab", 32)+".json"), []byte("update"), 0o600) != nil {
		t.Fatal("seed identity files")
	}
	if err := os.WriteFile(filepath.Join(cfg.EvidenceDir, "spool-0000000000000002.json"), []byte("queued"), 0o600); err != nil ||
		os.WriteFile(filepath.Join(cfg.EvidenceDir, "service.log"), []byte("started\n"), 0o600) != nil ||
		os.WriteFile(filepath.Join(cfg.EvidenceDir, "sampling-report-20060102T150405.000000000Z.json"), []byte("{}"), 0o600) != nil ||
		os.WriteFile(filepath.Join(cfg.EvidenceDir, "spool.lock"), nil, 0o600) != nil {
		t.Fatal("seed evidence files")
	}
	if ended {
		if err := recordAdmissionEnded(cfg.EvidenceDir); err != nil {
			t.Fatal(err)
		}
	}
	store.close()
	root := t.TempDir()
	configPath := filepath.Join(root, "service.json")
	writeJSON(t, configPath, cfg)
	return configPath, id, mustRead(t, filepath.Join(identityPath, keyFile))
}

func readRetentionConfig(t *testing.T, configPath string) serviceConfig {
	t.Helper()
	cfg, err := loadServiceConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func keyPath(t *testing.T, configPath string) string {
	t.Helper()
	return filepath.Join(readRetentionConfig(t, configPath).StateDir, keyFile)
}

func enrollmentBootstrap(t *testing.T, configPath string) string {
	t.Helper()
	cfg := readRetentionConfig(t, configPath)
	if cfg.Enrollment == nil {
		t.Fatal("missing enrollment")
	}
	return cfg.Enrollment.BootstrapFile
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertClass(t *testing.T, configPath string, id *identity, kept bool) {
	t.Helper()
	cfg := readRetentionConfig(t, configPath)
	record := mustRead(t, retentionPath(configPath))
	if bytes.Contains(record, []byte("device:")) || bytes.Contains(record, id.signing.Seed()) || bytes.Contains(record, id.network.Bytes()) {
		t.Fatal("retention record contains a device identifier or key")
	}
	var decoded localRetentionRecord
	if json.Unmarshal(record, &decoded) != nil || decoded.validate() != nil {
		t.Fatalf("retention record: %s", record)
	}
	queued := filepath.Join(cfg.EvidenceDir, "spool-0000000000000002.json")
	model := cfg.Inference.ManifestFile
	slot := filepath.Join(cfg.StateDir, "inference-slot-1-manifest.json")
	logPath := filepath.Join(cfg.EvidenceDir, "service.log")
	for _, path := range []string{queued, model, slot} {
		_, err := os.Stat(path)
		if kept && err != nil {
			t.Fatalf("keep removed %s: %v", path, err)
		}
		if !kept && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("purge left %s: %v", path, err)
		}
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("service log: %v", err)
	}
	if !kept {
		assertNoPrivateMaterial(t, id, bytes.Join(remainingBytes(t, configPath), nil))
		if _, err := os.Stat(filepath.Join(cfg.EvidenceDir, "spool.lock")); err != nil {
			t.Fatalf("purge removed the evidence spool lock: %v", err)
		}
	}
}

func remainingBytes(t *testing.T, configPath string) [][]byte {
	t.Helper()
	cfg := readRetentionConfig(t, configPath)
	var found [][]byte
	for _, dir := range []string{cfg.StateDir, cfg.EvidenceDir, filepath.Dir(cfg.Inference.ManifestFile), filepath.Dir(configPath)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			found = append(found, mustRead(t, filepath.Join(dir, entry.Name())))
		}
	}
	return found
}
