package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/backup"
	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

// OPS02 #63: a clean-host disaster recovery drill. A source deployment holds
// identity, counters, a federated round, signed manifests, anchor receipt state,
// a retired device and evidence. It is backed up, a clean host is rebuilt from
// that backup alone, and the recovered controller must refuse replayed evidence
// and the retired device. The endpoints are signed fixture endpoints, not real
// devices.

const drillPassphrase = "drill passphrase, sixteen bytes or more"

func drillTools(t *testing.T) string {
	t.Helper()
	binDir := os.Getenv("DEVICE_AUDIT_PG_BIN_DIR")
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := backupBinary(binDir, tool); err != nil {
			if os.Getenv("DEVICE_AUDIT_RESTORE_PROOF") == "1" {
				t.Fatalf("the disaster recovery drill needs the PostgreSQL client tools: %v", err)
			}
			t.Skipf("PostgreSQL client tools unavailable: %v", err)
		}
	}
	return binDir
}

func backupBinary(dir, name string) (string, error) {
	if dir != "" {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err != nil {
			return "", err
		}
		return path, nil
	}
	return exec.LookPath(name)
}

func writeDrillTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func emptyDrillDatabase(t *testing.T, baseURL string) string {
	t.Helper()
	parsed, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	admin := *parsed
	admin.Path = "/postgres"
	adminDB, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("device_audit_drill_%d", time.Now().UnixNano())
	if _, err := adminDB.Exec(`CREATE DATABASE "` + name + `"`); err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = adminDB.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, name)
		_, _ = adminDB.Exec(`DROP DATABASE IF EXISTS "` + name + `"`)
		adminDB.Close()
	})
	parsed.Path = "/" + name
	return parsed.String()
}

type drillEndpoint struct {
	id, keyID, peer string
	signing         ed25519.PrivateKey
}

func (b *anchorBed) drillEvidence(t *testing.T, d drillEndpoint, sequence uint64, payload []byte) contracts.EvidenceEnvelopeV1 {
	t.Helper()
	issued := b.clock.Now().UTC()
	e := contracts.EvidenceEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EvidenceEnvelopeV1Version, DeploymentID: b.repo.deploymentID,
		DeviceID: d.id, SigningKeyID: d.keyID, Sequence: sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(time.Hour).Format(time.RFC3339)},
		PayloadSchemaVersion: contracts.TelemetryV2Version}
	setMeshTestPayload(&e, payload)
	signMeshTestEvidence(t, &e, d.signing)
	return e
}

func TestDisasterRecoveryDrillRebuildsACleanHostThatRefusesReplayAndRetiredDevices(t *testing.T) {
	binDir := drillTools(t)
	ctx := context.Background()
	b := newAnchorTestBed(t)
	baseURL := os.Getenv("TEST_DATABASE_URL")

	// Source deployment: a second endpoint, a retired endpoint, a round, an
	// anchor with receipt state.
	keysA := b.devices[b.device]
	keyIDA, err := contracts.SigningKeyIDV1(keysA.signing.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	endpointA := drillEndpoint{id: b.device, keyID: keyIDA, peer: hex.EncodeToString(keysA.networkPublic[:]), signing: keysA.signing}
	b.enrollmentTestBed.session, b.enrollmentTestBed.csrf = b.addSession(t, "admin:drill", auth.RoleAdmin, 0)
	bm := enrollMeshTestDevice(t, b.enrollmentTestBed, "device:dr-b")
	retired := enrollMeshTestDevice(t, b.enrollmentTestBed, "device:dr-retired")
	endpointB := drillEndpoint{id: bm.id, keyID: bm.keyID, peer: bm.peer, signing: bm.signing}
	endpointRetired := drillEndpoint{id: retired.id, keyID: retired.keyID, peer: retired.peer, signing: retired.signing}
	next := map[string]uint64{}
	send := func(repo *PostgresRepository, d drillEndpoint, sequence uint64) error {
		_, err := repo.AcceptEvidence(ctx, b.drillEvidence(t, d, sequence, meshTestTelemetry(t, d.id, b.clock.Now())))
		return err
	}
	for _, d := range []drillEndpoint{endpointB, endpointRetired} {
		for sequence := contracts.FirstEvidenceSequenceV1; sequence < contracts.FirstEvidenceSequenceV1+3; sequence++ {
			if err := send(b.repo, d, sequence); err != nil {
				t.Fatalf("seed %s seq %d: %v", d.id, sequence, err)
			}
			next[d.id] = sequence + 1
		}
	}
	if _, _, err := b.repo.RetireDevice(ctx, DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: retired.id, ReasonReference: "decommission:drill"},
		"https://id.example.test", "admin:drill"); err != nil {
		t.Fatal(err)
	}
	actor := federated.Actor{Issuer: "https://id.example.test", Subject: "admin:drill"}
	roundArtifact := []byte("synthetic model bytes drill")
	roundModel := b.registryBed.manifest(t, b.publisher, "baseline.drill", roundArtifact, contracts.ModelPurposeTraining, contracts.ModelPurposeInference)
	if _, _, err := b.repo.PutModelArtifact(ctx, upload(roundModel, roundArtifact), b.publisher.Public().(ed25519.PublicKey), contracts.ModelActorV1(actor)); err != nil {
		t.Fatal(err)
	}
	now := b.clock.Now()
	if _, _, err := b.repo.OpenRound(ctx, contracts.FederatedRoundV1{SchemaVersion: contracts.FederatedRoundV1Version, DeploymentID: b.repo.deploymentID, RoundID: "round:drill",
		CandidateID: "candidate:drill", BaseModelVersion: roundModel.ModelVersion, BaseModelSHA256: roundModel.ArtifactSHA256, FeatureVersion: roundModel.FeatureVersion,
		ParameterCount: roundModel.ParameterCount, OpenedAt: formatRoundTime(now), Deadline: formatRoundTime(now.Add(time.Hour)), MinParticipants: 2,
		Participants: []contracts.FederatedParticipantV1{{DeviceID: endpointA.id, SigningKeyID: endpointA.keyID, Eligibility: "eligible"},
			{DeviceID: endpointB.id, SigningKeyID: endpointB.keyID, Eligibility: "eligible"}}}, actor); err != nil {
		t.Fatal(err)
	}
	anchorer, store := b.anchorer(t)
	if _, err := anchorer.Submit(ctx, b.first.Commitment, anchorActor); err != nil {
		t.Fatal(err)
	}
	tracker, err := audit.NewReceiptTracker(anchorTestDeployment(), store, newReceiptTestNode(), newReceiptTestNode(), b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if err := tracker.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if rows := b.count(t, "audit_anchor_receipts"); rows == 0 {
		t.Fatal("the source holds no receipt observation to recover")
	}

	// Back up the source host, then let the source accept one more sample the
	// backup cannot hold.
	root := t.TempDir()
	secrets, config, state := filepath.Join(root, "src", "secrets"), filepath.Join(root, "src", "config"), filepath.Join(root, "src", "state")
	// A real acknowledgement key: the revocation journal's MAC key derives from it.
	_, ackPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ackDER, err := x509.MarshalPKCS8PrivateKey(ackPrivate)
	if err != nil {
		t.Fatal(err)
	}
	journalKey, err := revocationjournal.DeriveKey(ackPrivate)
	if err != nil {
		t.Fatal(err)
	}
	journalDir := filepath.Join(root, "journal")
	journal, err := revocationjournal.Open(revocationjournal.Options{Dir: journalDir, Key: journalKey, DeploymentID: b.repo.deploymentID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	b.repo.UseRevocationJournal(journal)
	if _, err := journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint}); err != nil {
		t.Fatal(err)
	}
	writeDrillTree(t, secrets, map[string]string{"ack.key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ackDER})), "audit.key": "audit", "diagnostic.key": "diagnostic", "relay-node.key": "relay", "model-publisher.pub": "publisher"})
	writeDrillTree(t, config, map[string]string{"chain-descriptor.json": "{}", "derp-region.json": "{}", "relay-admission.json": "{}"})
	writeDrillTree(t, state, map[string]string{"mesh/identity.json": `{"key":"mesh"}`})
	passphrase := filepath.Join(root, "passphrase")
	if err := os.WriteFile(passphrase, []byte(drillPassphrase+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backup")
	if _, err := backup.Backup(ctx, backup.Options{DatabaseURL: b.url, SecretsDir: secrets, ConfigDir: config, StateDir: state, OutDir: backupDir,
		PassphraseFile: passphrase, PGBinDir: binDir, JournalDir: journalDir}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	var snapshot = map[string]uint64{}
	for _, id := range []string{endpointA.id, endpointB.id, endpointRetired.id} {
		var last uint64
		if err := b.db.QueryRow(`SELECT last_sequence FROM device_enrollments WHERE device_id=$1`, id).Scan(&last); err != nil {
			t.Fatal(err)
		}
		snapshot[id] = last
	}
	var lastA uint64 = snapshot[endpointA.id]
	lostSequence := lastA + 1
	b.clock.Advance(time.Minute)
	if err := send(b.repo, endpointA, lostSequence); err != nil {
		t.Fatalf("post-backup sample: %v", err)
	}
	// SEC12 #311: an administrator revokes endpoint B after the backup. The
	// backup cannot know; the journal does.
	if _, created, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version,
		DeviceID: endpointB.id, ReasonReference: "compromised:after-backup"}, "https://id.example.test", "admin:drill"); err != nil || !created {
		t.Fatalf("revoke after the backup: %v", err)
	}
	// The controller's periodic checkpoint, on the real clock; the test repository
	// runs on a fake clock, so the revocation entry itself looks old.
	if _, err := journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint}); err != nil {
		t.Fatal(err)
	}

	hostOptions := func(name string) (backup.DrillOptions, string) {
		clean := filepath.Join(root, name)
		if err := os.MkdirAll(clean, 0o700); err != nil {
			t.Fatal(err)
		}
		target := emptyDrillDatabase(t, baseURL)
		return backup.DrillOptions{BackupDir: backupDir, PassphraseFile: passphrase, DatabaseURL: target, SecretsDir: filepath.Join(clean, "secrets"),
			ConfigDir: filepath.Join(clean, "config"), StateDir: filepath.Join(clean, "state"), PGBinDir: binDir, SourceDatabaseURL: b.url,
			MaxRestore: 10 * time.Minute, MaxBackupAge: time.Hour,
			JournalDir: journalDir, MaxJournalAge: time.Hour, Replayer: JournalReplayer{}}, target
	}

	// A drill that exceeds its restore bound fails even though the restore verified.
	slow, _ := hostOptions("slow")
	slow.MaxRestore = time.Nanosecond
	if report, err := backup.Drill(ctx, slow); !errors.Is(err, backup.ErrDrillFailed) || !strings.Contains(err.Error(), "over the 1ns bound") || report.RestoreSeconds <= 0 {
		t.Fatalf("restore bound: %v %+v", err, report)
	}

	// The drill fails, before it touches the target, when the journal is missing.
	missing, missingTarget := hostOptions("no-journal")
	missing.JournalDir = filepath.Join(root, "no-such-journal")
	if report, err := backup.Drill(ctx, missing); !errors.Is(err, backup.ErrDrillFailed) || !strings.Contains(err.Error(), "revocation journal is missing") || report.Restore != nil {
		t.Fatalf("missing journal: %v %+v", err, report)
	}
	if got := drillTableCount(t, missingTarget); got != 0 {
		t.Fatalf("a drill without a journal touched the target: %d tables", got)
	}
	unset, _ := hostOptions("unset-journal")
	unset.JournalDir = ""
	if report, err := backup.Drill(ctx, unset); !errors.Is(err, backup.ErrDrillFailed) || !strings.Contains(err.Error(), "no revocation journal was given") || report.Restore != nil {
		t.Fatalf("unset journal: %v %+v", err, report)
	}
	// It fails when the journal's last entry is older than the bound.
	stale, _ := hostOptions("stale-journal")
	stale.MaxJournalAge = time.Minute
	stale.Now = func() time.Time { return time.Now().Add(30 * time.Minute) }
	stale.MaxBackupAge = 0
	if report, err := backup.Drill(ctx, stale); !errors.Is(err, backup.ErrDrillFailed) || !strings.Contains(err.Error(), "journal's last entry is") || report.JournalAgeSeconds < 1700 {
		t.Fatalf("stale journal: %v %+v", err, report)
	}

	options, targetURL := hostOptions("clean")
	report, err := backup.Drill(ctx, options)
	if err != nil || !report.Pass {
		t.Fatalf("drill: %v\n%+v", err, report)
	}
	if report.Restore.Journal == nil || report.Restore.Journal.Applied["device_revocations_applied"] != 1 || report.Restore.Journal.EntriesAfterBackup < 1 {
		t.Fatalf("journal replay: %+v", report.Restore.Journal)
	}
	if report.RestoreSeconds <= 0 || report.RestoreSeconds > 600 || report.BackupAgeSeconds < 0 || report.BackupAgeSeconds > 3600 || report.Restore == nil || report.Restore.Rows == 0 {
		t.Fatalf("recorded bounds: %+v", report)
	}
	if report.RowsAfterSnapshot["device_evidence"] != 1 || report.RowsAfterSnapshot["telemetry_samples"] > 1 {
		t.Fatalf("rows after the snapshot: %v", report.RowsAfterSnapshot)
	}
	seen := map[string]bool{}
	for _, category := range report.Categories {
		seen[category.Name] = true
		if !category.Match || len(category.Missing) != 0 || category.Rows == 0 || category.BackupSHA256 != category.RestoredSHA256 {
			t.Fatalf("category %+v", category)
		}
	}
	for _, name := range []string{"identity", "counters", "rounds", "reports", "evidence", "receipts", "denied_devices"} {
		if !seen[name] {
			t.Fatalf("category %s missing from the report", name)
		}
	}
	for _, name := range []string{"secrets", "config", "state"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(options.SecretsDir), name)); err != nil {
			t.Fatalf("clean host lacks %s: %v", name, err)
		}
	}

	// The recovered controller: same identity and counters as the snapshot.
	restoredDB, err := database.Open(ctx, targetURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restoredDB.Close() })
	repo, err := NewPostgresRepository(ctx, restoredDB, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range snapshot {
		var got uint64
		if err := restoredDB.QueryRow(`SELECT last_sequence FROM device_enrollments WHERE device_id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("%s last_sequence=%d err=%v, want %d", id, got, err, want)
		}
	}
	rows := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := restoredDB.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	evidenceRows := rows(`SELECT count(*) FROM device_evidence`)

	// Reconnected endpoints cannot replay what was accepted. An exact retry of
	// the last accepted sample returns the original receipt and stores nothing.
	var stored []byte
	if err := restoredDB.QueryRow(`SELECT envelope::text FROM device_evidence WHERE device_id=$1 AND sequence=$2`, endpointA.id, lastA).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var original contracts.EvidenceEnvelopeV1
	if err := json.Unmarshal(stored, &original); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AcceptEvidence(ctx, original); err != nil {
		t.Fatalf("exact retry of an accepted sample: %v", err)
	}
	if rows(`SELECT count(*) FROM device_evidence`) != evidenceRows {
		t.Fatal("an exact retry stored a second row")
	}
	// A different, validly signed payload at a consumed sequence is a replay.
	forged := b.drillEvidence(t, endpointA, lastA, meshTestTelemetry(t, endpointA.id, b.clock.Now().Add(-48*time.Hour)))
	var rejection *RepositoryRejection
	if _, err := repo.AcceptEvidence(ctx, forged); !errors.As(err, &rejection) || rejection.Reason != contracts.EnvelopeRejectionReplay {
		t.Fatalf("different payload at a consumed sequence: %v", err)
	}
	// Older sequences are replays too.
	if _, err := repo.AcceptEvidence(ctx, b.drillEvidence(t, endpointA, snapshot[endpointA.id]-1, meshTestTelemetry(t, endpointA.id, b.clock.Now()))); !errors.As(err, &rejection) || rejection.Reason != contracts.EnvelopeRejectionReplay {
		t.Fatalf("older sequence: %v", err)
	}
	if rows(`SELECT count(*) FROM device_evidence`) != evidenceRows {
		t.Fatal("a replay was stored")
	}
	// The sample the backup could not hold is not lost while the endpoint still
	// has it in its spool: delivering it again continues the sequence.
	if err := send(repo, endpointA, lostSequence); err != nil {
		t.Fatalf("redelivering the sample written after the backup: %v", err)
	}
	if got := rows(`SELECT last_sequence FROM device_enrollments WHERE device_id=$1`, endpointA.id); uint64(got) != lostSequence {
		t.Fatalf("sequence after redelivery = %d, want %d", got, lostSequence)
	}
	if err := send(repo, endpointA, lostSequence+1); err != nil {
		t.Fatalf("next sequence from a live endpoint: %v", err)
	}
	// The endpoint revoked after the backup is denied on the recovered
	// controller, also after the controller restarts on the same database.
	restarted, err := NewPostgresRepository(ctx, restoredDB, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*PostgresRepository{repo, restarted} {
		if _, err := r.NetworkPeerBinding(ctx, endpointB.peer); err == nil {
			t.Fatal("an endpoint revoked after the backup was admitted to the tunnel after recovery")
		}
		if err := send(r, endpointB, next[endpointB.id]); err == nil {
			t.Fatal("evidence from an endpoint revoked after the backup was accepted after recovery")
		} else if !errors.As(err, &rejection) || (rejection.Reason != contracts.EnvelopeRejectionRevokedKey && rejection.Reason != contracts.EnvelopeRejectionUnknownDevice) {
			t.Fatalf("revoked endpoint rejection: %v", err)
		}
	}
	if rows(`SELECT count(*) FROM device_revocation_events WHERE device_id=$1 AND reason_reference='compromised:after-backup'`, endpointB.id) != 1 {
		t.Fatal("the replayed revocation has no audit record")
	}
	if _, created, err := restarted.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version,
		DeviceID: endpointB.id, ReasonReference: "compromised:again"}, "https://id.example.test", "admin:drill"); err != nil || created {
		t.Fatalf("a repeat revocation after recovery must return the original: created=%v err=%v", created, err)
	}

	// The retired endpoint stays denied: no tunnel admission and no new evidence.
	if _, err := repo.NetworkPeerBinding(ctx, endpointA.peer); err != nil {
		t.Fatalf("live endpoint not admitted after recovery: %v", err)
	}
	if _, err := repo.NetworkPeerBinding(ctx, endpointRetired.peer); err == nil {
		t.Fatal("a retired endpoint was admitted after recovery")
	}
	before := rows(`SELECT count(*) FROM device_evidence WHERE device_id=$1`, endpointRetired.id)
	if err := send(repo, endpointRetired, next[endpointRetired.id]); err == nil {
		t.Fatal("a retired endpoint's evidence was accepted after recovery")
	} else if !errors.As(err, &rejection) || (rejection.Reason != contracts.EnvelopeRejectionRevokedKey && rejection.Reason != contracts.EnvelopeRejectionUnknownDevice) {
		t.Fatalf("retired endpoint rejection: %v", err)
	}
	if rows(`SELECT count(*) FROM device_evidence WHERE device_id=$1`, endpointRetired.id) != before {
		t.Fatal("a retired endpoint's evidence was stored")
	}
	// Retirement is also recorded, so the console sees the same state.
	if rows(`SELECT count(*) FROM device_lifecycle_events WHERE device_id=$1 AND action='retire'`, endpointRetired.id) != 1 {
		t.Fatal("the retirement record did not survive recovery")
	}
}

func drillTableCount(t *testing.T, databaseURL string) int {
	t.Helper()
	db, err := database.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
