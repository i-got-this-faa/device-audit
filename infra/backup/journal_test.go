package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC12 #311: revocations made after a backup must survive a restore.

type journaledFixture struct {
	fixture
	journalDir string
	journal    *revocationjournal.Journal
	key        []byte
	repo       *controller.PostgresRepository
	// installer is live in the backup.
	installer contracts.EnrollmentInstallerIssuedV1
}

func ackKeyPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := revocationjournal.DeriveKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), key
}

// makeJournaledBackup is makeBackup with a real acknowledgement key, a live
// revocation journal wired into a controller repository, and the journal head
// recorded in the backup.
func makeJournaledBackup(t *testing.T) journaledFixture {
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
	pemKey, key := ackKeyPEM(t)
	if err := os.WriteFile(filepath.Join(f.host.secrets, "ack.key"), pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	journalDir := filepath.Join(root, "journal")
	journal, err := revocationjournal.Open(revocationjournal.Options{Dir: journalDir, Key: key, DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	repo, err := controller.NewPostgresRepository(context.Background(), source, controller.RepositoryConfig{DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	repo.UseRevocationJournal(journal)
	if _, err := journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint}); err != nil {
		t.Fatal(err)
	}
	installer, err := repo.CreateInstaller(context.Background(), contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version,
		Label: "Lab", DevicePrefix: "lab", MaxUses: 5, LifetimeHours: 24},
		contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{"https://controller.example"}}, "https://issuer.example", "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if _, err := Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: f.host.secrets, ConfigDir: f.host.config, StateDir: f.host.state,
		OutDir: f.backupDir, PassphraseFile: f.passphrase, PGBinDir: binDir, JournalDir: journalDir, Log: &log}); err != nil {
		t.Fatalf("backup: %v\n%s", err, log.String())
	}
	manifest, err := Verify(context.Background(), VerifyOptions{BackupDir: f.backupDir, PassphraseFile: f.passphrase})
	if err != nil || manifest.Journal == nil || manifest.Journal.Seq != 1 {
		t.Fatalf("the backup did not record the journal head: %v %+v", err, manifest)
	}
	return journaledFixture{fixture: f, journalDir: journalDir, journal: journal, key: key, repo: repo, installer: installer}
}

func (f journaledFixture) revoke(t *testing.T, device string) {
	t.Helper()
	if _, created, err := f.repo.RevokeDevice(context.Background(), contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version,
		DeviceID: device, ReasonReference: "compromised:after-backup"}, "https://issuer.example", "admin-1"); err != nil || !created {
		t.Fatalf("revoke %s: created=%v err=%v", device, created, err)
	}
}

func (f journaledFixture) restoreOptions(t *testing.T, targetURL string) (RestoreOptions, host) {
	options, target := f.fixture.restoreOptions(t, targetURL)
	options.AcceptMissingJournal = false
	options.JournalDir, options.Replayer = f.journalDir, controller.JournalReplayer{}
	return options, target
}

func revokedAt(t *testing.T, db *sql.DB, device string) bool {
	t.Helper()
	var revoked bool
	if err := db.QueryRow(`SELECT revoked_at IS NOT NULL FROM device_enrollments WHERE device_id=$1`, device).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

func TestRestoreReappliesARevocationMadeAfterTheBackup(t *testing.T) {
	f := makeJournaledBackup(t)
	// device:one is active in the backup. An administrator revokes it, then
	// retires and removes the already revoked device:two, then the journal gets
	// a periodic checkpoint. The backup is not retaken.
	f.revoke(t, "device:one")
	if _, _, err := f.repo.RetireDevice(context.Background(), controller.DeviceLifecycleRequestV1{SchemaVersion: controller.DeviceLifecycleRequestVersion,
		DeviceID: "device:two", ReasonReference: "decommission:after-backup"}, "https://issuer.example", "admin-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.repo.RemoveDevice(context.Background(), controller.DeviceLifecycleRequestV1{SchemaVersion: controller.DeviceLifecycleRequestVersion,
		DeviceID: "device:two", ReasonReference: "decommission:after-backup"}, "https://issuer.example", "admin-1"); err != nil {
		t.Fatal(err)
	}
	// Roles: a second administrator appears, and the first is demoted.
	for _, entry := range []revocationjournal.Entry{
		{Kind: revocationjournal.KindConsoleRoleSet, Issuer: "https://issuer.example", Subject: "admin-2", Role: "admin", ActorIssuer: "https://issuer.example", ActorSubject: "admin-1"},
		{Kind: revocationjournal.KindConsoleRoleSet, Issuer: "https://issuer.example", Subject: "admin-1", Role: "viewer", ActorIssuer: "https://issuer.example", ActorSubject: "admin-2"},
	} {
		if _, err := f.journal.Append(entry); err != nil {
			t.Fatal(err)
		}
	}

	// The failing reproducer: restoring without the journal admits the device
	// again, and says so. This is the behavior before SEC12.
	oldURL := scratchDatabase(t, f.sourceURL)
	oldOptions, _ := f.fixture.restoreOptions(t, oldURL)
	oldReport, err := Restore(context.Background(), oldOptions)
	if err != nil {
		t.Fatal(err)
	}
	old := openDB(t, oldURL)
	if revokedAt(t, old, "device:one") || !oldReport.Journal.Missing {
		t.Fatal("a restore without the journal was expected to forget the revocation (the documented limit)")
	}

	// With the journal the same backup restores to the state before the disaster.
	targetURL := scratchDatabase(t, f.sourceURL)
	options, _ := f.restoreOptions(t, targetURL)
	var log bytes.Buffer
	options.Log = &log
	report, err := Restore(context.Background(), options)
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, log.String())
	}
	restored := openDB(t, targetURL)
	if !revokedAt(t, restored, "device:one") {
		t.Fatal("device:one is admitted again after a restore with the journal")
	}
	want := map[string]int{"device_revocations_applied": 1, "device_retirements_applied": 1, "device_removals_applied": 1, "console_role_changes_applied": 2}
	for name, count := range want {
		if report.Journal.Applied[name] != count {
			t.Errorf("%s = %d, want %d (all: %v)", name, report.Journal.Applied[name], count, report.Journal.Applied)
		}
	}
	if report.Journal.Missing || report.Journal.BackupHeadSeq != 1 || report.Journal.EntriesAfterBackup != 5 || report.Journal.Entries != 6 {
		t.Fatalf("journal report: %+v", report.Journal)
	}
	var roleA, roleB string
	var cleanups, lifecycleEvents int
	if err := restored.QueryRow(`SELECT (SELECT role FROM console_role_bindings WHERE subject='admin-1'), (SELECT role FROM console_role_bindings WHERE subject='admin-2'),
		(SELECT count(*) FROM device_evidence_cleanup WHERE device_id='device:two'),
		(SELECT count(*) FROM device_lifecycle_events WHERE device_id='device:two')`).Scan(&roleA, &roleB, &cleanups, &lifecycleEvents); err != nil {
		t.Fatal(err)
	}
	if roleA != "viewer" || roleB != "admin" || cleanups != 1 || lifecycleEvents != 2 {
		t.Fatalf("restored roles %s/%s, cleanups %d, lifecycle events %d", roleA, roleB, cleanups, lifecycleEvents)
	}
	// The replay wrote the same audit rows a live revocation does, with the
	// original actor and time.
	var actor string
	var reason string
	if err := restored.QueryRow(`SELECT actor_subject, reason_reference FROM device_revocation_events WHERE device_id='device:one'`).Scan(&actor, &reason); err != nil || actor != "admin-1" || reason != "compromised:after-backup" {
		t.Fatalf("replayed revocation audit row: %v %s %s", err, actor, reason)
	}

	// After a controller restart on the restored database the device is still
	// revoked and a repeat is idempotent.
	repo, err := controller.NewPostgresRepository(context.Background(), restored, controller.RepositoryConfig{DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := repo.RevokeDevice(context.Background(), contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version,
		DeviceID: "device:one", ReasonReference: "again"}, "https://issuer.example", "admin-1"); err != nil || created {
		t.Fatalf("repeat revocation after restart: created=%v err=%v", created, err)
	}
	if !revokedAt(t, restored, "device:one") {
		t.Fatal("device:one is admitted after a controller restart")
	}
	// Replaying the same journal again changes nothing.
	again, err := controller.JournalReplayer{}.Replay(context.Background(), restored, "deployment:restore", mustReadJournal(t, f).Entries)
	if err != nil {
		t.Fatal(err)
	}
	for name, count := range again {
		if strings.HasSuffix(name, "_applied") && count != 0 {
			t.Fatalf("a second replay applied %s=%d", name, count)
		}
	}
	// The journal reopens after the restore, as the restored controller would.
	f.journal.Close()
	reopened, err := revocationjournal.Open(revocationjournal.Options{Dir: f.journalDir, Key: f.key, DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
}

// An installer revoked after the backup stays revoked after a restore, so a
// leaked installer key cannot enroll devices again.
func TestRestoreReappliesAnInstallerRevocation(t *testing.T) {
	ctx := context.Background()
	f := makeJournaledBackup(t)
	id := f.installer.Installer.ID
	if _, created, err := f.repo.RevokeInstaller(ctx, id, "https://issuer.example", "admin-1"); err != nil || !created {
		t.Fatalf("revoke installer: created=%v err=%v", created, err)
	}
	revoked := func(db *sql.DB) bool {
		t.Helper()
		var revoked bool
		if err := db.QueryRow(`SELECT revoked_at IS NOT NULL FROM enrollment_installers WHERE id=$1`, id).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		return revoked
	}
	// The failing reproducer: without the journal the backup revives the key.
	oldURL := scratchDatabase(t, f.sourceURL)
	oldOptions, _ := f.fixture.restoreOptions(t, oldURL)
	if _, err := Restore(ctx, oldOptions); err != nil {
		t.Fatal(err)
	}
	if revoked(openDB(t, oldURL)) {
		t.Fatal("a restore without the journal was expected to forget the installer revocation")
	}

	targetURL := scratchDatabase(t, f.sourceURL)
	options, _ := f.restoreOptions(t, targetURL)
	report, err := Restore(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	restored := openDB(t, targetURL)
	if !revoked(restored) || report.Journal.Applied["installer_revocations_applied"] != 1 {
		t.Fatalf("installer is live after a restore with the journal: %v", report.Journal.Applied)
	}
	repo, err := controller.NewPostgresRepository(ctx, restored, controller.RepositoryConfig{DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signingID, _ := contracts.SigningKeyIDV1(public)
	device, _ := contracts.InstallerDeviceIDV1(f.installer.Config.DevicePrefix, signingID)
	request, err := contracts.NewInstallerTokenRequestV2(contracts.EnrollmentStartV1{SchemaVersion: contracts.EnrollmentStartV1Version, DeploymentID: f.installer.Config.DeploymentID, DeviceID: device, PublicKey: hex.EncodeToString(public), NetworkPublicKey: "09" + strings.Repeat("00", 31)}, f.installer.Config.InstallerID, private)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repo.RedeemInstaller(ctx, f.installer.Config.InstallerKey, request)
	var rejection *controller.RepositoryRejection
	if !errors.As(err, &rejection) || rejection.Reason != contracts.EnrollmentRejectionInstallerRevoked {
		t.Fatalf("restored controller accepted the revoked installer key: %v", err)
	}
	again, err := controller.JournalReplayer{}.Replay(ctx, restored, "deployment:restore", mustReadJournal(t, f).Entries)
	if err != nil || again["installer_revocations_applied"] != 0 || again["installer_revocations_already_present"] != 1 {
		t.Fatalf("second replay: %v %v", again, err)
	}
}

func mustReadJournal(t *testing.T, f journaledFixture) *revocationjournal.Contents {
	t.Helper()
	contents, err := revocationjournal.Read(filepath.Join(f.journalDir, revocationjournal.FileName), f.key)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func TestRestoreRefusesAnUnusableJournalBeforeTouchingTheDatabase(t *testing.T) {
	f := makeJournaledBackup(t)
	f.revoke(t, "device:one")
	f.journal.Close()
	path := filepath.Join(f.journalDir, revocationjournal.FileName)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(good, []byte("\n"))
	otherPEM, otherKey := ackKeyPEM(t)
	foreignDir := t.TempDir()
	foreign, err := revocationjournal.Open(revocationjournal.Options{Dir: foreignDir, Key: f.key, DeploymentID: "deployment:other"})
	if err != nil {
		t.Fatal(err)
	}
	foreign.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint})
	foreign.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint})
	foreign.Close()
	foreignData, _ := os.ReadFile(filepath.Join(foreignDir, revocationjournal.FileName))
	otherHistoryDir := t.TempDir()
	otherHistory, err := revocationjournal.Open(revocationjournal.Options{Dir: otherHistoryDir, Key: f.key, DeploymentID: "deployment:restore"})
	if err != nil {
		t.Fatal(err)
	}
	otherHistory.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint})
	otherHistory.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint})
	otherHistory.Close()
	otherHistoryData, _ := os.ReadFile(filepath.Join(otherHistoryDir, revocationjournal.FileName))
	_ = otherKey
	_ = otherPEM

	cases := []struct {
		name   string
		data   []byte // nil removes the file
		remove bool
		want   string
	}{
		{"tampered entry", bytes.Replace(good, []byte("device:one"), []byte("device:zzz"), 1), false, "fails authentication"},
		{"truncated mid-line", good[:len(good)-9], false, "truncated or torn"},
		{"truncated at a line boundary, behind the backup", nil, false, "journal is empty"},
		{"journal of another deployment", foreignData, false, "belongs to deployment"},
		{"journal of another history", otherHistoryData, false, "was truncated, replaced or is from another history"},
		{"missing", nil, true, "no such file"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if !test.remove {
				if err := os.WriteFile(filepath.Join(dir, revocationjournal.FileName), test.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			targetURL := scratchDatabase(t, f.sourceURL)
			options, target := f.restoreOptions(t, targetURL)
			options.JournalDir = dir
			_, err := Restore(context.Background(), options)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Restore = %v, want %q", err, test.want)
			}
			if got := tableCount(t, openDB(t, targetURL)); got != 0 {
				t.Fatalf("the database was touched: %d tables", got)
			}
			assertNothingInstalled(t, target)
		})
	}

	// A journal cut at a line boundary below the backup's head is refused as
	// shorter than the backup saw: the backup recorded entry 1.
	t.Run("cut below the backup head", func(t *testing.T) {
		dir := t.TempDir()
		// The journal in this test only holds the backup's checkpoint and one
		// revocation, so build a shorter history that does not contain entry 1.
		short, err := revocationjournal.Open(revocationjournal.Options{Dir: dir, Key: f.key, DeploymentID: "deployment:restore"})
		if err != nil {
			t.Fatal(err)
		}
		short.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint, At: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)})
		short.Close()
		targetURL := scratchDatabase(t, f.sourceURL)
		options, target := f.restoreOptions(t, targetURL)
		options.JournalDir = dir
		if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "truncated, replaced or is from another history") {
			t.Fatalf("Restore = %v", err)
		}
		assertNothingInstalled(t, target)
	})
	_ = lines
}

func TestRestoreNeedsAJournalUnlessTheOperatorAcceptsLosingIt(t *testing.T) {
	f := makeJournaledBackup(t)
	targetURL := scratchDatabase(t, f.sourceURL)
	options, target := f.restoreOptions(t, targetURL)
	options.JournalDir = ""
	if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "needs the revocation journal") {
		t.Fatalf("restore without a journal: %v", err)
	}
	options.JournalDir, options.Replayer = f.journalDir, nil
	if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "no replayer") {
		t.Fatalf("restore with no replayer: %v", err)
	}
	assertNothingInstalled(t, target)
	if tableCount(t, openDB(t, targetURL)) != 0 {
		t.Fatal("the database was touched by a refused restore")
	}
}

func TestReplayRefusesAJournalThatContradictsTheDatabase(t *testing.T) {
	f := makeJournaledBackup(t)
	// A revocation naming another enrollment digest for a device the database holds.
	if _, err := f.journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindDeviceRevoked, DeviceID: "device:one", ReasonReference: "x",
		EnrollmentSHA256: strings.Repeat("11", 32), ActorIssuer: "i", ActorSubject: "s"}); err != nil {
		t.Fatal(err)
	}
	targetURL := scratchDatabase(t, f.sourceURL)
	options, target := f.restoreOptions(t, targetURL)
	if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "different enrollment") {
		t.Fatalf("restore: %v", err)
	}
	// A failed replay empties the database again and installs nothing.
	if tableCount(t, openDB(t, targetURL)) != 0 {
		t.Fatal("a restore whose journal replay failed left a populated database")
	}
	assertNothingInstalled(t, target)
}

func TestReplayNeverLeavesNoAdministrator(t *testing.T) {
	f := makeJournaledBackup(t)
	if _, err := f.journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindConsoleRoleSet, Issuer: "https://issuer.example", Subject: "admin-1",
		Role: "viewer", ActorIssuer: "https://issuer.example", ActorSubject: "admin-1"}); err != nil {
		t.Fatal(err)
	}
	targetURL := scratchDatabase(t, f.sourceURL)
	options, target := f.restoreOptions(t, targetURL)
	if _, err := Restore(context.Background(), options); err == nil || !strings.Contains(err.Error(), "no administrator") {
		t.Fatalf("restore: %v", err)
	}
	assertNothingInstalled(t, target)
}

func TestReplayCountsDevicesEnrolledAfterTheBackup(t *testing.T) {
	f := makeJournaledBackup(t)
	// The journal names a device the backup never held: it was enrolled and
	// revoked after the backup. It is not admitted, and the report says so.
	if _, err := f.journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindDeviceRevoked, DeviceID: "device:later", ReasonReference: "x",
		EnrollmentSHA256: strings.Repeat("22", 32), ActorIssuer: "i", ActorSubject: "s"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindDeviceRetired, DeviceID: "device:later", ReasonReference: "x", ActorIssuer: "i", ActorSubject: "s"}); err != nil {
		t.Fatal(err)
	}
	targetURL := scratchDatabase(t, f.sourceURL)
	options, _ := f.restoreOptions(t, targetURL)
	report, err := Restore(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Journal.Applied["device_revocations_not_in_backup"] != 1 || report.Journal.Applied["device_retirements_not_in_backup"] != 1 {
		t.Fatalf("report: %+v", report.Journal)
	}
}

// A backup taken before migration 028 has no installer table, so it holds no
// installer key to revive. A journaled installer revocation is then counted,
// not an error that fails the restore.
func TestReplayCountsInstallersAbsentFromAnOlderSchema(t *testing.T) {
	base, _ := proofEnvironment(t)
	db := openDB(t, scratchDatabase(t, base))
	if _, err := database.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, db)
	if _, err := db.Exec(`DROP TABLE enrollment_installers CASCADE`); err != nil {
		t.Fatal(err)
	}
	entries := []revocationjournal.Entry{{Kind: revocationjournal.KindInstallerRevoked, Seq: 1, At: time.Now().UTC(), DeploymentID: "deployment:restore",
		InstallerID: strings.Repeat("ab", 16), ActorIssuer: "https://issuer.example", ActorSubject: "admin-1"}}
	counts, err := controller.JournalReplayer{}.Replay(context.Background(), db, "deployment:restore", entries)
	if err != nil || counts["installer_revocations_not_in_backup"] != 1 {
		t.Fatalf("replay on a schema without installers: counts=%v err=%v", counts, err)
	}
}

func TestBackupRefusesAJournalThatIsNotTheDeployments(t *testing.T) {
	base, binDir := proofEnvironment(t)
	sourceURL := scratchDatabase(t, base)
	source := openDB(t, sourceURL)
	if _, err := database.Migrate(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	seedDeployment(t, source)
	h := newHost(t, t.TempDir())
	seedHost(t, h)
	pemKey, key := ackKeyPEM(t)
	if err := os.WriteFile(filepath.Join(h.secrets, "ack.key"), pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	journalDir := t.TempDir()
	journal, err := revocationjournal.Open(revocationjournal.Options{Dir: journalDir, Key: key, DeploymentID: "deployment:other"})
	if err != nil {
		t.Fatal(err)
	}
	journal.Append(revocationjournal.Entry{Kind: revocationjournal.KindCheckpoint})
	journal.Close()
	out := filepath.Join(t.TempDir(), "backup")
	_, err = Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: h.secrets, ConfigDir: h.config, StateDir: h.state, OutDir: out,
		PassphraseFile: writePassphrase(t), PGBinDir: binDir, JournalDir: journalDir})
	if err == nil || !strings.Contains(err.Error(), "belongs to deployment") {
		t.Fatalf("backup with a foreign journal: %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Fatal("a refused backup left a directory")
	}
	// A missing journal is refused too, rather than recorded as empty.
	_, err = Backup(context.Background(), Options{DatabaseURL: sourceURL, SecretsDir: h.secrets, ConfigDir: h.config, StateDir: h.state, OutDir: out,
		PassphraseFile: writePassphrase(t), PGBinDir: binDir, JournalDir: filepath.Join(t.TempDir(), "missing")})
	if err == nil {
		t.Fatal("backup with a missing journal succeeded")
	}
}

// A revocation whose journal entry cannot be written is refused and not
// committed, so the controller never reports a revocation the journal lacks.
func TestRevocationFailsClosedWhenTheJournalCannotBeWritten(t *testing.T) {
	f := makeJournaledBackup(t)
	f.journal.Close()
	_, _, err := f.repo.RevokeDevice(context.Background(), contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version,
		DeviceID: "device:one", ReasonReference: "x"}, "https://issuer.example", "admin-1")
	if err == nil || !strings.Contains(err.Error(), "revocation journal") {
		t.Fatalf("revoke with a dead journal: %v", err)
	}
	if revokedAt(t, f.source, "device:one") {
		t.Fatal("the revocation committed without its journal entry")
	}
	if _, _, err := f.repo.RetireDevice(context.Background(), controller.DeviceLifecycleRequestV1{SchemaVersion: controller.DeviceLifecycleRequestVersion,
		DeviceID: "device:one", ReasonReference: "x"}, "https://issuer.example", "admin-1"); err == nil || revokedAt(t, f.source, "device:one") {
		t.Fatalf("retire with a dead journal: %v", err)
	}
}
