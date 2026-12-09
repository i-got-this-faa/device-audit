package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

type testLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *testLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// closedOrigin returns an HTTPS origin on a loopback port with no listener.
func closedOrigin(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return "https://" + address
}

func writeInstallerConfig(t *testing.T, cfg contracts.EnrollmentConfigV1) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "installer.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The installer path runs the real controller handlers and PostgreSQL: an
// unreachable first origin is skipped, the key is exchanged for a one-use
// token and the endpoint is admitted with its reported hardware.
func TestInstallerEnrollmentPostgres(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	server, caFile, repo, db := postgresEnrollment(t, configured, "deployment:installer-test")
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	caText := string(ca)
	settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{closedOrigin(t), server.URL}, CAPEM: &caText}
	issued, err := repo.CreateInstaller(ctx, contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Lab", DevicePrefix: "lab", MaxUses: 3, LifetimeHours: 24}, settings, "https://id.example.test", "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := readEnrollmentConfig(writeInstallerConfig(t, issued.Config))
	if err != nil {
		t.Fatal(err)
	}
	reported := telemetry.ProfileFromSMBIOS(telemetry.SMBIOSSystem{Manufacturer: "LENOVO", Product: "ThinkPad T14 Gen 4", BIOSDate: "05/02/2023", Chassis: 10}, time.Now())
	detectHardware = func(time.Time) *contracts.HardwareProfileV1 { return reported }
	t.Cleanup(func() { detectHardware = telemetry.HardwareProfile })

	s, _ := testStore(t)
	log := &testLog{}
	accepted, err := installerEnroll(ctx, s, cfg, log.logf)
	if err != nil {
		t.Fatalf("installer enrollment: %v\n%s", err, log)
	}
	if !strings.HasPrefix(accepted.DeviceID, "lab-") || accepted.DeploymentID != "deployment:installer-test" {
		t.Fatalf("receipt %+v", accepted)
	}
	if !strings.Contains(log.String(), settings.Origins[0]+" not usable") || !strings.Contains(log.String(), server.URL+" is live") {
		t.Fatalf("origins were not tried in order:\n%s", log)
	}
	var maker, model, class string
	if err := db.QueryRow(`SELECT inventory->>'manufacturer', inventory->>'model', inventory->>'hardware_class' FROM inventory_revisions WHERE device_id=$1`, accepted.DeviceID).Scan(&maker, &model, &class); err != nil || maker != "lenovo" || class != "laptop" || !strings.Contains(model, "t14") {
		t.Fatalf("reported hardware maker=%q model=%q class=%q err=%v", maker, model, class, err)
	}

	// Running again is idempotent and spends no further use.
	again, err := installerEnroll(ctx, s, cfg, log.logf)
	if err != nil || again != accepted {
		t.Fatalf("rerun receipt=%+v err=%v", again, err)
	}
	var uses int
	if err := db.QueryRow(`SELECT uses FROM enrollment_installers WHERE id=$1`, issued.Installer.ID).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("uses=%d err=%v", uses, err)
	}

	// The Windows service path deletes the config, which holds the key, once
	// the identity is admitted.
	serviceStore, stateDir := testStore(t)
	path := writeInstallerConfig(t, issued.Config)
	serviceCfg := testServiceConfig(t, stateDir)
	serviceCfg.Enrollment = &serviceEnrollment{ConfigFile: path}
	if err := serviceCfg.validate(); err != nil {
		t.Fatal(err)
	}
	receipt, err := admitService(ctx, serviceStore, serviceCfg, log.logf)
	if err != nil || receipt.DeviceID == accepted.DeviceID {
		t.Fatalf("service admission receipt=%+v err=%v", receipt, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("installer config kept after admission: %v", err)
	}
}

func TestInstallerEnrollmentRefusesOtherDeployment(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	server, caFile, repo, db := postgresEnrollment(t, configured, "deployment:real")
	ca, _ := os.ReadFile(caFile)
	caText := string(ca)
	settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{server.URL}, CAPEM: &caText}
	issued, err := repo.CreateInstaller(ctx, contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Lab", DevicePrefix: "lab", MaxUses: 3, LifetimeHours: 24}, settings, "https://id.example.test", "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	// A config for another deployment must not send its key to this controller.
	cfg := issued.Config
	cfg.DeploymentID = "deployment:other"
	s, _ := testStore(t)
	log := &testLog{}
	if _, err := installerEnroll(ctx, s, cfg, log.logf); err == nil || !strings.Contains(log.String(), "another deployment") {
		t.Fatalf("other deployment err=%v log=%s", err, log)
	}
	// Without the CA, TLS verification fails before any request body is sent.
	cfg = issued.Config
	cfg.CAPEM = nil
	s, _ = testStore(t)
	if _, err := installerEnroll(ctx, s, cfg, log.logf); err == nil {
		t.Fatal("untrusted controller was used")
	}
	var uses int
	if err := db.QueryRow(`SELECT uses FROM enrollment_installers`).Scan(&uses); err != nil || uses != 0 {
		t.Fatalf("a refused controller spent a use: uses=%d err=%v", uses, err)
	}
}

func TestServiceEnrollmentModes(t *testing.T) {
	_, stateDir := testStore(t)
	outside := filepath.Join(t.TempDir(), "credential.json")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	for name, test := range map[string]struct {
		enrollment serviceEnrollment
		ok         bool
	}{
		"bootstrap":            {serviceEnrollment{Origin: "https://a.test", BootstrapFile: outside}, true},
		"installer":            {serviceEnrollment{ConfigFile: outside}, true},
		"neither":              {serviceEnrollment{Origin: "https://a.test"}, false},
		"both":                 {serviceEnrollment{Origin: "https://a.test", BootstrapFile: outside, ConfigFile: outside}, false},
		"installer and origin": {serviceEnrollment{Origin: "https://a.test", ConfigFile: outside}, false},
		"installer and CA":     {serviceEnrollment{CAFile: &ca, ConfigFile: outside}, false},
		"installer in state":   {serviceEnrollment{ConfigFile: filepath.Join(stateDir, "installer.json")}, false},
	} {
		cfg := testServiceConfig(t, stateDir)
		cfg.Enrollment = &test.enrollment
		if err := cfg.validate(); (err == nil) != test.ok {
			t.Errorf("%s: validate err=%v want ok=%v", name, err, test.ok)
		}
	}
}

// The service deletes the installer config once admitted, so an upgrade
// preflight must pass without it. A config that is present is still checked.
func TestServicePreflightInstallerConfig(t *testing.T) {
	_, stateDir := testStore(t)
	cfg := testServiceConfig(t, stateDir)
	configFile := filepath.Join(t.TempDir(), "installer.json")
	cfg.Enrollment = &serviceEnrollment{ConfigFile: configFile}
	path := filepath.Join(t.TempDir(), "service.json")
	writeJSON(t, path, cfg)
	if err := os.WriteFile(configFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if preflightServiceConfig(path) == nil {
		t.Fatal("an invalid installer config passed preflight")
	}
	if err := os.Remove(configFile); err != nil {
		t.Fatal(err)
	}
	if err := preflightServiceConfig(path); err != nil {
		t.Fatalf("preflight after admission deleted the config: %v", err)
	}
}

// An empty --ca-file must not fall back to the system roots.
func TestEnrollmentClientRefusesEmptyCAFile(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := enrollmentClient("https://a.test", empty); err == nil {
		t.Fatal("an empty CA file was accepted")
	}
}
