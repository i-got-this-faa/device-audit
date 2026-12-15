package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var doctorNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// writeCertificate writes a self-signed certificate for names that is valid
// from notBefore to notAfter, and returns the certificate and key paths.
func writeCertificate(t *testing.T, dir string, names []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "controller.crt"), filepath.Join(dir, "controller.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func writeEd25519Key(t *testing.T, path string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func doctorReport(t *testing.T, cfg doctorConfig) (string, error) {
	t.Helper()
	if cfg.transport == "" {
		cfg.transport = "loopback" // the --transport default
	}
	var out bytes.Buffer
	err := runDoctor(context.Background(), cfg, doctorNow, &out)
	return out.String(), err
}

func TestDoctorTLSNamesTheFix(t *testing.T) {
	origin := "https://audit.example.org"
	for _, tc := range []struct {
		name      string
		names     []string
		notBefore time.Time
		notAfter  time.Time
		want      string
	}{
		{"wrong host", []string{"other.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0), "include audit.example.org"},
		{"expired", []string{"audit.example.org"}, doctorNow.AddDate(-1, 0, 0), doctorNow.AddDate(0, 0, -1), "expired on 2026-12-14"},
		{"expiring", []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(0, 0, 10), "renew it now"},
		{"future", []string{"audit.example.org"}, doctorNow.AddDate(0, 0, 2), doctorNow.AddDate(1, 0, 0), "check this host's clock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := writeCertificate(t, t.TempDir(), tc.names, tc.notBefore, tc.notAfter)
			out, err := doctorReport(t, doctorConfig{tlsCertFile: cert, tlsKeyFile: key, auth: authFlags{publicOrigin: origin}, databaseURL: ""})
			if err == nil {
				t.Fatal("doctor passed a broken certificate")
			}
			if !strings.Contains(out, "FIX  TLS certificate") || !strings.Contains(out, tc.want) {
				t.Fatalf("report does not name the fix %q:\n%s", tc.want, out)
			}
		})
	}
}

func TestDoctorAcceptsAValidCertificate(t *testing.T) {
	cert, key := writeCertificate(t, t.TempDir(), []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0))
	out, err := doctorReport(t, doctorConfig{tlsCertFile: cert, tlsKeyFile: key})
	if err != nil || !strings.Contains(out, "ok   TLS certificate: valid until 2027-12-15") || !strings.Contains(out, "configuration ready") {
		t.Fatalf("valid certificate: %v\n%s", err, out)
	}
}

func TestDoctorReportsEveryProblemAtOnce(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared.key")
	writeEd25519Key(t, shared)
	cert, key := writeCertificate(t, dir, []string{"audit.example.org"}, doctorNow.AddDate(0, -1, 0), doctorNow.AddDate(1, 0, 0))
	password := "s3cret-db-password"
	out, err := doctorReport(t, doctorConfig{
		deploymentID: "prod", transport: "mesh", tlsCertFile: cert, tlsKeyFile: key,
		databaseURL:  "postgres://device_audit:" + password + "@127.0.0.1:1/device_audit?sslmode=disable&connect_timeout=1",
		auditKeyFile: shared, diagnosticKey: shared, journalDir: filepath.Join(dir, "missing-journal"),
		auth: authFlags{publicOrigin: "https://audit.example.org", clientID: "id", redirectURL: "https://audit.example.org/callback"},
	})
	if err == nil {
		t.Fatal("doctor passed a broken configuration")
	}
	for _, want := range []string{
		"FIX  Database: cannot connect",
		"missing DEVICE_AUDIT_GITHUB_CLIENT_SECRET, DEVICE_AUDIT_GITHUB_ORG, DEVICE_AUDIT_GITHUB_ADMIN_TEAM",
		"callback https://audit.example.org/auth/callback",
		"DEVICE_AUDIT_GITHUB_REDIRECT_URL=https://audit.example.org/auth/callback",
		"FIX  Acknowledgement key: not configured",
		"FIX  Diagnostic signing key: reuses the audit signing key",
		"FIX  Mesh identity: no --mesh-state-dir",
		"FIX  Revocation journal: directory missing",
		"FIX  Relay region: no --derp-region-file",
		"ok   TLS certificate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(out, password) || strings.Contains(err.Error(), password) {
		t.Fatal("report printed the database password")
	}
	if !strings.Contains(err.Error(), "8 configuration problem(s)") {
		t.Fatalf("summary: %v\n%s", err, out)
	}
}

func TestDoctorRejectsPlainHTTPOrigin(t *testing.T) {
	out, err := doctorReport(t, doctorConfig{deploymentID: "prod", auth: authFlags{publicOrigin: "http://audit.example.org"}})
	if err == nil || !strings.Contains(out, "FIX  Public origin: must use https") {
		t.Fatalf("plain HTTP origin: %v\n%s", err, out)
	}
}

func TestRunCheckConfigNeverListens(t *testing.T) {
	address := freeAddress(t)
	err := run(context.Background(), []string{"--check-config", "--listen", address, "--deployment-id", "prod"}, environment{})
	if err == nil || !strings.Contains(err.Error(), "configuration problem(s)") {
		t.Fatalf("check-config: %v", err)
	}
}

// Each of these once printed "configuration ready" and then failed at start.
func TestDoctorCatchesWhatStartupRejects(t *testing.T) {
	dir := t.TempDir()
	region := filepath.Join(dir, "derp-region.json")
	if err := os.WriteFile(region, []byte(`{"RegionID":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVICE_AUDIT_PART_PRICES_ENABLED", "true")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_PROVIDER", "ebay")
	t.Setenv("DEVICE_AUDIT_PART_PRICES_API_KEY", "only-an-id")
	out, err := doctorReport(t, doctorConfig{transport: "mseh", regionFile: region,
		databaseURL: "postgres://device_audit:pw@127.0.0.1:1/device_audit?sslmode=disable&connect_timeout=1"})
	if err == nil {
		t.Fatalf("doctor passed:\n%s", out)
	}
	for _, want := range []string{
		`FIX  Transport: unknown transport "mseh"`,
		"FIX  Database: cannot connect",
		"FIX  Relay region:",
		"FIX  Part prices: the ebay provider key must be the application keyset as client_id:client_secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "only-an-id") {
		t.Fatal("report printed the provider key")
	}
}

func TestDoctorRejectsInvalidPredictionIntervals(t *testing.T) {
	out, err := doctorReport(t, doctorConfig{
		predictionMinInterval:   2 * time.Hour,
		predictionMinSet:        true,
		predictionSweepInterval: 0,
		predictionSweepSet:      true,
	})
	if err == nil {
		t.Fatalf("doctor accepted invalid prediction intervals:\n%s", out)
	}
	for _, want := range []string{
		"FIX  Prediction minimum interval",
		"FIX  Prediction sweep interval",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

// An unusable enrollment CA must reach the report with a fix, not end
// --check-config before any check runs.
func TestDoctorReportsEnrollmentCA(t *testing.T) {
	err := run(context.Background(), []string{"--check-config", "--enrollment-ca-file", filepath.Join(t.TempDir(), "missing.pem")}, environment{})
	if err == nil || !strings.Contains(err.Error(), "configuration problem(s)") {
		t.Fatalf("check-config stopped before the report: %v", err)
	}
	keyOnly := filepath.Join(t.TempDir(), "ca.pem")
	writeEd25519Key(t, keyOnly)
	out, err := doctorReport(t, doctorConfig{enrollmentCAFile: keyOnly})
	if err == nil || !strings.Contains(out, "FIX  Enrollment CA: invalid enrollment CA") || !strings.Contains(out, "rerun sh infra/deploy/setup.sh") {
		t.Fatalf("report:\n%s", out)
	}
}
