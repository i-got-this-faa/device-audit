package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	server, caFile, repo, db, service := postgresEnrollment(t, configured, "deployment:installer-test")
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
	accepted, caps, err := installerEnrollWithCapabilities(ctx, s, cfg, "", log.logf)
	if err != nil {
		t.Fatalf("installer enrollment: %v\n%s", err, log)
	}
	if !slices.Contains(caps, contracts.CapabilityComponentPartNumber) || !slices.Contains(caps, contracts.CapabilityInstallerTokenRequestV2) {
		t.Fatalf("installer enrollment caps = %v, want %s and %s", caps, contracts.CapabilityComponentPartNumber, contracts.CapabilityInstallerTokenRequestV2)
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

	// This controller had no mesh server at admission, so no delivery files
	// were saved. Once it has one, rerunning the installer fetches them for the
	// admitted identity without spending another use.
	if s.hasMeshDelivery() || !strings.Contains(log.String(), "no mesh server configured") {
		t.Fatalf("mesh delivery without a mesh server:\n%s", log)
	}
	delivery := testMeshDelivery(t)
	if err := service.SetMeshDelivery(&delivery); err != nil {
		t.Fatal(err)
	}
	if again, err := installerEnroll(ctx, s, cfg, log.logf); err != nil || again != accepted {
		t.Fatalf("backfill receipt=%+v err=%v", again, err)
	}
	if !s.hasMeshDelivery() {
		t.Fatalf("mesh delivery was not backfilled:\n%s", log)
	}
	if err := db.QueryRow(`SELECT uses FROM enrollment_installers WHERE id=$1`, issued.Installer.ID).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("backfill spent a use: uses=%d err=%v", uses, err)
	}
	// The address carries the mesh PSK: a key that is not a live installer's
	// is refused.
	client, origin, err := enrollmentClient(server.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := fetchMeshDelivery(ctx, client, origin, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("unknown installer key read mesh delivery: %v", err)
	}

	// The Windows service path deletes the config, which holds the key, once
	// the identity is admitted.
	serviceStore, stateDir := testStore(t)
	path := writeInstallerConfig(t, issued.Config)
	serviceCfg := testServiceConfig(t, stateDir)
	serviceCfg.Enrollment = &serviceEnrollment{ConfigFile: path, NameSuffix: "front-desk"}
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
	for device, want := range map[string]string{accepted.DeviceID: "lab-001", receipt.DeviceID: "lab-front-desk"} {
		state, err := repo.DeviceState(ctx, device)
		if err != nil || state.Name != want || !strings.Contains(log.String(), "Enrolled as "+want) {
			t.Fatalf("expected %s for %s, got %q, err=%v, logs=%s", want, device, state.Name, err, log)
		}
	}
	// The service admission also received mesh delivery in its response.
	if !serviceStore.hasMeshDelivery() {
		t.Fatal("service admission did not save mesh delivery")
	}

	if _, _, err := repo.RevokeInstaller(ctx, issued.Installer.ID, "https://id.example.test", "admin:test"); err != nil {
		t.Fatal(err)
	}
	if _, err := fetchMeshDelivery(ctx, client, origin, cfg.InstallerKey); err == nil {
		t.Fatal("revoked installer key read mesh delivery")
	}
}

func TestInstallerEnrollmentRefusesOtherDeployment(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	server, caFile, repo, db, _ := postgresEnrollment(t, configured, "deployment:real")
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
		"custom suffix":        {serviceEnrollment{ConfigFile: outside, NameSuffix: "pc-1"}, true},
		"invalid suffix":       {serviceEnrollment{ConfigFile: outside, NameSuffix: "-pc"}, false},
		"bootstrap suffix":     {serviceEnrollment{Origin: "https://a.test", BootstrapFile: outside, NameSuffix: "pc"}, false},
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

// distinctTLSServer creates an httptest.Server with its own unique self-signed
// certificate (httptest.NewTLSServer reuses a single shared certificate).
func distinctTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, cert, certPEM
}

// A priority list can mix a private-CA LAN origin with a public-CA domain
// fallback: discovery trusts ca_pem first and falls back to system roots on
// TLS verification failure, while still refusing untrusted certificates.
func TestDiscoverControllerMixedPrivateAndPublicCA(t *testing.T) {
	deploymentID := "deployment:mixed-ca"
	discoveryHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/enrollment/discovery" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...))
		_ = json.NewEncoder(w).Encode(contracts.EnrollmentDiscoveryV1{
			SchemaVersion:    contracts.EnrollmentDiscoveryV1Version,
			DeploymentSHA256: contracts.DeploymentDigestV1(deploymentID),
		})
	})

	_, _, privateCAPEM := distinctTLSServer(t, discoveryHandler)
	publicServer, publicCert, _ := distinctTLSServer(t, discoveryHandler)
	untrustedServer, _, _ := distinctTLSServer(t, discoveryHandler)

	publicPool := x509.NewCertPool()
	publicPool.AddCert(publicCert)
	prevSystemRoots := systemRootCAs
	systemRootCAs = func() *x509.CertPool { return publicPool }
	t.Cleanup(func() { systemRootCAs = prevSystemRoots })

	// Dead private origin + public-CA fallback succeeds with privateCAPEM set.
	cfg := contracts.EnrollmentConfigV1{
		DeploymentID: deploymentID,
		Origins:      []string{closedOrigin(t), publicServer.URL},
	}
	log := &testLog{}
	client, origin, err := discoverController(context.Background(), cfg, privateCAPEM, true, log.logf)
	if err != nil {
		t.Fatalf("expected public-CA fallback to succeed: %v\n%s", err, log)
	}
	client.CloseIdleConnections()
	if origin != publicServer.URL {
		t.Fatalf("got origin %q, want %q", origin, publicServer.URL)
	}

	// Untrusted cert is rejected even with system-root fallback enabled.
	cfg.Origins = []string{untrustedServer.URL}
	if client, _, err := discoverController(context.Background(), cfg, privateCAPEM, true, log.logf); err == nil {
		client.CloseIdleConnections()
		t.Fatal("untrusted origin was accepted")
	}
}

func testMeshDelivery(t *testing.T) contracts.MeshDeliveryConfigV1 {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	ackPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	meshIdentity, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	meshKey := hex.EncodeToString(meshIdentity.PublicKey().Bytes())
	cfg := contracts.MeshDeliveryConfigV1{
		MeshServerKey:       meshKey,
		MeshAddress:         "tc:synthetic-mesh-address-with-psk",
		ControllerAckKeyPEM: ackPEM,
		DERPRegion:          json.RawMessage(`{"RegionID":900,"Nodes":[{"Name":"900a","RegionID":900,"HostName":"da-relay.faaa.me","DERPPort":443,"STUNPort":-1}]}`),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("MeshDeliveryConfigV1.Validate: %v", err)
	}
	return cfg
}

func TestSaveAndLoadProvisionedMeshDelivery(t *testing.T) {
	store, stateDir := testStore(t)
	cfg := testMeshDelivery(t)
	// An interrupted earlier save left one matching file; the save resumes.
	if err := store.write("mesh-address", []byte(cfg.MeshAddress+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.write(provisionedDERPRegionFile, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.saveMeshDelivery(cfg); err != nil {
		t.Fatalf("saveMeshDelivery: %v", err)
	}
	loaded := loadProvisionedDelivery(stateDir)
	if loaded == nil {
		t.Fatal("loadProvisionedDelivery returned nil")
	}
	if loaded.MeshServerKey != cfg.MeshServerKey {
		t.Fatalf("meshKey=%q want %q", loaded.MeshServerKey, cfg.MeshServerKey)
	}
	if _, err := loadControllerPublicKey(loaded.ControllerAckKeyFile); err != nil {
		t.Fatalf("loadControllerPublicKey: %v", err)
	}
	// A file that disagrees with the controller is never replaced silently.
	other := cfg
	other.MeshAddress = "tc:another-address"
	if err := store.saveMeshDelivery(other); err == nil || !strings.Contains(err.Error(), "mesh-address differs") {
		t.Fatalf("differing mesh-address err=%v", err)
	}
}

func TestFetchMeshDeliveryAllowsFullSizedRegion(t *testing.T) {
	cfg := testMeshDelivery(t)
	cfg.DERPRegion = json.RawMessage(`{"RegionID":900,"RegionName":"` + strings.Repeat("r", 16320) + `"}`)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil || len(raw) <= 16384 {
		t.Fatalf("fixture length=%d error=%v", len(raw), err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer server.Close()
	got, err := fetchMeshDelivery(context.Background(), server.Client(), server.URL, "installer-test")
	if err != nil || string(got.DERPRegion) != string(cfg.DERPRegion) {
		t.Fatalf("did not read the full configuration: %v", err)
	}
}

func TestSaveMaximumSizeProvisionedRelayIsIdempotent(t *testing.T) {
	store, _ := testStore(t)
	cfg := testMeshDelivery(t)
	region := strings.TrimSuffix(string(cfg.DERPRegion), "}") + `,"RegionName":"`
	tail := `"}`
	cfg.DERPRegion = json.RawMessage(region + strings.Repeat("r", 16384-len(region)-len(tail)) + tail)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.saveMeshDelivery(cfg); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
}

// Drop responses after the real handler has committed. The first device
// reconciles in-process, the second must recover after a store reopen.
func TestInstallerLostResponsesPostgres(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%t", restart), func(t *testing.T) {
			ctx := t.Context()
			server, _, repo, db, service := postgresEnrollment(t, configured, "deployment:lost-reply")
			delivery := testMeshDelivery(t)
			if err := service.SetMeshDelivery(&delivery); err != nil {
				t.Fatal(err)
			}
			var tokens, admissions atomic.Int32
			store, path := testStore(t)
			marker := filepath.Join(path, "admission.pending")
			var lostToken atomic.Value
			proxy, _, ca := distinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				drop := false
				switch r.URL.Path {
				case "/v1/enrollment/installer-tokens":
					drop = tokens.Add(1) == 1
				case "/v1/enrollment":
					if _, err := os.Stat(marker); err != nil {
						t.Error("missing marker before admission POST")
					}
					drop = admissions.Add(1) == 1 || restart
				}
				if !drop {
					server.Config.Handler.ServeHTTP(w, r)
					return
				}
				recorded := httptest.NewRecorder()
				server.Config.Handler.ServeHTTP(recorded, r)
				if r.URL.Path == "/v1/enrollment/installer-tokens" {
					var token contracts.BootstrapTokenV1
					if json.Unmarshal(recorded.Body.Bytes(), &token) != nil || token.Validate() != nil {
						t.Error("expected committed bootstrap token")
					}
					lostToken.Store(token.Token)
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
			}))
			caText := string(ca)
			settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{proxy.URL}, CAPEM: &caText}
			issued, err := repo.CreateInstaller(ctx, contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Lost response", DevicePrefix: "lab", MaxUses: 1, LifetimeHours: 1}, settings, "https://id.example.test", "admin:test")
			if err != nil {
				t.Fatal(err)
			}
			log := &testLog{}
			accepted, caps, err := installerEnrollWithCapabilities(ctx, store, issued.Config, "", log.logf)
			if restart {
				if err == nil {
					t.Fatal("fabricated receipt during outage")
				}
				if _, readErr := store.read(receiptFile); !errors.Is(readErr, os.ErrNotExist) {
					t.Fatal("unexpected receipt during outage")
				}
				if _, err := os.Stat(marker); err != nil {
					t.Fatal("lost pending marker")
				}
				before, readErr := store.read(keyFile)
				if readErr != nil {
					t.Fatal(readErr)
				}
				store.close()
				store, err = openIdentityStore(path, false)
				if err != nil {
					t.Fatal(err)
				}
				defer store.close()
				accepted, caps, err = installerEnrollWithCapabilities(ctx, store, issued.Config, "", log.logf)
				after, readErr := store.read(keyFile)
				if readErr != nil || !bytes.Equal(before, after) {
					t.Fatal("identity changed on retry")
				}
			}
			if err != nil || accepted.Validate() != nil || accepted.MeshDelivery != nil || !store.hasMeshDelivery() {
				t.Fatalf("failed to recover receipt and delivery: %v", err)
			}
			if !slices.Contains(caps, contracts.CapabilityComponentPartNumber) || !slices.Contains(caps, contracts.CapabilityInstallerTokenRequestV2) {
				t.Fatalf("recovered installer caps = %v, want %s and %s", caps, contracts.CapabilityComponentPartNumber, contracts.CapabilityInstallerTokenRequestV2)
			}
			var uses, bindings, tokenRows int
			if err := db.QueryRow(`SELECT uses,(SELECT count(*) FROM device_network_bindings),(SELECT count(*) FROM bootstrap_tokens) FROM enrollment_installers`).Scan(&uses, &bindings, &tokenRows); err != nil || uses != 1 || bindings != 1 || tokenRows != 1 {
				t.Fatalf("uses=%d bindings=%d rows=%d error=%v", uses, bindings, tokenRows, err)
			}
			if tokens.Load() != 3 || admissions.Load() < 2 {
				t.Fatalf("tokens=%d admissions=%d", tokens.Load(), admissions.Load())
			}
			receipt, err := store.read(receiptFile)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{issued.Config.InstallerKey, lostToken.Load().(string), delivery.MeshAddress} {
				if strings.Contains(log.String(), secret) || bytes.Contains(receipt, []byte(secret)) {
					t.Fatal("secret in log or receipt")
				}
			}
		})
	}
}

func TestInstallerRequiresV2BeforeSendingKey(t *testing.T) {
	const deployment = "deployment:legacy"
	for _, tc := range []struct {
		name      string
		setHeader func(http.Header)
		wantV2    bool
	}{
		{
			name:      "no capability header (old controller)",
			setHeader: func(http.Header) {},
		},
		{
			name: "other capability without installer_token_request_v2",
			setHeader: func(h http.Header) {
				h.Set(contracts.ControllerCapabilitiesHeader, contracts.CapabilityComponentPartNumber)
			},
		},
		{
			name: "dropped Device-Audit-Installer-Token-Request header only",
			setHeader: func(h http.Header) {
				h.Set("Device-Audit-Installer-Token-Request", contracts.InstallerTokenRequestV2Version)
			},
		},
		{
			name: "unified multi-token capability header",
			setHeader: func(h http.Header) {
				h.Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.CapabilityComponentPartNumber, contracts.CapabilityInstallerTokenRequestV2))
			},
			wantV2: true,
		},
		{
			name: "repeated X-Device-Audit-Capabilities headers from proxy",
			setHeader: func(h http.Header) {
				h.Add(contracts.ControllerCapabilitiesHeader, contracts.CapabilityComponentPartNumber)
				h.Add(contracts.ControllerCapabilitiesHeader, contracts.CapabilityInstallerTokenRequestV2)
			},
			wantV2: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _, ca := distinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/enrollment/discovery" || r.Header.Get("Authorization") != "" {
					t.Error("sent credentials or attempted redemption against an incompatible controller")
					http.Error(w, "unexpected", 400)
					return
				}
				tc.setHeader(w.Header())
				_ = json.NewEncoder(w).Encode(contracts.EnrollmentDiscoveryV1{SchemaVersion: contracts.EnrollmentDiscoveryV1Version, DeploymentSHA256: contracts.DeploymentDigestV1(deployment)})
			}))
			caText := string(ca)
			cfg := contracts.EnrollmentConfigV1{SchemaVersion: contracts.EnrollmentConfigV1Version, DeploymentID: deployment, InstallerID: strings.Repeat("ab", 16), Origins: []string{server.URL}, CAPEM: &caText, DevicePrefix: "lab", InstallerKey: strings.Repeat("cd", 32), ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
			log := &testLog{}
			if !tc.wantV2 {
				store, _ := testStore(t)
				_, err := installerEnroll(t.Context(), store, cfg, log.logf)
				if err == nil || !strings.Contains(err.Error(), "Upgrade the controller") || !strings.Contains(err.Error(), "installer-token-request.v2") || !strings.Contains(err.Error(), contracts.ControllerCapabilitiesHeader) {
					t.Fatalf("missing upgrade action: %v", err)
				}
				// Existing admissions can still retrieve delivery settings on old controllers.
				client, _, err := discoverController(t.Context(), cfg, ca, false, log.logf)
				if err != nil {
					t.Fatal(err)
				}
				client.CloseIdleConnections()
				return
			}
			store, _ := testStore(t)
			if _, _, err := installerEnrollWithCapabilities(t.Context(), store, cfg, "custom", log.logf); err == nil || !strings.Contains(err.Error(), "custom device names unavailable") {
				t.Fatalf("expected a naming capability error before sending credentials: %v", err)
			}
			client, _, caps, err := discoverControllerWithCapabilities(t.Context(), cfg, ca, true, log.logf)
			if err != nil {
				t.Fatalf("expected compatible controller to pass v2 discovery: %v", err)
			}
			client.CloseIdleConnections()
			if len(caps) != 2 || caps[0] != contracts.CapabilityComponentPartNumber || caps[1] != contracts.CapabilityInstallerTokenRequestV2 {
				t.Fatalf("discovered caps = %v, want [%s %s]", caps, contracts.CapabilityComponentPartNumber, contracts.CapabilityInstallerTokenRequestV2)
			}
		})
	}
}

func TestInstallerExpiredTokenRetryPostgres(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	for _, expireAgain := range []bool{false, true} {
		t.Run(fmt.Sprintf("expireAgain=%t", expireAgain), func(t *testing.T) {
			server, _, repo, db, _ := postgresEnrollment(t, configured, "deployment:expiry")
			var challenges, exchanges atomic.Int32
			proxy, _, ca := distinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/enrollment/installer-tokens":
					exchanges.Add(1)
				case "/v1/enrollment/challenges":
					if count := challenges.Add(1); count == 1 || expireAgain {
						if _, err := db.Exec(`UPDATE bootstrap_tokens SET created_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute' WHERE NOT superseded`); err != nil {
							t.Error(err)
						}
					}
				}
				server.Config.Handler.ServeHTTP(w, r)
			}))
			caText := string(ca)
			settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{proxy.URL}, CAPEM: &caText}
			issued, err := repo.CreateInstaller(t.Context(), contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Expiry", DevicePrefix: "lab", MaxUses: 1, LifetimeHours: 1}, settings, "https://id.example.test", "admin:test")
			if err != nil {
				t.Fatal(err)
			}
			store, _ := testStore(t)
			log := &testLog{}
			accepted, err := installerEnroll(t.Context(), store, issued.Config, log.logf)
			if (err != nil) != expireAgain || (!expireAgain && accepted.Validate() != nil) || exchanges.Load() != 2 || challenges.Load() != 2 {
				t.Fatalf("expected one replacement attempt, exchanges=%d challenges=%d err=%v", exchanges.Load(), challenges.Load(), err)
			}
			var uses int
			if err := db.QueryRow("SELECT uses FROM enrollment_installers").Scan(&uses); err != nil || uses != 1 {
				t.Fatalf("uses=%d err=%v", uses, err)
			}
		})
	}
}

// A mesh delivery outage right after admission must not leave the endpoint
// silently offline: enrollment reports it, the service keeps the installer
// config, and the next run fetches delivery without spending a use. A revoked
// installer ends the retry instead of failing every start.
func TestInstallerMeshDeliveryOutagePostgres(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := t.Context()
	server, _, repo, db, service := postgresEnrollment(t, configured, "deployment:mesh-outage")
	// outage is the status the proxy answers mesh delivery reads with; 0
	// forwards them. A 403 carries the controller's "no mesh server" reason,
	// which only counts as an answer with the controller's own 404.
	var outage atomic.Int32
	outage.Store(http.StatusForbidden)
	proxy, _, ca := distinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := int(outage.Load())
		if status == 0 || r.URL.Path != "/v1/enrollment/mesh-delivery" {
			server.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "0")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(contracts.EnrollmentErrorV1{SchemaVersion: contracts.EnrollmentErrorV1Version, Reason: contracts.EnrollmentRejectionMeshDeliveryUnavailable})
	}))
	caText := string(ca)
	settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{proxy.URL}, CAPEM: &caText}
	issued, err := repo.CreateInstaller(ctx, contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Mesh outage", DevicePrefix: "lab", MaxUses: 3, LifetimeHours: 1}, settings, "https://id.example.test", "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	log := &testLog{}
	serviceAdmission := func() (*identityStore, serviceConfig, string) {
		store, stateDir := testStore(t)
		cfg := testServiceConfig(t, stateDir)
		path := writeInstallerConfig(t, issued.Config)
		cfg.Enrollment = &serviceEnrollment{ConfigFile: path}
		if err := cfg.validate(); err != nil {
			t.Fatal(err)
		}
		return store, cfg, path
	}

	// During the outage each path admits the identity and reports delivery
	// as pending.
	direct, _ := testStore(t)
	var pending *meshDeliveryPending
	if _, err := installerEnroll(ctx, direct, issued.Config, log.logf); !errors.As(err, &pending) || !strings.Contains(err.Error(), "spends no installer use") {
		t.Fatalf("installer enrollment during outage: %v", err)
	}
	if _, err := direct.status(); err != nil || direct.hasMeshDelivery() {
		t.Fatalf("direct identity status=%v delivery=%t", err, direct.hasMeshDelivery())
	}
	outage.Store(http.StatusServiceUnavailable)
	kept, keptCfg, keptPath := serviceAdmission()
	revoked, revokedCfg, revokedPath := serviceAdmission()
	for _, admitted := range []struct {
		store *identityStore
		cfg   serviceConfig
		path  string
	}{{kept, keptCfg, keptPath}, {revoked, revokedCfg, revokedPath}} {
		if _, err := admitService(ctx, admitted.store, admitted.cfg, log.logf); !errors.As(err, &pending) {
			t.Fatalf("service admission during outage: %v", err)
		}
		if _, err := os.Stat(admitted.path); err != nil {
			t.Fatalf("installer config removed before delivery: %v", err)
		}
	}

	// Once delivery is reachable, the same runs finish without another use.
	delivery := testMeshDelivery(t)
	if err := service.SetMeshDelivery(&delivery); err != nil {
		t.Fatal(err)
	}
	outage.Store(0)
	if _, err := installerEnroll(ctx, direct, issued.Config, log.logf); err != nil || !direct.hasMeshDelivery() {
		t.Fatalf("installer rerun after outage: %v\n%s", err, log)
	}
	if _, err := admitService(ctx, kept, keptCfg, log.logf); err != nil || !kept.hasMeshDelivery() {
		t.Fatalf("service restart after outage: %v\n%s", err, log)
	}
	if _, err := os.Stat(keptPath); !os.IsNotExist(err) {
		t.Fatalf("installer config kept after delivery: %v", err)
	}
	var uses int
	if err := db.QueryRow(`SELECT uses FROM enrollment_installers WHERE id=$1`, issued.Installer.ID).Scan(&uses); err != nil || uses != 3 {
		t.Fatalf("uses=%d err=%v", uses, err)
	}

	// A revoked installer can never fetch delivery: its config is removed
	// and the next start runs the admitted identity without it.
	if _, _, err := repo.RevokeInstaller(ctx, issued.Installer.ID, "https://id.example.test", "admin:test"); err != nil {
		t.Fatal(err)
	}
	if _, err := admitService(ctx, revoked, revokedCfg, log.logf); err == nil || !strings.Contains(err.Error(), "installer revoked") || !strings.Contains(err.Error(), "issue a new installer") {
		t.Fatalf("service restart with revoked installer: %v", err)
	}
	if _, err := os.Stat(revokedPath); !os.IsNotExist(err) {
		t.Fatalf("revoked installer config kept: %v", err)
	}
	if _, err := admitService(ctx, revoked, revokedCfg, log.logf); err != nil || revoked.hasMeshDelivery() {
		t.Fatalf("start after revoked installer: err=%v delivery=%t", err, revoked.hasMeshDelivery())
	}
	original, err := revoked.status()
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := repo.CreateInstaller(ctx, contracts.EnrollmentInstallerRequestV1{SchemaVersion: contracts.EnrollmentInstallerRequestV1Version, Label: "Replacement", DevicePrefix: "other", MaxUses: 1, LifetimeHours: 1}, settings, "https://id.example.test", "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	wrong := replacement.Config
	wrong.DeploymentID = "deployment:other"
	revokedCfg.Enrollment.ConfigFile = writeInstallerConfig(t, wrong)
	if _, err := admitService(ctx, revoked, revokedCfg, log.logf); err == nil || !strings.Contains(err.Error(), "same deployment") {
		t.Errorf("wrong deployment: %v", err)
	}
	revokedCfg.Enrollment.ConfigFile = writeInstallerConfig(t, replacement.Config)
	if got, err := admitService(ctx, revoked, revokedCfg, log.logf); err != nil || got != original || !revoked.hasMeshDelivery() {
		t.Fatalf("replacement failed: %v", err)
	}
	if err := db.QueryRow("SELECT uses FROM enrollment_installers WHERE id=$1", replacement.Installer.ID).Scan(&uses); err != nil || uses != 0 {
		t.Fatalf("replacement uses=%d err=%v", uses, err)
	}
	if strings.Contains(log.String(), issued.Config.InstallerKey) || strings.Contains(log.String(), delivery.MeshAddress) {
		t.Fatal("secret in log")
	}
}
