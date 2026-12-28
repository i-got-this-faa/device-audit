package controller

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func (b *enrollmentTestBed) do(t *testing.T, method, path string, body any, headers map[string]string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, b.server.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := b.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s response can be cached", method, path)
	}
	return response.StatusCode, data
}

func (b *enrollmentTestBed) saveSettings(t *testing.T, origins ...string) {
	t.Helper()
	status, data := b.do(t, http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: origins}, b.adminHeaders())
	if status != http.StatusOK {
		t.Fatalf("save settings status=%d body=%s", status, data)
	}
}

func (b *enrollmentTestBed) createInstaller(t *testing.T, prefix string, uses, hours int) c.EnrollmentInstallerIssuedV1 {
	t.Helper()
	status, data := b.do(t, http.MethodPost, "/admin/enrollment-installers", c.EnrollmentInstallerRequestV1{SchemaVersion: c.EnrollmentInstallerRequestV1Version, Label: "Lab " + prefix, DevicePrefix: prefix, MaxUses: uses, LifetimeHours: hours}, b.adminHeaders())
	if status != http.StatusCreated {
		t.Fatalf("create installer status=%d body=%s", status, data)
	}
	var issued c.EnrollmentInstallerIssuedV1
	if err := json.Unmarshal(data, &issued); err != nil {
		t.Fatal(err)
	}
	if err := issued.Validate(); err != nil {
		t.Fatal(err)
	}
	return issued
}

func installerRequest(t *testing.T, cfg c.EnrollmentConfigV1, keys enrollmentKeys, device string) c.InstallerTokenRequestV2 {
	t.Helper()
	return namedInstallerRequest(t, cfg, keys, device, "")
}

func namedInstallerRequest(t *testing.T, cfg c.EnrollmentConfigV1, keys enrollmentKeys, device, name string) c.InstallerTokenRequestV2 {
	t.Helper()
	start := c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: cfg.DeploymentID, DeviceID: device, PublicKey: hex.EncodeToString(keys.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(keys.networkPublic[:])}
	request, err := c.NewNamedInstallerTokenRequestV2(start, cfg.InstallerID, name, keys.signing)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func (b *enrollmentTestBed) redeem(t *testing.T, cfg c.EnrollmentConfigV1, keys enrollmentKeys) (int, c.BootstrapTokenV1) {
	t.Helper()
	request := installerRequest(t, cfg, keys, installerDevice(t, cfg.DevicePrefix, keys))
	status, data := b.do(t, http.MethodPost, "/v1/enrollment/installer-tokens", request, map[string]string{"Authorization": "Bearer " + cfg.InstallerKey})
	var token c.BootstrapTokenV1
	if status == http.StatusCreated {
		if err := json.Unmarshal(data, &token); err != nil || token.Validate() != nil {
			t.Fatal("invalid redeemed token")
		}
	} else {
		var rejection c.EnrollmentErrorV1
		if err := json.Unmarshal(data, &rejection); err != nil || rejection.Validate() != nil {
			t.Fatalf("invalid rejection %s: %v", data, err)
		}
	}
	return status, token
}

func installerDevice(t *testing.T, prefix string, keys enrollmentKeys) string {
	t.Helper()
	keyID, err := c.SigningKeyIDV1(keys.signing.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	device, err := c.InstallerDeviceIDV1(prefix, keyID)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func TestInstallerOnboardingEndToEnd(t *testing.T) {
	b := newEnrollmentTestBed(t)

	// Discovery names the deployment without any credential.
	status, data := b.do(t, http.MethodGet, "/v1/enrollment/discovery", nil, nil)
	var discovery c.EnrollmentDiscoveryV1
	if status != http.StatusOK || json.Unmarshal(data, &discovery) != nil || discovery.Validate() != nil || discovery.DeploymentSHA256 != c.DeploymentDigestV1("deployment:enrollment-test") || strings.Contains(string(data), "deployment:enrollment-test") {
		t.Fatalf("discovery status=%d body=%s", status, data)
	}

	// An invalid public origin leaves settings required.
	b.service.SetDefaultOrigin("http://audit.example.org")
	if status, _ := b.do(t, http.MethodGet, "/admin/enrollment-settings", nil, b.adminHeaders()); status != http.StatusNotFound {
		t.Fatalf("unsaved settings status=%d", status)
	}
	status, data = b.do(t, http.MethodPost, "/admin/enrollment-installers", c.EnrollmentInstallerRequestV1{SchemaVersion: c.EnrollmentInstallerRequestV1Version, Label: "Early", DevicePrefix: "early", MaxUses: 1, LifetimeHours: 1}, b.adminHeaders())
	if status != http.StatusConflict || !strings.Contains(string(data), c.EnrollmentRejectionSettingsRequired) {
		t.Fatalf("installer before settings status=%d body=%s", status, data)
	}
	b.saveSettings(t, "https://localhost:8443", "https://10.0.0.5:8443", "https://audit.example.org")
	status, data = b.do(t, http.MethodGet, "/admin/enrollment-settings", nil, b.adminHeaders())
	var settings c.EnrollmentSettingsV1
	if status != http.StatusOK || json.Unmarshal(data, &settings) != nil || strings.Join(settings.Origins, " ") != "https://localhost:8443 https://10.0.0.5:8443 https://audit.example.org" || settings.CAPEM != nil {
		t.Fatalf("read settings status=%d body=%s", status, data)
	}

	issued := b.createInstaller(t, "lab-a", 2, 24)
	if strings.Join(issued.Config.Origins, " ") != strings.Join(settings.Origins, " ") || issued.Config.DeploymentID != "deployment:enrollment-test" {
		t.Fatal("installer config does not carry the saved settings")
	}
	var stored []byte
	if err := b.db.QueryRow(`SELECT key_sha256 FROM enrollment_installers WHERE id=$1`, issued.Installer.ID).Scan(&stored); err != nil || bytes.Contains(stored, []byte(issued.Config.InstallerKey)) || len(stored) != 32 {
		t.Fatalf("installer key storage err=%v", err)
	}

	// An endpoint derives its device ID from its own key and enrolls.
	keys := newEnrollmentKeys(t)
	device := installerDevice(t, "lab-a", keys)
	status, token := b.redeem(t, issued.Config, keys)
	if status != http.StatusCreated || token.DeviceID != device || token.DeploymentID != issued.Config.DeploymentID {
		t.Fatalf("redeem status=%d", status)
	}
	challenge := b.challenge(t, token, keys)
	b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
	var issuer, subject string
	if err := b.db.QueryRow(`SELECT issued_by_issuer,issued_by_subject FROM bootstrap_tokens WHERE device_id=$1`, device).Scan(&issuer, &subject); err != nil || issuer != c.InstallerTokenIssuerV1 || subject != issued.Installer.ID {
		t.Fatalf("token provenance issuer=%q subject=%q err=%v", issuer, subject, err)
	}

	// A lost admission response recovers the original receipt, never a second token.
	request := installerRequest(t, issued.Config, keys, device)
	status, data = b.do(t, http.MethodPost, "/v1/enrollment/installer-tokens", request, map[string]string{"Authorization": "Bearer " + issued.Config.InstallerKey})
	var recovered c.EnrollmentAcceptedV1
	if status != http.StatusOK || json.Unmarshal(data, &recovered) != nil || recovered.Validate() != nil || recovered.SigningKeyID != challenge.SigningKeyID || recovered.NetworkPublicKey != challenge.NetworkPublicKey {
		t.Fatalf("admission recovery status=%d", status)
	}
	if _, err := b.db.Exec(`UPDATE device_enrollments SET last_sequence=2 WHERE device_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.redeem(t, issued.Config, keys); status != http.StatusConflict {
		t.Fatalf("recovered stale sequence status=%d", status)
	}

	// A bootstrap token is pinned to the requesting key pair.
	other := newEnrollmentKeys(t)
	status, token = b.redeem(t, issued.Config, newEnrollmentKeys(t))
	if status != http.StatusCreated {
		t.Fatalf("second redeem status=%d", status)
	}
	start := c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: token.DeploymentID, DeviceID: token.DeviceID, PublicKey: hex.EncodeToString(other.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(other.networkPublic[:])}
	if status, _ := b.do(t, http.MethodPost, "/v1/enrollment/challenges", start, map[string]string{"Authorization": "Bearer " + token.Token}); status != http.StatusForbidden {
		t.Fatalf("mismatched key challenge status=%d", status)
	}

	// Two uses are spent; the cap holds.
	if status, _ := b.redeem(t, issued.Config, newEnrollmentKeys(t)); status != http.StatusForbidden {
		t.Fatalf("exhausted installer status=%d", status)
	}
	status, data = b.do(t, http.MethodGet, "/admin/enrollment-installers", nil, b.adminHeaders())
	var list c.EnrollmentInstallerListV1
	if status != http.StatusOK || json.Unmarshal(data, &list) != nil || list.Validate() != nil || len(list.Installers) != 1 || list.Installers[0].Uses != 2 {
		t.Fatalf("installer list status=%d body=%s", status, data)
	}
	if strings.Contains(string(data), issued.Config.InstallerKey) {
		t.Fatal("installer list discloses the key")
	}
}

func TestInstallerRefusals(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.saveSettings(t, "https://audit.example.org")
	issued := b.createInstaller(t, "lab", 10, 1)
	key := issued.Config.InstallerKey
	device := func() string { return installerDevice(t, "lab", newEnrollmentKeys(t)) }

	for name, test := range map[string]struct {
		key, device string
		want        int
	}{
		"wrong prefix":     {key, installerDevice(t, "other", newEnrollmentKeys(t)), http.StatusBadRequest},
		"free-form device": {key, "lab-laptop", http.StatusBadRequest},
		"unknown key":      {strings.Repeat("ab", 32), device(), http.StatusForbidden},
		"short key":        {"abcd", device(), http.StatusForbidden},
	} {
		request := installerRequest(t, issued.Config, newEnrollmentKeys(t), test.device)
		if status, _ := b.do(t, http.MethodPost, "/v1/enrollment/installer-tokens", request, map[string]string{"Authorization": "Bearer " + test.key}); status != test.want {
			t.Errorf("%s: status=%d want=%d", name, status, test.want)
		}
	}

	// Revocation stops the key and the tokens it issued but nobody redeemed.
	keys := newEnrollmentKeys(t)
	status, token := b.redeem(t, issued.Config, keys)
	if status != http.StatusCreated {
		t.Fatalf("redeem status=%d", status)
	}
	b.clock.Advance(time.Second)
	status, data := b.do(t, http.MethodPost, "/admin/enrollment-installers/"+issued.Installer.ID+"/revocation", nil, b.adminHeaders())
	var revoked c.EnrollmentInstallerV1
	if status != http.StatusOK || json.Unmarshal(data, &revoked) != nil || revoked.Validate() != nil || revoked.RevokedAt == nil {
		t.Fatalf("revoke status=%d body=%s", status, data)
	}
	request := installerRequest(t, issued.Config, keys, token.DeviceID)
	if status, body := b.do(t, http.MethodPost, "/v1/enrollment/installer-tokens", request, map[string]string{"Authorization": "Bearer " + key}); status != http.StatusForbidden || !bytes.Contains(body, []byte(c.EnrollmentRejectionInstallerRevoked)) || bytes.Contains(body, []byte(key)) || bytes.Contains(body, []byte(token.Token)) {
		t.Fatalf("incorrect or unsafe revoked installer response, status=%d", status)
	}
	start := c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: token.DeploymentID, DeviceID: token.DeviceID, PublicKey: hex.EncodeToString(keys.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(keys.networkPublic[:])}
	if status, _ := b.do(t, http.MethodPost, "/v1/enrollment/challenges", start, map[string]string{"Authorization": "Bearer " + token.Token}); status != http.StatusForbidden {
		t.Fatalf("token from a revoked installer status=%d", status)
	}
	if status, _ := b.do(t, http.MethodPost, "/admin/enrollment-installers/"+strings.Repeat("0", 32)+"/revocation", nil, b.adminHeaders()); status != http.StatusNotFound {
		t.Fatalf("unknown installer revocation status=%d", status)
	}

	// Expiry: a token never outlives its installer, and an expired key is refused.
	short := b.createInstaller(t, "short", 5, 1)
	b.clock.Advance(59*time.Minute + 55*time.Second)
	status, token = b.redeem(t, short.Config, newEnrollmentKeys(t))
	if status != http.StatusCreated || token.ExpiresAt != short.Installer.ExpiresAt {
		t.Fatalf("near-expiry redeem status=%d expires=%s installer=%s", status, token.ExpiresAt, short.Installer.ExpiresAt)
	}
	b.clock.Advance(5 * time.Second)
	if status, _ := b.redeem(t, short.Config, newEnrollmentKeys(t)); status != http.StatusForbidden {
		t.Fatalf("expired installer status=%d", status)
	}
}

func TestInstallerAdministration(t *testing.T) {
	b := newEnrollmentTestBed(t)
	viewer, viewerCSRF := b.addSession(t, "viewer:test", auth.RoleViewer, 0)
	stale, staleCSRF := b.addSession(t, "admin:stale", auth.RoleAdmin, 6*time.Minute)
	headers := func(session, csrf string) map[string]string {
		return map[string]string{"Cookie": "__Host-device-audit-session=" + session, "Origin": "https://console.example.test", "X-CSRF-Token": csrf}
	}
	settings := c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://audit.example.org"}}
	for name, test := range map[string]struct {
		method, path string
		body         any
		headers      map[string]string
		want         int
	}{
		"viewer reads settings":     {http.MethodGet, "/admin/enrollment-settings", nil, headers(viewer, viewerCSRF), http.StatusForbidden},
		"viewer lists installers":   {http.MethodGet, "/admin/enrollment-installers", nil, headers(viewer, viewerCSRF), http.StatusForbidden},
		"stale admin saves":         {http.MethodPut, "/admin/enrollment-settings", settings, headers(stale, staleCSRF), http.StatusForbidden},
		"anonymous saves":           {http.MethodPut, "/admin/enrollment-settings", settings, nil, http.StatusUnauthorized},
		"missing CSRF":              {http.MethodPut, "/admin/enrollment-settings", settings, map[string]string{"Cookie": "__Host-device-audit-session=" + b.session, "Origin": "https://console.example.test"}, http.StatusForbidden},
		"plain http origin":         {http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"http://audit.example.org"}}, b.adminHeaders(), http.StatusBadRequest},
		"origin with path":          {http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://audit.example.org/x"}}, b.adminHeaders(), http.StatusBadRequest},
		"duplicate origins":         {http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://a.test", "https://a.test"}}, b.adminHeaders(), http.StatusBadRequest},
		"private key as CA":         {http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://a.test"}, CAPEM: ptr("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")}, b.adminHeaders(), http.StatusBadRequest},
		"lifetime over 30 days":     {http.MethodPost, "/admin/enrollment-installers", c.EnrollmentInstallerRequestV1{SchemaVersion: c.EnrollmentInstallerRequestV1Version, Label: "x", DevicePrefix: "x", MaxUses: 1, LifetimeHours: 721}, b.adminHeaders(), http.StatusBadRequest},
		"stale admin creates":       {http.MethodPost, "/admin/enrollment-installers", c.EnrollmentInstallerRequestV1{SchemaVersion: c.EnrollmentInstallerRequestV1Version, Label: "x", DevicePrefix: "x", MaxUses: 1, LifetimeHours: 1}, headers(stale, staleCSRF), http.StatusForbidden},
		"stale admin revokes":       {http.MethodPost, "/admin/enrollment-installers/" + strings.Repeat("0", 32) + "/revocation", nil, headers(stale, staleCSRF), http.StatusForbidden},
		"malformed installer ID":    {http.MethodPost, "/admin/enrollment-installers/xyz/revocation", nil, b.adminHeaders(), http.StatusBadRequest},
		"query string on discovery": {http.MethodGet, "/v1/enrollment/discovery?x=1", nil, nil, http.StatusBadRequest},
	} {
		if status, data := b.do(t, test.method, test.path, test.body, test.headers); status != test.want {
			t.Errorf("%s: status=%d want=%d body=%s", name, status, test.want, data)
		}
	}
	var count int
	if err := b.db.QueryRow(`SELECT (SELECT count(*) FROM enrollment_settings) + (SELECT count(*) FROM enrollment_installers)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("refused requests stored rows=%d err=%v", count, err)
	}
}

// Padding the CA cannot push an installer config past the size the endpoint
// reads: settings store the certificates in canonical form.
func TestInstallerConfigFitsTheEndpointLimit(t *testing.T) {
	b := newEnrollmentTestBed(t)
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.server.Certificate().Raw}))
	padded := certificate + strings.Repeat("\t", c.MaxEnrollmentCAPEMBytesV1-len(certificate))
	origins := make([]string, c.MaxEnrollmentOriginsV1)
	for i := range origins {
		origins[i] = fmt.Sprintf("https://%sh%d.example.org:8443", strings.Repeat("abcdefghij.", 18), i)
	}
	status, data := b.do(t, http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: origins, CAPEM: &padded}, b.adminHeaders())
	var saved c.EnrollmentSettingsV1
	if status != http.StatusOK || json.Unmarshal(data, &saved) != nil || saved.CAPEM == nil || *saved.CAPEM != certificate {
		t.Fatalf("save padded settings status=%d body=%.200s", status, data)
	}
	issued := b.createInstaller(t, "lab", 1, 1)
	encoded, err := json.MarshalIndent(issued.Config, "", "  ")
	if err != nil || len(encoded) > c.MaxEnrollmentConfigBytesV1 {
		t.Fatalf("installer config is %d bytes, over the endpoint limit %d", len(encoded), c.MaxEnrollmentConfigBytesV1)
	}
}

func TestInstallerReservationConcurrentRetries(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.saveSettings(t, "https://audit.example.org")
	cfg := b.createInstaller(t, "lab", 1, 1).Config
	keys := newEnrollmentKeys(t)
	device := installerDevice(t, cfg.DevicePrefix, keys)
	request := installerRequest(t, cfg, keys, device)
	reject := func(req c.InstallerTokenRequestV2, reason string) {
		t.Helper()
		_, err := b.repo.RedeemInstaller(t.Context(), cfg.InstallerKey, req)
		var rejected *RepositoryRejection
		if !errors.As(err, &rejected) || rejected.Reason != reason {
			t.Fatalf("want %s, got %v", reason, err)
		}
	}
	wrong := cfg
	wrong.DeploymentID = "other"
	reject(installerRequest(t, wrong, keys, device), c.EnvelopeRejectionDeploymentMismatch)
	wrong = cfg
	wrong.InstallerID = strings.Repeat("aa", 16)
	reject(installerRequest(t, wrong, keys, device), c.EnvelopeRejectionBootstrapInvalid)
	forged := request
	forged.DeviceID = "another"
	reject(forged, c.EnvelopeRejectionInvalidSignature)
	const count = 12
	type reply struct {
		result InstallerRedemption
		err    error
	}
	replies := make(chan reply, count)
	start := make(chan struct{})
	for range count {
		go func() {
			<-start
			result, err := b.repo.RedeemInstaller(t.Context(), cfg.InstallerKey, request)
			replies <- reply{result, err}
		}()
	}
	close(start)
	var first c.BootstrapTokenV1
	for i := range count {
		got := <-replies
		if got.err != nil || got.result.Token.Validate() != nil {
			t.Fatalf("concurrent redeem: %v", got.err)
		}
		if i == 0 {
			first = got.result.Token
		} else if first != got.result.Token {
			t.Fatal("concurrent retries changed token or expiry")
		}
	}
	var digest []byte
	var signingID string
	var uses, rows int
	if err := b.db.QueryRow(`SELECT uses,(SELECT count(*) FROM bootstrap_tokens),token_sha256,installer_signing_key_id FROM enrollment_installers CROSS JOIN bootstrap_tokens`).Scan(&uses, &rows, &digest, &signingID); err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte(first.Token))
	full, _ := request.VerifiedSigningKeyID()
	if uses != 1 || rows != 1 || !bytes.Equal(digest, expected[:]) || signingID != full {
		t.Fatal("reservation accounting, fingerprint or digest mismatch")
	}
	other := newEnrollmentKeys(t)
	reject(installerRequest(t, cfg, other, installerDevice(t, "lab", other)), c.EnrollmentRejectionInstallerExhausted)
	changed := keys
	changed.networkPublic = other.networkPublic
	reject(installerRequest(t, cfg, changed, device), c.EnvelopeRejectionEnrollmentConflict)
	if _, err := b.repo.StartEnrollment(t.Context(), first.Token, c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: cfg.DeploymentID, DeviceID: device, PublicKey: request.PublicKey, NetworkPublicKey: hex.EncodeToString(other.networkPublic[:])}); err == nil {
		t.Fatal("accepted substituted network key")
	}
	b.challenge(t, first, keys)
	b.clock.Advance(10 * time.Minute)
	renewed, err := b.repo.RedeemInstaller(t.Context(), cfg.InstallerKey, request)
	if err != nil || renewed.Token.Token == first.Token {
		t.Fatalf("refresh expired token at use cap: %v", err)
	}
	if err := b.db.QueryRow(`SELECT uses,(SELECT count(*) FROM bootstrap_tokens WHERE NOT superseded) FROM enrollment_installers`).Scan(&uses, &rows); err != nil || uses != 1 || rows != 1 {
		t.Fatalf("invalid refresh uses=%d current=%d err=%v", uses, rows, err)
	}
	b.challenge(t, renewed.Token, keys)
	b.clock.Advance(50 * time.Minute)
	reject(request, c.EnrollmentRejectionInstallerExpired)
}

func TestInstallerLegacyUpgrade(t *testing.T) {
	b := newEnrollmentTestBed(t)
	resp, err := b.server.Client().Get(b.server.URL + "/v1/enrollment/discovery")
	if err != nil {
		t.Fatal(err)
	}
	var discovery c.EnrollmentDiscoveryV1
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&discovery); err != nil || discovery.Validate() != nil {
		t.Fatalf("strict discovery v1 decode failed for old agent: err=%v discovery=%+v", err, discovery)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Device-Audit-Installer-Token-Request"); got != "" {
		t.Fatalf("deprecated discovery header still sent: %q", got)
	}
	capsHeader := resp.Header.Get(c.ControllerCapabilitiesHeader)
	if !c.HasCapabilityHeader(capsHeader, c.CapabilityInstallerTokenRequestV2) || !c.HasCapabilityHeader(capsHeader, c.CapabilityComponentPartNumber) {
		t.Fatalf("discovery missing unified capabilities: %q", capsHeader)
	}
	b.saveSettings(t, "https://audit.example.org")
	cfg := b.createInstaller(t, "legacy-lab", 3, 1).Config
	headers := map[string]string{"Authorization": "Bearer " + cfg.InstallerKey}
	keys := newEnrollmentKeys(t)
	device := installerDevice(t, cfg.DevicePrefix, keys)
	request := c.InstallerTokenRequestV1{SchemaVersion: c.InstallerTokenRequestV1Version, DeviceID: device}
	const path = "/v1/enrollment/installer-tokens"
	before := deprecatedInstallerRedemptions.Load()
	for _, invalid := range []any{
		c.InstallerTokenRequestV1{SchemaVersion: c.InstallerTokenRequestV2Version, DeviceID: device},
		c.InstallerTokenRequestV1{SchemaVersion: c.InstallerTokenRequestV1Version, DeviceID: "bad-prefix"},
		map[string]string{"schema_version": c.InstallerTokenRequestV1Version, "device_id": device, "signature": "invalid"},
	} {
		if status, _ := b.do(t, http.MethodPost, path, invalid, headers); status != http.StatusBadRequest {
			t.Fatalf("invalid request reached legacy path, status=%d", status)
		}
	}
	var token c.BootstrapTokenV1
	for range 2 {
		previous := token.Token
		status, data := b.do(t, http.MethodPost, path, request, headers)
		if status != http.StatusCreated || json.Unmarshal(data, &token) != nil || token.Validate() != nil || token.Token == previous {
			t.Fatalf("expected a fresh legacy token, status=%d", status)
		}
	}
	var uses, unbound int
	if err := b.db.QueryRow(`SELECT uses,(SELECT count(*) FROM bootstrap_tokens WHERE installer_signing_key_id IS NULL AND installer_network_key IS NULL) FROM enrollment_installers`).Scan(&uses, &unbound); err != nil || uses != 2 || unbound != 2 || deprecatedInstallerRedemptions.Load() != before+2 {
		t.Fatalf("legacy accounting uses=%d unbound=%d err=%v", uses, unbound, err)
	}
	// Upgrade to a v2-only controller with v1 tokens still in flight.
	service, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	service.RefuseLegacyInstallerTokens()
	mux := http.NewServeMux()
	service.Register(mux)
	b.server = httptest.NewTLSServer(mux)
	t.Cleanup(b.server.Close)
	optOutDisc, err := b.server.Client().Get(b.server.URL + "/v1/enrollment/discovery")
	if err != nil {
		t.Fatal(err)
	}
	optOutDisc.Body.Close()
	if !c.HasCapabilityHeader(optOutDisc.Header.Get(c.ControllerCapabilitiesHeader), c.CapabilityInstallerTokenRequestV2) {
		t.Fatalf("v2-only discovery must still advertise %s: %q", c.CapabilityInstallerTokenRequestV2, optOutDisc.Header.Get(c.ControllerCapabilitiesHeader))
	}
	if status, _ := b.do(t, http.MethodPost, path, request, headers); status != http.StatusBadRequest {
		t.Fatalf("legacy exchange after opt-out status=%d", status)
	}
	other := newEnrollmentKeys(t)
	start := c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: cfg.DeploymentID, DeviceID: device, PublicKey: hex.EncodeToString(other.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(other.networkPublic[:])}
	if status, _ := b.do(t, http.MethodPost, "/v1/enrollment/challenges", start, map[string]string{"Authorization": "Bearer " + token.Token}); status != http.StatusForbidden {
		t.Fatal("legacy challenge accepted a mismatched signing key")
	}
	challenge := b.challenge(t, token, keys)
	b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
	if status, _ := b.redeem(t, cfg, other); status != http.StatusCreated {
		t.Fatalf("legacy opt-out affected v2, status=%d", status)
	}
	if status, _ := b.redeem(t, cfg, newEnrollmentKeys(t)); status != http.StatusForbidden {
		t.Fatalf("legacy and signed redemptions must share a limit, status=%d", status)
	}
}

func TestInstallerBootstrapTokenScope(t *testing.T) {
	request := c.InstallerTokenRequestV2{DeploymentID: "deployment", InstallerID: "installer", NetworkPublicKey: "network"}
	token := func(r c.InstallerTokenRequestV2, signing, row string) string {
		return installerBootstrapToken(r, []byte("test"), signing, row, time.Unix(0, 0)).Token
	}
	base := token(request, "signing", "row")
	changed := request
	changed.DeploymentID += "2"
	deployment := token(changed, "signing", "row")
	changed = request
	changed.InstallerID += "2"
	installer := token(changed, "signing", "row")
	changed = request
	changed.NetworkPublicKey += "2"
	for _, got := range []string{deployment, installer, token(changed, "signing", "row"), token(request, "signing2", "row"), token(request, "signing", "row2")} {
		if got == base {
			t.Fatal("token derivation ignored a scope field")
		}
	}
}

func TestInstallerDeploymentCA(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.service.SetDefaultOrigin("https://audit.example.org")
	checkOrigin := func(want string) {
		t.Helper()
		status, data := b.do(t, http.MethodGet, "/admin/enrollment-settings", nil, b.adminHeaders())
		var settings c.EnrollmentSettingsV1
		if status != http.StatusOK || json.Unmarshal(data, &settings) != nil || settings.Validate() != nil || strings.Join(settings.Origins, " ") != want || settings.CAPEM != nil {
			t.Errorf("unexpected settings for %s: status %d", want, status)
		}
	}
	checkOrigin("https://audit.example.org")
	if b.createInstaller(t, "public", 1, 1).Config.CAPEM != nil {
		t.Fatal("unexpected deployment CA")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := b.service.SetDeploymentCA(root); err != nil {
		t.Fatal(err)
	}
	check := func(prefix, origin, want string) {
		t.Helper()
		cfg := b.createInstaller(t, prefix, 1, 1).Config
		if strings.Join(cfg.Origins, " ") != origin {
			t.Errorf("%s installer has wrong origin", prefix)
		}
		got := cfg.CAPEM
		if got == nil || *got != want {
			t.Errorf("%s installer has wrong CA bundle", prefix)
		}
	}
	check("private", "https://audit.example.org", root)
	extra := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.server.Certificate().Raw}))
	bundle := extra + root + extra
	status, _ := b.do(t, http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://audit.example.org"}, CAPEM: &bundle}, b.adminHeaders())
	if status != http.StatusOK {
		t.Fatalf("save status %d", status)
	}
	check("combined", "https://audit.example.org", root+extra)
	b.saveSettings(t, "https://other.example.org")
	checkOrigin("https://other.example.org")
	check("edited", "https://other.example.org", root)
	// Each certificate fits on its own, but the two together exceed the wire limit.
	template.DNSNames = []string{strings.Repeat("a", c.MaxEnrollmentCAPEMBytesV1*3/4-550)}
	der, err = x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	large := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := c.CanonicalEnrollmentCAPEMV1(large); err != nil || len(large)+len(root) <= c.MaxEnrollmentCAPEMBytesV1 {
		t.Fatal("expected a valid CA just below the size limit")
	}
	if _, err := b.service.installerCA(&large); err == nil {
		t.Fatal("accepted oversized combined CA")
	}
	status, body := b.do(t, http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://audit.example.org"}, CAPEM: &large}, b.adminHeaders())
	var rejection c.EnrollmentErrorV1
	if status != http.StatusBadRequest || json.Unmarshal(body, &rejection) != nil || rejection.Reason != c.EnrollmentRejectionCAPEMTooLarge {
		t.Fatalf("combined oversized CA: status=%d body=%s", status, body)
	}
	oversized := large + large
	status, body = b.do(t, http.MethodPut, "/admin/enrollment-settings", c.EnrollmentSettingsV1{SchemaVersion: c.EnrollmentSettingsV1Version, Origins: []string{"https://audit.example.org"}, CAPEM: &oversized}, b.adminHeaders())
	rejection = c.EnrollmentErrorV1{}
	if status != http.StatusBadRequest || json.Unmarshal(body, &rejection) != nil || rejection.Reason != c.EnrollmentRejectionCAPEMTooLarge {
		t.Fatalf("single oversized CA: status=%d body=%s", status, body)
	}
}

// The admin opens the Windows setup download as a plain link, so a missing
// file must answer with the remedy rather than a bare 404.
func TestWindowsSetupDownloadExplainsMissingFile(t *testing.T) {
	s := &EnrollmentService{}
	for _, path := range []string{t.TempDir() + "/DeviceAuditSetup.exe", t.TempDir()} {
		if err := s.SetWindowsSetup(path, ""); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.downloadWindowsSetup(rec, httptest.NewRequest(http.MethodGet, "/admin/enrollment-setup/windows", nil))
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "--windows-setup-file") || !strings.Contains(rec.Body.String(), "--check-config") {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Body.String())
		}
	}
}

// An administrator copies one curl command per installer: the controller must
// serve the script for that key, the agent it names, and the pin curl uses.
func TestInstallerScriptAndAgents(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.saveSettings(t, "https://audit.example.org")
	agents := t.TempDir()
	binary := []byte("#!/bin/sh\necho agent\n")
	if err := os.WriteFile(agents+"/endpoint-agent-linux-amd64", binary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.service.SetAgentDir(agents); err != nil {
		t.Fatal(err)
	}
	b.service.SetServingCertificate(b.server.Certificate())
	if pin := b.createInstaller(t, "public", 1, 1).TLSPinSHA256; pin != "" {
		t.Fatalf("a publicly trusted deployment got a pin %q", pin)
	}
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.server.Certificate().Raw}))
	if err := b.service.SetDeploymentCA(root); err != nil {
		t.Fatal(err)
	}
	issued := b.createInstaller(t, "lab", 1, 1)
	spki := sha256.Sum256(b.server.Certificate().RawSubjectPublicKeyInfo)
	if issued.TLSPinSHA256 != base64.StdEncoding.EncodeToString(spki[:]) {
		t.Fatalf("pin %q does not match the serving key", issued.TLSPinSHA256)
	}
	key := issued.Config.InstallerKey
	bearer := map[string]string{"Authorization": "Bearer " + key}

	get := func(path string, headers map[string]string) (int, http.Header, []byte) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, b.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := b.server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s response can be cached", path)
		}
		return response.StatusCode, response.Header, data
	}
	status, header, script := get("/v1/enrollment/install.sh", bearer)
	agentSum := sha256.Sum256(binary)
	if status != http.StatusOK || header.Get("Content-Type") != "text/x-shellscript; charset=utf-8" ||
		header.Get("Content-Disposition") != `attachment; filename="device-audit-onboard-lab.sh"` {
		t.Fatalf("script: status=%d headers=%v", status, header)
	}
	for _, want := range []string{`"installer_key":"` + key + `"`, "controller_agents='linux-amd64=" + hex.EncodeToString(agentSum[:]) + "'",
		"origins='https://audit.example.org'", "# Device Audit onboarding: Lab lab\n", strings.TrimSpace(root)} {
		if !bytes.Contains(script, []byte(want)) {
			t.Errorf("script lacks %q", want)
		}
	}
	if bytes.Contains(script, []byte("@@")) {
		t.Error("script has an unfilled placeholder")
	}
	if status, _, byCode := get("/i/"+issued.InstallCode, nil); status != http.StatusOK || !bytes.Equal(byCode, script) {
		t.Errorf("script by code: status=%d", status)
	}
	status, _, served := get("/v1/enrollment/agents/endpoint-agent-linux-amd64", nil)
	if status != http.StatusOK || !bytes.Equal(served, binary) {
		t.Fatalf("agent download: status=%d", status)
	}
	for _, missing := range []string{"endpoint-agent-darwin-arm64", "..%2Fsecret", "endpoint-agent-linux-amd64.sig"} {
		if status, _, _ := get("/v1/enrollment/agents/"+missing, nil); status != http.StatusNotFound {
			t.Errorf("agent %q: status %d", missing, status)
		}
	}

	reason := func(status int, data []byte) string {
		var rejection c.EnrollmentErrorV1
		_ = json.Unmarshal(data, &rejection)
		return fmt.Sprint(status, " ", rejection.Reason)
	}
	if status, _, data := get("/v1/enrollment/install.sh", nil); reason(status, data) != "401 bootstrap_invalid" {
		t.Errorf("no key: %s", reason(status, data))
	}
	if status, _, data := get("/v1/enrollment/install.sh", map[string]string{"Authorization": "Bearer " + strings.Repeat("0", 64)}); reason(status, data) != "403 bootstrap_invalid" {
		t.Errorf("unknown key: %s", reason(status, data))
	}
	// Reading the script spends no use. A used-up installer still serves it so
	// the device that spent the last use can rerun the command and finish; a
	// new identity is refused at redemption. A revoked installer has no script.
	keys := newEnrollmentKeys(t)
	if status, _ := b.redeem(t, issued.Config, keys); status != http.StatusCreated {
		t.Fatalf("redeem status %d", status)
	}
	if status, _, data := get("/v1/enrollment/install.sh", bearer); status != http.StatusOK {
		t.Errorf("used up: %s", reason(status, data))
	}
	if status, _ := b.redeem(t, issued.Config, keys); status != http.StatusCreated {
		t.Errorf("rerun after the last use: status %d", status)
	}
	if status, _ := b.redeem(t, issued.Config, newEnrollmentKeys(t)); status != http.StatusForbidden {
		t.Errorf("new identity after the last use: status %d", status)
	}
	other := b.createInstaller(t, "other", 5, 1)
	if status, data := b.do(t, http.MethodPost, "/admin/enrollment-installers/"+other.Installer.ID+"/revocation", nil, b.adminHeaders()); status != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", status, data)
	}
	if status, _, data := get("/i/"+other.InstallCode, nil); reason(status, data) != "403 installer_revoked" {
		t.Errorf("revoked code: %s", reason(status, data))
	}
	if status, _, data := get("/v1/enrollment/install.sh", map[string]string{"Authorization": "Bearer " + other.Config.InstallerKey}); reason(status, data) != "403 installer_revoked" {
		t.Errorf("revoked: %s", reason(status, data))
	}
}

// A slow link needs longer than the server's write timeout for this file.
func TestAgentDownloadOutlivesTheServerWriteTimeout(t *testing.T) {
	// Larger than the socket buffers, so the server must wait for the client.
	binary := bytes.Repeat([]byte("agent"), 8<<20)
	path := filepath.Join(t.TempDir(), "endpoint-agent-linux-amd64")
	if err := os.WriteFile(path, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	service := &EnrollmentService{agents: []onboard.Agent{{Target: "linux-amd64", Path: path}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/enrollment/agents/{file}", service.downloadAgent)
	server := httptest.NewUnstartedServer(mux)
	server.Config.WriteTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/v1/enrollment/agents/endpoint-agent-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	time.Sleep(300 * time.Millisecond)
	if data, err := io.ReadAll(response.Body); err != nil || !bytes.Equal(data, binary) {
		t.Fatalf("got %d of %d bytes, err %v", len(data), len(binary), err)
	}

	// Anonymous callers cannot hold more than the limit of slow connections.
	service.longDownloads.Store(maxLongAgentDownloads)
	response, err = server.Client().Get(server.URL + "/v1/enrollment/agents/endpoint-agent-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	time.Sleep(300 * time.Millisecond)
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Error("a download above the limit outlived the server write timeout")
	}
}
