package controller

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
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

// redeem exchanges the installer key and returns the status and, on 201, the token.
func (b *enrollmentTestBed) redeem(t *testing.T, key, device string) (int, c.BootstrapTokenV1) {
	t.Helper()
	status, data := b.do(t, http.MethodPost, "/v1/enrollment/installer-tokens", c.InstallerTokenRequestV1{SchemaVersion: c.InstallerTokenRequestV1Version, DeviceID: device}, map[string]string{"Authorization": "Bearer " + key})
	var token c.BootstrapTokenV1
	if status == http.StatusCreated {
		if err := json.Unmarshal(data, &token); err != nil || token.Validate() != nil {
			t.Fatalf("invalid redeemed token %s: %v", data, err)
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

	// An installer needs saved settings first.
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
		t.Fatalf("installer config does not carry the saved settings: %+v", issued.Config)
	}
	var stored []byte
	if err := b.db.QueryRow(`SELECT key_sha256 FROM enrollment_installers WHERE id=$1`, issued.Installer.ID).Scan(&stored); err != nil || bytes.Contains(stored, []byte(issued.Config.InstallerKey)) || len(stored) != 32 {
		t.Fatalf("installer key storage err=%v", err)
	}

	// An endpoint derives its device ID from its own key and enrolls.
	keys := newEnrollmentKeys(t)
	device := installerDevice(t, "lab-a", keys)
	status, token := b.redeem(t, issued.Config.InstallerKey, device)
	if status != http.StatusCreated || token.DeviceID != device || token.DeploymentID != issued.Config.DeploymentID {
		t.Fatalf("redeem status=%d token=%+v", status, token)
	}
	challenge := b.challenge(t, token, keys)
	b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
	var issuer, subject string
	if err := b.db.QueryRow(`SELECT issued_by_issuer,issued_by_subject FROM bootstrap_tokens WHERE device_id=$1`, device).Scan(&issuer, &subject); err != nil || issuer != c.InstallerTokenIssuerV1 || subject != issued.Installer.ID {
		t.Fatalf("token provenance issuer=%q subject=%q err=%v", issuer, subject, err)
	}

	// The admitted device cannot be redeemed again.
	if status, _ := b.redeem(t, issued.Config.InstallerKey, device); status != http.StatusConflict {
		t.Fatalf("re-redeem of an enrolled device status=%d", status)
	}

	// A token for a device ID that does not match the presented key is refused
	// at challenge time, so a leaked key cannot pick a device ID.
	other := newEnrollmentKeys(t)
	victim := installerDevice(t, "lab-a", newEnrollmentKeys(t))
	status, token = b.redeem(t, issued.Config.InstallerKey, victim)
	if status != http.StatusCreated {
		t.Fatalf("second redeem status=%d", status)
	}
	start := c.EnrollmentStartV1{SchemaVersion: c.EnrollmentStartV1Version, DeploymentID: token.DeploymentID, DeviceID: token.DeviceID, PublicKey: hex.EncodeToString(other.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(other.networkPublic[:])}
	if status, _ := b.do(t, http.MethodPost, "/v1/enrollment/challenges", start, map[string]string{"Authorization": "Bearer " + token.Token}); status != http.StatusForbidden {
		t.Fatalf("mismatched key challenge status=%d", status)
	}

	// Two uses are spent; the cap holds.
	if status, _ := b.redeem(t, issued.Config.InstallerKey, installerDevice(t, "lab-a", newEnrollmentKeys(t))); status != http.StatusForbidden {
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
		if status, _ := b.redeem(t, test.key, test.device); status != test.want {
			t.Errorf("%s: status=%d want=%d", name, status, test.want)
		}
	}

	// Revocation stops the key and the tokens it issued but nobody redeemed.
	keys := newEnrollmentKeys(t)
	pending := installerDevice(t, "lab", keys)
	status, token := b.redeem(t, key, pending)
	if status != http.StatusCreated {
		t.Fatalf("redeem status=%d", status)
	}
	b.clock.Advance(time.Second)
	status, data := b.do(t, http.MethodPost, "/admin/enrollment-installers/"+issued.Installer.ID+"/revocation", nil, b.adminHeaders())
	var revoked c.EnrollmentInstallerV1
	if status != http.StatusOK || json.Unmarshal(data, &revoked) != nil || revoked.Validate() != nil || revoked.RevokedAt == nil {
		t.Fatalf("revoke status=%d body=%s", status, data)
	}
	if status, _ := b.redeem(t, key, device()); status != http.StatusForbidden {
		t.Fatalf("revoked installer status=%d", status)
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
	status, token = b.redeem(t, short.Config.InstallerKey, installerDevice(t, "short", newEnrollmentKeys(t)))
	if status != http.StatusCreated || token.ExpiresAt != short.Installer.ExpiresAt {
		t.Fatalf("near-expiry redeem status=%d expires=%s installer=%s", status, token.ExpiresAt, short.Installer.ExpiresAt)
	}
	b.clock.Advance(5 * time.Second)
	if status, _ := b.redeem(t, short.Config.InstallerKey, installerDevice(t, "short", newEnrollmentKeys(t))); status != http.StatusForbidden {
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
