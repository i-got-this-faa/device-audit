package contracts

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCertificatePEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "controller CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCanonicalEnrollmentOriginV1(t *testing.T) {
	for origin, want := range map[string]bool{
		"https://localhost:8443":     true,
		"https://10.0.0.5:8443":      true,
		"https://[::1]:8443":         true,
		"https://audit.example.org":  true,
		"https://Audit.example.org":  false,
		"https://audit.example.org/": false,
		"http://audit.example.org":   false,
		"https://user@audit.test":    false,
		"https://audit.test?x=1":     false,
		"https://audit.test#x":       false,
		"https://":                   false,
		"audit.example.org":          false,
		// Hosts are rendered into shell code: no URL sub-delimiters.
		"https://x';id;'x":           false,
		"https://audit.example$(id)": false,
		"https://a(b).test":          false,
		"https://-audit.test":        false,
		"https://audit..test":        false,
	} {
		if got := CanonicalEnrollmentOriginV1(origin); got != want {
			t.Errorf("%q: got %v want %v", origin, got, want)
		}
	}
}

func TestEnrollmentCAPEMV1(t *testing.T) {
	certificate := testCertificatePEM(t)
	if err := ValidEnrollmentCAPEMV1("\n" + certificate + "\r\n" + certificate + "\n\n"); err != nil {
		t.Fatalf("certificate chain refused: %v", err)
	}
	keyHeader := "-----BEGIN " + "PRIVATE KEY-----"
	keyFooter := "-----END " + "PRIVATE KEY-----"
	key := keyHeader + "\nAAAA\n" + keyFooter + "\n"
	for name, value := range map[string]string{
		"empty":            "",
		"private key":      key,
		"certificate+key":  certificate + key,
		"trailing garbage": certificate + "garbage",
		// pem.Decode skips a block without an END line, so these hid a key.
		"unterminated key":         keyHeader + "\nAAAA\n" + certificate,
		"unterminated certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n" + certificate,
		"text between":             certificate + "note\n" + certificate,
		"whitespace only":          " \n",
		"bad certificate":          "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"too large":                strings.Repeat(certificate, MaxEnrollmentCAPEMBytesV1/len(certificate)+1),
	} {
		if ValidEnrollmentCAPEMV1(value) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInstallerDeviceIDV1(t *testing.T) {
	keyID := "ed25519:" + strings.Repeat("0123456789abcdef", 4)
	device, err := InstallerDeviceIDV1("lab-a", keyID)
	if err != nil || device != "lab-a-0123456789abcdef0123" {
		t.Fatalf("device=%q err=%v", device, err)
	}
	if !InstallerDeviceIDShapeV1("lab-a", device) || InstallerDeviceIDShapeV1("lab", device) || InstallerDeviceIDShapeV1("lab-a", "lab-a-0123") ||
		InstallerDeviceIDShapeV1("lab-a", "lab-a-0123456789ABCDEF0123") {
		t.Fatal("device ID shape check is wrong")
	}
	for _, prefix := range []string{"", "-lab", "Lab", "lab_a", strings.Repeat("a", 33)} {
		if _, err := InstallerDeviceIDV1(prefix, keyID); err == nil {
			t.Errorf("prefix %q accepted", prefix)
		}
	}
}

func TestEnrollmentInstallerWireV1(t *testing.T) {
	ca := testCertificatePEM(t)
	config := EnrollmentConfigV1{SchemaVersion: EnrollmentConfigV1Version, DeploymentID: "deployment:test", InstallerID: strings.Repeat("ab", 16),
		Origins: []string{"https://localhost:8443", "https://audit.example.org"}, CAPEM: &ca, DevicePrefix: "lab",
		InstallerKey: strings.Repeat("cd", 32), ExpiresAt: "2026-12-31T00:00:00Z"}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decoded EnrollmentConfigV1
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Validate() != nil || *decoded.CAPEM != ca {
		t.Fatalf("round trip err=%v", err)
	}
	// ca_pem is required and nullable; unknown and duplicate fields are refused.
	withoutCA := strings.Replace(string(data), `"ca_pem":`+mustJSON(t, ca), `"ca_pem":null`, 1)
	if err := json.Unmarshal([]byte(withoutCA), &decoded); err != nil || decoded.CAPEM != nil || decoded.Validate() != nil {
		t.Fatalf("null CA err=%v", err)
	}
	for name, wire := range map[string]string{
		"missing CA":  strings.Replace(string(data), `"ca_pem":`+mustJSON(t, ca)+`,`, "", 1),
		"unknown":     strings.Replace(string(data), `{`, `{"extra":1,`, 1),
		"duplicate":   strings.Replace(string(data), `{`, `{"device_prefix":"x",`, 1),
		"null prefix": strings.Replace(string(data), `"device_prefix":"lab"`, `"device_prefix":null`, 1),
	} {
		if json.Unmarshal([]byte(wire), &decoded) == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	for name, mutate := range map[string]func(*EnrollmentConfigV1){
		"no origins":        func(c *EnrollmentConfigV1) { c.Origins = nil },
		"nine origins":      func(c *EnrollmentConfigV1) { c.Origins = strings.Split(strings.Repeat("https://a.test ", 9), " ")[:9] },
		"duplicate origins": func(c *EnrollmentConfigV1) { c.Origins = []string{"https://a.test", "https://a.test"} },
		"short key":         func(c *EnrollmentConfigV1) { c.InstallerKey = "abcd" },
		"upper key":         func(c *EnrollmentConfigV1) { c.InstallerKey = strings.Repeat("CD", 32) },
	} {
		value := config
		mutate(&value)
		if value.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
}

func TestEnrollmentInstallerRequestV1(t *testing.T) {
	valid := EnrollmentInstallerRequestV1{SchemaVersion: EnrollmentInstallerRequestV1Version, Label: "Lab A laptops", DevicePrefix: "lab-a", MaxUses: 25, LifetimeHours: 168}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*EnrollmentInstallerRequestV1){
		"blank label":   func(r *EnrollmentInstallerRequestV1) { r.Label = " " },
		"control label": func(r *EnrollmentInstallerRequestV1) { r.Label = "a\nb" },
		"long label":    func(r *EnrollmentInstallerRequestV1) { r.Label = strings.Repeat("x", 65) },
		"zero uses":     func(r *EnrollmentInstallerRequestV1) { r.MaxUses = 0 },
		"too many uses": func(r *EnrollmentInstallerRequestV1) { r.MaxUses = MaxInstallerUsesV1 + 1 },
		"zero lifetime": func(r *EnrollmentInstallerRequestV1) { r.LifetimeHours = 0 },
		"over 30 days":  func(r *EnrollmentInstallerRequestV1) { r.LifetimeHours = MaxInstallerLifetimeHoursV1 + 1 },
		"upper prefix":  func(r *EnrollmentInstallerRequestV1) { r.DevicePrefix = "Lab" },
		"wrong version": func(r *EnrollmentInstallerRequestV1) {
			r.SchemaVersion = "device-audit.enrollment-installer-request.v2"
		},
		"hyphen leading": func(r *EnrollmentInstallerRequestV1) { r.DevicePrefix = "-lab" },
	} {
		value := valid
		mutate(&value)
		if value.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInstallerProofBindsScopeAndKeys(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub := key.Public().(ed25519.PublicKey)
	start := EnrollmentStartV1{SchemaVersion: EnrollmentStartV1Version, DeploymentID: "deployment:test", DeviceID: "device:test", PublicKey: hex.EncodeToString(pub), NetworkPublicKey: "09" + strings.Repeat("00", 31)}
	v, err := NewInstallerTokenRequestV2(start, strings.Repeat("ab", 16), key)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := SigningKeyIDV1(pub)
	if got, err := v.VerifiedSigningKeyID(); err != nil || got != want {
		t.Fatal("wrong installer proof fingerprint")
	}
	wire := mustJSON(t, v)
	for _, field := range []string{"deployment_id", "installer_id", "device_id", "public_key", "network_public_key", "signature"} {
		var fields map[string]string
		if err := json.Unmarshal([]byte(wire), &fields); err != nil {
			t.Fatal(err)
		}
		fields[field] = "a" + fields[field][1:]
		if field == "installer_id" {
			fields[field] = strings.Repeat("cd", 16)
		}
		var request InstallerTokenRequestV2
		if err := json.Unmarshal([]byte(mustJSON(t, fields)), &request); err != nil {
			t.Fatal(err)
		}
		if _, err := request.VerifiedSigningKeyID(); err == nil {
			t.Errorf("tampered %s accepted", field)
		}
		delete(fields, field)
		if json.Unmarshal([]byte(mustJSON(t, fields)), &request) == nil {
			t.Errorf("missing %s accepted", field)
		}
	}
}

func TestInstallerProofBindsRequestedName(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	start := EnrollmentStartV1{SchemaVersion: EnrollmentStartV1Version, DeploymentID: "deployment:test", DeviceID: "device:test", PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), NetworkPublicKey: "09" + strings.Repeat("00", 31)}
	unnamed, err := NewInstallerTokenRequestV2(start, strings.Repeat("ab", 16), key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mustJSON(t, unnamed), "device_name") {
		t.Fatal("an unnamed request must keep the original wire shape")
	}
	named, err := NewNamedInstallerTokenRequestV2(start, strings.Repeat("ab", 16), "lab-a-014", key)
	if err != nil {
		t.Fatal(err)
	}
	var decoded InstallerTokenRequestV2
	if err := json.Unmarshal([]byte(mustJSON(t, named)), &decoded); err != nil || decoded.DeviceName == nil || *decoded.DeviceName != "lab-a-014" {
		t.Fatalf("named request did not round-trip: %v", err)
	}
	if _, err := decoded.VerifiedSigningKeyID(); err != nil {
		t.Fatal(err)
	}
	other := "lab-a-015"
	decoded.DeviceName = &other
	if _, err := decoded.VerifiedSigningKeyID(); err == nil {
		t.Fatal("a changed name kept a valid signature")
	}
	decoded.DeviceName = nil
	if _, err := decoded.VerifiedSigningKeyID(); err == nil {
		t.Fatal("a removed name kept a valid signature")
	}
	for _, bad := range []string{`""`, `null`, `"Lab-A"`} {
		wire := strings.Replace(mustJSON(t, named), `"lab-a-014"`, bad, 1)
		if json.Unmarshal([]byte(wire), &decoded) == nil && decoded.Validate() == nil {
			t.Errorf("device_name %s accepted", bad)
		}
	}
	if _, err := NewNamedInstallerTokenRequestV2(start, strings.Repeat("ab", 16), "-bad", key); err == nil {
		t.Error("invalid name signed")
	}
}
