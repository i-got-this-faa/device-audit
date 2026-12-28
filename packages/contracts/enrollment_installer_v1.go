package contracts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Installer onboarding wraps bootstrap admission v1. An administrator saves the
// controller origins once, then creates installers. Each installer carries a
// multi-use installer key that an endpoint exchanges for an ordinary one-use
// bootstrap token. See enrollment-installer-v1.md.
const (
	EnrollmentDiscoveryV1Version        = "device-audit.enrollment-discovery.v1"
	EnrollmentSettingsV1Version         = "device-audit.enrollment-settings.v1"
	EnrollmentInstallerRequestV1Version = "device-audit.enrollment-installer-request.v1"
	EnrollmentInstallerV1Version        = "device-audit.enrollment-installer.v1"
	EnrollmentInstallerListV1Version    = "device-audit.enrollment-installer-list.v1"
	EnrollmentInstallerIssuedV1Version  = "device-audit.enrollment-installer-issued.v1"
	EnrollmentConfigV1Version           = "device-audit.enrollment-config.v1"
	// Discovery advertises signed v2 support via CapabilityInstallerTokenRequestV2
	// in ControllerCapabilitiesHeader because the original enrollment-discovery.v1
	// reader rejects additional JSON fields.
	InstallerTokenRequestV1Version = "device-audit.installer-token-request.v1"
	InstallerTokenRequestV2Version = "device-audit.installer-token-request.v2"

	// InstallerTokenIssuerV1 is the issued_by_issuer of a bootstrap token minted
	// from an installer key. Its subject is the installer ID.
	InstallerTokenIssuerV1                = "device-audit:installer"
	EnrollmentRejectionInstallerRevoked   = "installer_revoked"
	EnrollmentRejectionInstallerExpired   = "installer_expired"
	EnrollmentRejectionInstallerExhausted = "installer_exhausted"
	EnrollmentRejectionDeviceNameTaken    = "device_name_taken"
	// EnrollmentRejectionSettingsRequired answers an installer request made
	// before an administrator saved the controller origins.
	EnrollmentRejectionSettingsRequired = "enrollment_settings_required"
	// EnrollmentRejectionMeshDeliveryUnavailable answers a mesh delivery
	// request to a controller that runs without a mesh server.
	EnrollmentRejectionMeshDeliveryUnavailable = "mesh_delivery_unavailable"
	// EnrollmentRejectionCAPEMTooLarge answers settings or installer requests
	// whose CA certificate bundle exceeds MaxEnrollmentCAPEMBytesV1.
	EnrollmentRejectionCAPEMTooLarge = "ca_pem_too_large"

	MaxEnrollmentOriginsV1      = 8
	MaxEnrollmentCAPEMBytesV1   = 16 << 10
	MaxEnrollmentConfigBytesV1  = 32 << 10
	MaxInstallerUsesV1          = 10000
	MaxInstallerLifetimeHoursV1 = 30 * 24
	// InstallerDeviceSuffixHexV1 hex digits of the signing key fingerprint
	// follow the prefix in an installer device ID.
	InstallerDeviceSuffixHexV1 = 20
)

var (
	installerPrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	installCodePattern     = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
	// ErrEnrollmentCAPEMTooLarge is returned when a CA PEM bundle exceeds MaxEnrollmentCAPEMBytesV1.
	ErrEnrollmentCAPEMTooLarge = errors.New("CA PEM exceeds 16 KiB size limit")
)

// EnrollmentDiscoveryV1 answers GET /v1/enrollment/discovery. An endpoint uses
// it to find a live controller of its own deployment before sending a key.
// The route needs no credential, so it names the deployment by digest only.
type EnrollmentDiscoveryV1 struct {
	SchemaVersion    string `json:"schema_version"`
	DeploymentSHA256 string `json:"deployment_sha256"`
}

// DeploymentDigestV1 is the lowercase hex SHA-256 of a deployment ID.
func DeploymentDigestV1(deploymentID string) string {
	digest := sha256.Sum256([]byte(deploymentID))
	return hex.EncodeToString(digest[:])
}

// EnrollmentSettingsV1 is the ordered list of controller origins written into
// new installers. The first origin is tried first. CAPEM, when set, is the
// first trust store tried before system roots on unknown authority.
type EnrollmentSettingsV1 struct {
	SchemaVersion string   `json:"schema_version"`
	Origins       []string `json:"origins"`
	CAPEM         *string  `json:"ca_pem"`
}

type EnrollmentInstallerRequestV1 struct {
	SchemaVersion string `json:"schema_version"`
	Label         string `json:"label"`
	DevicePrefix  string `json:"device_prefix"`
	MaxUses       int    `json:"max_uses"`
	LifetimeHours int    `json:"lifetime_hours"`
	// GroupID is the optional lab or area that devices admitted with this
	// installer join when they first report inventory.
	GroupID string `json:"group_id,omitempty"`
}

// EnrollmentInstallerV1 describes an installer without its key. Uses counts
// reserved signing keys, including those still awaiting admission.
type EnrollmentInstallerV1 struct {
	SchemaVersion string  `json:"schema_version"`
	ID            string  `json:"id"`
	Label         string  `json:"label"`
	DevicePrefix  string  `json:"device_prefix"`
	MaxUses       int     `json:"max_uses"`
	Uses          int     `json:"uses"`
	CreatedBy     string  `json:"created_by"`
	CreatedAt     string  `json:"created_at"`
	ExpiresAt     string  `json:"expires_at"`
	RevokedAt     *string `json:"revoked_at"`
	GroupID       string  `json:"group_id,omitempty"`
}

type EnrollmentInstallerListV1 struct {
	SchemaVersion string                  `json:"schema_version"`
	Installers    []EnrollmentInstallerV1 `json:"installers"`
}

// EnrollmentInstallerIssuedV1 is returned once, when an installer is created.
// The controller keeps only the SHA-256 of Config.InstallerKey.
type EnrollmentInstallerIssuedV1 struct {
	SchemaVersion string                `json:"schema_version"`
	Installer     EnrollmentInstallerV1 `json:"installer"`
	Config        EnrollmentConfigV1    `json:"config"`
	// TLSPinSHA256 is the base64 SHA-256 of the controller certificate's
	// public key, set when Config.CAPEM is. curl cannot trust the private CA
	// before it downloads the script, so the command pins this key instead.
	TLSPinSHA256 string `json:"tls_pin_sha256,omitempty"`
	// InstallCode stands in for the key at GET /i/<code> until
	// InstallCodeExpiresAt. The controller holds it only in memory.
	InstallCode          string `json:"install_code,omitempty"`
	InstallCodeExpiresAt string `json:"install_code_expires_at,omitempty"`
}

// EnrollmentConfigV1 is the file an installer places on the endpoint. It holds
// a secret and must stay readable by administrators and the service only.
type EnrollmentConfigV1 struct {
	SchemaVersion string   `json:"schema_version"`
	DeploymentID  string   `json:"deployment_id"`
	InstallerID   string   `json:"installer_id"`
	Origins       []string `json:"origins"`
	CAPEM         *string  `json:"ca_pem"`
	DevicePrefix  string   `json:"device_prefix"`
	InstallerKey  string   `json:"installer_key"`
	ExpiresAt     string   `json:"expires_at"`
}

// InstallerTokenRequestV1 spends a use on every successful exchange.
// Deprecated: use InstallerTokenRequestV2 to recover interrupted requests.
type InstallerTokenRequestV1 struct {
	SchemaVersion string `json:"schema_version"`
	DeviceID      string `json:"device_id"`
}

func (v *InstallerTokenRequestV1) UnmarshalJSON(data []byte) error {
	type wire InstallerTokenRequestV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "device_id"})
}

func (v InstallerTokenRequestV1) Validate() error {
	if v.SchemaVersion != InstallerTokenRequestV1Version || !opaqueIDPattern.MatchString(v.DeviceID) {
		return fmt.Errorf("invalid installer token request")
	}
	return nil
}

// InstallerTokenRequestV2 is sent with the installer key as a bearer token to
// POST /v1/enrollment/installer-tokens. A committed retry returns EnrollmentAcceptedV1.
// DeviceName, when set, is the <prefix>-<suffix> name the device asks for.
// Send it only to a controller that advertises CapabilityInstallerDeviceNameV1.
type InstallerTokenRequestV2 struct {
	SchemaVersion    string  `json:"schema_version"`
	DeploymentID     string  `json:"deployment_id"`
	InstallerID      string  `json:"installer_id"`
	DeviceID         string  `json:"device_id"`
	PublicKey        string  `json:"public_key"`
	NetworkPublicKey string  `json:"network_public_key"`
	DeviceName       *string `json:"device_name,omitempty"`
	Signature        string  `json:"signature"`
}

func (v *EnrollmentDiscoveryV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentDiscoveryV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_sha256"})
}
func (v *EnrollmentSettingsV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentSettingsV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "origins", "ca_pem"}, "ca_pem")
}

// withPresentFields adds each optional field that data contains to required,
// because decodeEnvelopeJSON accepts exactly the fields it is given.
func withPresentFields(data []byte, required []string, optional ...string) []string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return required
	}
	out := slices.Clone(required)
	for _, name := range optional {
		if _, ok := fields[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

func (v *EnrollmentInstallerRequestV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentInstallerRequestV1
	return decodeEnvelopeJSON(data, (*wire)(v), withPresentFields(data, []string{"schema_version", "label", "device_prefix", "max_uses", "lifetime_hours"}, "group_id"))
}
func (v *EnrollmentInstallerV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentInstallerV1
	return decodeEnvelopeJSON(data, (*wire)(v), withPresentFields(data, []string{"schema_version", "id", "label", "device_prefix", "max_uses", "uses", "created_by", "created_at", "expires_at", "revoked_at"}, "group_id"), "revoked_at")
}
func (v *EnrollmentInstallerListV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentInstallerListV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "installers"})
}
func (v *EnrollmentInstallerIssuedV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentInstallerIssuedV1
	return decodeEnvelopeJSON(data, (*wire)(v), withPresentFields(data, []string{"schema_version", "installer", "config"}, "tls_pin_sha256", "install_code", "install_code_expires_at"))
}
func (v *EnrollmentConfigV1) UnmarshalJSON(data []byte) error {
	type wire EnrollmentConfigV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_id", "installer_id", "origins", "ca_pem", "device_prefix", "installer_key", "expires_at"}, "ca_pem")
}
func (v *InstallerTokenRequestV2) UnmarshalJSON(data []byte) error {
	type wire InstallerTokenRequestV2
	return decodeEnvelopeJSON(data, (*wire)(v), withPresentFields(data, []string{"schema_version", "deployment_id", "installer_id", "device_id", "public_key", "network_public_key", "signature"}, "device_name"))
}

// CanonicalEnrollmentOriginV1 reports whether value is exactly
// https://host[:port] in lowercase, with no path, query, fragment or user.
// The host is a DNS name or an IP address. Origins are rendered into shell
// scripts and commands, so URL sub-delimiters such as ' ; $ ( ) are refused.
func CanonicalEnrollmentOriginV1(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	if host := u.Hostname(); net.ParseIP(host) == nil && !dnsHostname(host) {
		return false
	}
	return value == "https://"+strings.ToLower(u.Host)
}

// dnsHostname reports whether host is lowercase LDH labels of 1 to 63 bytes.
func dnsHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func validEnrollmentOrigins(origins []string) error {
	if len(origins) == 0 || len(origins) > MaxEnrollmentOriginsV1 {
		return fmt.Errorf("enrollment needs 1 to %d origins", MaxEnrollmentOriginsV1)
	}
	seen := map[string]bool{}
	for _, origin := range origins {
		if !CanonicalEnrollmentOriginV1(origin) || seen[origin] {
			return fmt.Errorf("enrollment origins must be distinct lowercase https://host[:port] values")
		}
		seen[origin] = true
	}
	return nil
}

// ValidEnrollmentCAPEMV1 accepts one or more PEM CERTIFICATE blocks and
// nothing else, so a private key pasted by mistake is never distributed.
func ValidEnrollmentCAPEMV1(value string) error {
	_, err := CanonicalEnrollmentCAPEMV1(value)
	return err
}

// CanonicalEnrollmentCAPEMV1 validates value as ValidEnrollmentCAPEMV1 does and
// returns its certificates re-encoded without surrounding whitespace. Stored
// settings use this form, so padding cannot push an installer config past
// MaxEnrollmentConfigBytesV1.
func CanonicalEnrollmentCAPEMV1(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("CA PEM must be 1 to %d bytes", MaxEnrollmentCAPEMBytesV1)
	}
	if len(value) > MaxEnrollmentCAPEMBytesV1 {
		return "", fmt.Errorf("%w (%d bytes max)", ErrEnrollmentCAPEMTooLarge, MaxEnrollmentCAPEMBytesV1)
	}
	var canonical []byte
	begin := []byte("-----BEGIN ")
	rest := bytes.TrimLeft([]byte(value), " \t\r\n")
	count := 0
	for len(rest) > 0 {
		// pem.Decode silently skips text and unterminated blocks before the
		// block it returns, so each block must start here and consume only
		// its own BEGIN line. Otherwise a pasted key could ride along.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", fmt.Errorf("CA PEM must contain only certificate blocks")
		}
		block, next := pem.Decode(rest)
		if block == nil || bytes.Count(rest[:len(rest)-len(next)], begin) != 1 {
			return "", fmt.Errorf("CA PEM must contain only certificate blocks")
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return "", fmt.Errorf("CA PEM may contain only certificates")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", fmt.Errorf("CA PEM contains an invalid certificate")
		}
		canonical = append(canonical, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		count++
		rest = bytes.TrimLeft(next, " \t\r\n")
	}
	if count == 0 {
		return "", fmt.Errorf("CA PEM must contain only certificate blocks")
	}
	// Re-encoding can lengthen unusually long input lines.
	if len(canonical) > MaxEnrollmentCAPEMBytesV1 {
		return "", fmt.Errorf("%w (%d bytes max)", ErrEnrollmentCAPEMTooLarge, MaxEnrollmentCAPEMBytesV1)
	}
	return string(canonical), nil
}

func validInstallerLabel(label string) bool {
	if !utf8.ValidString(label) || label != strings.TrimSpace(label) || label == "" || utf8.RuneCountInString(label) > 64 {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// InstallerDeviceIDV1 derives the only device ID an installer accepts for a
// signing key: the prefix, a hyphen and the first hex digits of the key ID.
func InstallerDeviceIDV1(prefix, signingKeyID string) (string, error) {
	if !installerPrefixPattern.MatchString(prefix) || !validEnvelopeKeyID(signingKeyID) {
		return "", fmt.Errorf("invalid installer prefix or signing key ID")
	}
	return prefix + "-" + strings.TrimPrefix(signingKeyID, "ed25519:")[:InstallerDeviceSuffixHexV1], nil
}

// InstallerDeviceIDShapeV1 checks the shape of an installer device ID before
// the signing key is known. StartEnrollment checks the key binding.
func InstallerDeviceIDShapeV1(prefix, deviceID string) bool {
	suffix, ok := strings.CutPrefix(deviceID, prefix+"-")
	return ok && installerPrefixPattern.MatchString(prefix) && fixedEnvelopeHex(suffix, InstallerDeviceSuffixHexV1/2)
}

func (v EnrollmentDiscoveryV1) Validate() error {
	if v.SchemaVersion != EnrollmentDiscoveryV1Version || !fixedEnvelopeHex(v.DeploymentSHA256, sha256.Size) {
		return fmt.Errorf("invalid enrollment discovery")
	}
	return nil
}

func (v EnrollmentSettingsV1) Validate() error {
	if v.SchemaVersion != EnrollmentSettingsV1Version {
		return fmt.Errorf("invalid enrollment settings version")
	}
	if err := validEnrollmentOrigins(v.Origins); err != nil {
		return err
	}
	if v.CAPEM != nil {
		return ValidEnrollmentCAPEMV1(*v.CAPEM)
	}
	return nil
}

func (v EnrollmentInstallerRequestV1) Validate() error {
	if v.SchemaVersion != EnrollmentInstallerRequestV1Version || !validInstallerLabel(v.Label) || !installerPrefixPattern.MatchString(v.DevicePrefix) ||
		v.MaxUses < 1 || v.MaxUses > MaxInstallerUsesV1 || v.LifetimeHours < 1 || v.LifetimeHours > MaxInstallerLifetimeHoursV1 ||
		(v.GroupID != "" && !opaqueIDPattern.MatchString(v.GroupID)) {
		return fmt.Errorf("invalid installer request")
	}
	return nil
}

func (v EnrollmentInstallerV1) Validate() error {
	if v.SchemaVersion != EnrollmentInstallerV1Version || !fixedEnvelopeHex(v.ID, 16) || !validInstallerLabel(v.Label) || !installerPrefixPattern.MatchString(v.DevicePrefix) ||
		v.MaxUses < 1 || v.MaxUses > MaxInstallerUsesV1 || v.Uses < 0 || v.Uses > v.MaxUses || v.CreatedBy == "" ||
		(v.GroupID != "" && !opaqueIDPattern.MatchString(v.GroupID)) {
		return fmt.Errorf("invalid installer")
	}
	created, err := parseEnvelopeTime(v.CreatedAt)
	if err != nil {
		return err
	}
	expires, err := parseEnvelopeTime(v.ExpiresAt)
	if err != nil || !expires.After(created) || expires.Sub(created) > MaxInstallerLifetimeHoursV1*time.Hour {
		return fmt.Errorf("invalid installer lifetime")
	}
	if v.RevokedAt != nil {
		if revoked, err := parseEnvelopeTime(*v.RevokedAt); err != nil || revoked.Before(created) {
			return fmt.Errorf("invalid installer revocation time")
		}
	}
	return nil
}

func (v EnrollmentInstallerListV1) Validate() error {
	if v.SchemaVersion != EnrollmentInstallerListV1Version || v.Installers == nil {
		return fmt.Errorf("invalid installer list")
	}
	for _, installer := range v.Installers {
		if err := installer.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func (v EnrollmentInstallerIssuedV1) Validate() error {
	if v.SchemaVersion != EnrollmentInstallerIssuedV1Version {
		return fmt.Errorf("invalid issued installer version")
	}
	if err := v.Installer.Validate(); err != nil {
		return err
	}
	if err := v.Config.Validate(); err != nil {
		return err
	}
	if v.Config.InstallerID != v.Installer.ID || v.Config.DevicePrefix != v.Installer.DevicePrefix || v.Config.ExpiresAt != v.Installer.ExpiresAt || v.Installer.RevokedAt != nil || v.Installer.Uses != 0 {
		return fmt.Errorf("issued installer and config disagree")
	}
	if v.TLSPinSHA256 != "" {
		pin, err := base64.StdEncoding.DecodeString(v.TLSPinSHA256)
		if err != nil || len(pin) != sha256.Size || v.Config.CAPEM == nil {
			return fmt.Errorf("invalid installer TLS pin")
		}
	}
	if v.InstallCode != "" || v.InstallCodeExpiresAt != "" {
		if _, err := parseEnvelopeTime(v.InstallCodeExpiresAt); err != nil || !installCodePattern.MatchString(v.InstallCode) {
			return fmt.Errorf("invalid install code")
		}
	}
	return nil
}

func (v EnrollmentConfigV1) Validate() error {
	if v.SchemaVersion != EnrollmentConfigV1Version || !opaqueIDPattern.MatchString(v.DeploymentID) || !fixedEnvelopeHex(v.InstallerID, 16) ||
		!installerPrefixPattern.MatchString(v.DevicePrefix) || !fixedEnvelopeHex(v.InstallerKey, BootstrapSecretBytes) {
		return fmt.Errorf("invalid enrollment config")
	}
	if err := validEnrollmentOrigins(v.Origins); err != nil {
		return err
	}
	if v.CAPEM != nil {
		if err := ValidEnrollmentCAPEMV1(*v.CAPEM); err != nil {
			return err
		}
	}
	_, err := parseEnvelopeTime(v.ExpiresAt)
	return err
}

func NewInstallerTokenRequestV2(start EnrollmentStartV1, installerID string, signing ed25519.PrivateKey) (InstallerTokenRequestV2, error) {
	return NewNamedInstallerTokenRequestV2(start, installerID, "", signing)
}

// NewNamedInstallerTokenRequestV2 signs a request. An empty deviceName leaves
// the name to the controller.
func NewNamedInstallerTokenRequestV2(start EnrollmentStartV1, installerID, deviceName string, signing ed25519.PrivateKey) (InstallerTokenRequestV2, error) {
	v := InstallerTokenRequestV2{SchemaVersion: InstallerTokenRequestV2Version, DeploymentID: start.DeploymentID, InstallerID: installerID, DeviceID: start.DeviceID, PublicKey: start.PublicKey, NetworkPublicKey: start.NetworkPublicKey}
	if deviceName != "" {
		v.DeviceName = &deviceName
	}
	message, err := v.SigningBytes()
	if err != nil || len(signing) != ed25519.PrivateKeySize || hex.EncodeToString(signing.Public().(ed25519.PublicKey)) != start.PublicKey {
		return InstallerTokenRequestV2{}, fmt.Errorf("cannot sign installer request, verify the installer config and identity keys")
	}
	v.Signature = hex.EncodeToString(ed25519.Sign(signing, message))
	return v, nil
}

func (v InstallerTokenRequestV2) SigningBytes() ([]byte, error) {
	start := EnrollmentStartV1{SchemaVersion: EnrollmentStartV1Version, DeploymentID: v.DeploymentID, DeviceID: v.DeviceID, PublicKey: v.PublicKey, NetworkPublicKey: v.NetworkPublicKey}
	if v.SchemaVersion != InstallerTokenRequestV2Version || !fixedEnvelopeHex(v.InstallerID, 16) || start.Validate() != nil {
		return nil, fmt.Errorf("invalid installer request, rebuild it from the enrollment config and both endpoint keys")
	}
	fields := []string{v.SchemaVersion, v.DeploymentID, v.InstallerID, v.DeviceID, v.PublicKey, v.NetworkPublicKey}
	if v.DeviceName != nil {
		if !ValidDeviceNameV1(*v.DeviceName) {
			return nil, fmt.Errorf("invalid device name, use the installer prefix, a hyphen and lowercase letters, digits or inner hyphens")
		}
		// The seventh field exists only when a name is requested, so an
		// unnamed request signs exactly the original six fields.
		fields = append(fields, *v.DeviceName)
	}
	return canonicalEnvelopeFields(fields), nil
}

func (v InstallerTokenRequestV2) Validate() error {
	if _, err := v.SigningBytes(); err != nil {
		return err
	}
	if validateEnvelopeSignature(v.Signature) != nil {
		return fmt.Errorf("invalid installer signature encoding, sign the request with the endpoint Ed25519 key")
	}
	return nil
}

// VerifiedSigningKeyID returns the complete fingerprint only after proof of possession.
func (v InstallerTokenRequestV2) VerifiedSigningKeyID() (string, error) {
	message, err := v.SigningBytes()
	if err != nil {
		return "", err
	}
	public, _ := hex.DecodeString(v.PublicKey)
	signature, _ := hex.DecodeString(v.Signature)
	if !fixedEnvelopeHex(v.Signature, ed25519.SignatureSize) || !ed25519.Verify(public, message, signature) {
		return "", fmt.Errorf("installer signature failed, sign the request with the matching endpoint key")
	}
	return SigningKeyIDV1(public)
}
