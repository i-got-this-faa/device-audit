package controller

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// defaultWindowsSetupURL is used when the operator has not configured a local
// DeviceAuditSetup.exe file or a custom HTTPS download URL.
const defaultWindowsSetupURL = "https://github.com/i-got-this-faa/device-audit/releases/latest/download/DeviceAuditSetup.exe"

// SetWindowsSetup configures where GET /admin/enrollment-setup/windows serves
// DeviceAuditSetup.exe from: either a local file path (streamed directly) or an
// HTTPS download URL (302 redirect). An empty pair falls back to the GitHub
// Releases page.
func (s *EnrollmentService) SetWindowsSetup(filePath, downloadURL string) error {
	if downloadURL != "" {
		u, err := url.Parse(downloadURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("windows setup URL must be an HTTPS URL")
		}
	}
	s.windowsSetupFile = filePath
	s.windowsSetupURL = downloadURL
	return nil
}

// SetAgentDir loads the endpoint-agent binaries that the onboarding script
// downloads from GET /v1/enrollment/agents/{file}.
func (s *EnrollmentService) SetAgentDir(dir string) error {
	agents, err := onboard.LoadAgents(dir)
	if err != nil {
		return err
	}
	s.agents = agents
	return nil
}

// SetServingCertificate records the public key the console's curl command
// pins, since curl cannot use the private deployment CA before it downloads it.
func (s *EnrollmentService) SetServingCertificate(certificate *x509.Certificate) {
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	s.tlsPin = base64.StdEncoding.EncodeToString(digest[:])
}

// SetDeploymentCA configures the public setup root before serving requests.
func (s *EnrollmentService) SetDeploymentCA(value string) error {
	root, err := contracts.CanonicalEnrollmentCAPEMV1(value)
	if err != nil {
		return err
	}
	s.deploymentCA = root
	return nil
}

// Keep the deployment root out of editable settings. Validate each source
// separately so duplicates do not consume the combined size budget.
func (s *EnrollmentService) installerCA(extra *string) (*string, error) {
	if s.deploymentCA == "" {
		return extra, nil
	}
	if extra == nil {
		root := s.deploymentCA
		return &root, nil
	}
	canonical, err := contracts.CanonicalEnrollmentCAPEMV1(*extra)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var bundle []byte
	rest := []byte(s.deploymentCA + canonical)
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("invalid installer CA")
		}
		if !seen[string(block.Bytes)] {
			seen[string(block.Bytes)] = true
			bundle = append(bundle, pem.EncodeToMemory(block)...)
		}
		rest = next
	}
	if len(bundle) > contracts.MaxEnrollmentCAPEMBytesV1 {
		return nil, contracts.ErrEnrollmentCAPEMTooLarge
	}
	result := string(bundle)
	return &result, nil
}

// maxEnrollmentSettingsBodyBytes holds the largest valid settings document:
// a 16 KiB CA PEM grown by JSON escaping, eight origins and the envelope.
const maxEnrollmentSettingsBodyBytes = 64 << 10

// registerInstallers adds installer onboarding to the enrollment routes. The
// discovery and token routes are public and TLS-only, like bootstrap
// admission; the administrator routes manage settings and installer keys.
func (s *EnrollmentService) registerInstallers(mux *http.ServeMux) {
	mux.Handle("GET /v1/enrollment/discovery", enrollmentTLS(http.HandlerFunc(s.discovery)))
	mux.Handle("POST /v1/enrollment/installer-tokens", enrollmentTLS(http.HandlerFunc(s.redeemInstaller)))
	mux.Handle("GET /v1/enrollment/install.sh", enrollmentTLS(http.HandlerFunc(s.installScript)))
	mux.Handle("GET /i/{code}", enrollmentTLS(http.HandlerFunc(s.installScriptByCode)))
	mux.Handle("GET /v1/enrollment/agents/{file}", enrollmentTLS(http.HandlerFunc(s.downloadAgent)))
	mux.Handle("GET /admin/enrollment-progress", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.enrollmentProgress))))
	mux.Handle("GET /admin/enrollment-settings", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.readSettings))))
	mux.Handle("PUT /admin/enrollment-settings", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.saveSettings))))
	mux.Handle("GET /admin/enrollment-installers", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.listInstallers))))
	mux.Handle("POST /admin/enrollment-installers", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.createInstaller))))
	mux.Handle("POST /admin/enrollment-installers/{id}/revocation", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.revokeInstaller))))
	mux.Handle("GET /admin/enrollment-setup/windows", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.downloadWindowsSetup))))
}

func (s *EnrollmentService) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...))
	writeJSON(w, http.StatusOK, contracts.EnrollmentDiscoveryV1{SchemaVersion: contracts.EnrollmentDiscoveryV1Version, DeploymentSHA256: contracts.DeploymentDigestV1(s.repository.deploymentID)})
}

// RefuseLegacyInstallerTokens disables new v1 exchanges before serving.
// Previously issued tokens remain usable until expiry or revocation.
func (s *EnrollmentService) RefuseLegacyInstallerTokens() {
	s.refuseLegacyInstallerTokens = true
}

type installerTokenRequest struct {
	legacy *contracts.InstallerTokenRequestV1
	signed contracts.InstallerTokenRequestV2
}

func (v *installerTokenRequest) UnmarshalJSON(data []byte) error {
	var version struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return err
	}
	// Both readers reject duplicate, missing and unknown fields. Never
	// retry a malformed signed request as an unsigned exchange.
	if version.SchemaVersion == contracts.InstallerTokenRequestV1Version {
		v.legacy = new(contracts.InstallerTokenRequestV1)
		return json.Unmarshal(data, v.legacy)
	}
	return json.Unmarshal(data, &v.signed)
}

func (v installerTokenRequest) Validate() error {
	if v.legacy != nil {
		return v.legacy.Validate()
	}
	return v.signed.Validate()
}

func (s *EnrollmentService) redeemInstaller(w http.ResponseWriter, r *http.Request) {
	key, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	var request installerTokenRequest
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	if request.legacy != nil {
		if s.refuseLegacyInstallerTokens {
			enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
			return
		}
		token, err := s.repository.redeemLegacyInstaller(r.Context(), key, *request.legacy)
		if err != nil {
			enrollmentRepositoryError(w, err)
			return
		}
		slog.Warn("deprecated installer-token-request.v1 redeemed, upgrade the endpoint agent", "total", deprecatedInstallerRedemptions.Add(1))
		writeJSON(w, http.StatusCreated, token)
		return
	}
	result, err := s.repository.RedeemInstaller(r.Context(), key, request.signed)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	if result.Receipt != nil {
		s.setEnrolledName(w, r, result.Receipt.DeviceID)
		result.Receipt.MeshDelivery = s.meshDelivery
		writeJSON(w, http.StatusOK, result.Receipt)
		return
	}
	writeJSON(w, http.StatusCreated, result.Token)
}

func (s *EnrollmentService) effectiveSettings(ctx context.Context) (contracts.EnrollmentSettingsV1, error) {
	settings, err := s.repository.EnrollmentSettings(ctx)
	if errors.Is(err, ErrRepositoryNotFound) && s.defaultOrigin != "" {
		return contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version, Origins: []string{s.defaultOrigin}}, nil
	}
	return settings, err
}

func (s *EnrollmentService) readSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.effectiveSettings(r.Context())
	if errors.Is(err, ErrRepositoryNotFound) {
		enrollmentError(w, contracts.EnrollmentRejectionSettingsRequired, http.StatusNotFound)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *EnrollmentService) saveSettings(w http.ResponseWriter, r *http.Request) {
	var settings contracts.EnrollmentSettingsV1
	if !decodeEnrollmentBody(w, r, &settings, maxEnrollmentSettingsBodyBytes) {
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	_, err := s.installerCA(settings.CAPEM)
	if err != nil {
		if errors.Is(err, contracts.ErrEnrollmentCAPEMTooLarge) {
			enrollmentError(w, contracts.EnrollmentRejectionCAPEMTooLarge, http.StatusBadRequest)
			return
		}
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return
	}
	saved, err := s.repository.SaveEnrollmentSettings(r.Context(), settings, issuer, subject)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *EnrollmentService) listInstallers(w http.ResponseWriter, r *http.Request) {
	installers, err := s.repository.ListInstallers(r.Context())
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, contracts.EnrollmentInstallerListV1{SchemaVersion: contracts.EnrollmentInstallerListV1Version, Installers: installers})
}

func (s *EnrollmentService) createInstaller(w http.ResponseWriter, r *http.Request) {
	var request contracts.EnrollmentInstallerRequestV1
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	settings, err := s.effectiveSettings(r.Context())
	if errors.Is(err, ErrRepositoryNotFound) {
		enrollmentError(w, contracts.EnrollmentRejectionSettingsRequired, http.StatusConflict)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	settings.CAPEM, err = s.installerCA(settings.CAPEM)
	if err != nil {
		if errors.Is(err, contracts.ErrEnrollmentCAPEMTooLarge) {
			enrollmentError(w, contracts.EnrollmentRejectionCAPEMTooLarge, http.StatusBadRequest)
			return
		}
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return
	}
	result, err := s.repository.CreateInstaller(r.Context(), request, settings, issuer, subject)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	if result.Config.CAPEM != nil {
		result.TLSPinSHA256 = s.tlsPin
	}
	code, expires := s.installCodes.issue(result.Config.InstallerKey, s.repository.now())
	result.InstallCode, result.InstallCodeExpiresAt = code, expires.UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusCreated, result)
}

// installScript serves the onboarding script for the installer whose key is
// the bearer credential. The key is echoed into the script's config, exactly
// as in the file the console downloads; reading the script spends no use.
func (s *EnrollmentService) installScript(w http.ResponseWriter, r *http.Request) {
	key, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusUnauthorized)
		return
	}
	s.writeInstallScript(w, r, key)
}

func (s *EnrollmentService) writeInstallScript(w http.ResponseWriter, r *http.Request, key string) {
	installer, err := s.repository.ScriptInstaller(r.Context(), key)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	settings, err := s.effectiveSettings(r.Context())
	if errors.Is(err, ErrRepositoryNotFound) {
		enrollmentError(w, contracts.EnrollmentRejectionSettingsRequired, http.StatusConflict)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	ca, err := s.installerCA(settings.CAPEM)
	if err != nil {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusInternalServerError)
		return
	}
	script, err := onboard.Render(contracts.EnrollmentConfigV1{
		SchemaVersion: contracts.EnrollmentConfigV1Version, DeploymentID: s.repository.deploymentID, InstallerID: installer.ID,
		Origins: settings.Origins, CAPEM: ca, DevicePrefix: installer.DevicePrefix, InstallerKey: key, ExpiresAt: installer.ExpiresAt,
	}, installer.Label, s.agents)
	if err != nil {
		slog.Error("onboarding script could not be rendered", "installer_id", installer.ID, "error", err)
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+onboard.ScriptName(installer.DevicePrefix)+`"`)
	_, _ = io.WriteString(w, script)
}

// downloadAgent serves an endpoint-agent binary. The binaries are public; the
// script checks each against the SHA-256 rendered into it.
const (
	// agentDownloadTimeout matches the time that onboard.sh allows.
	agentDownloadTimeout = 5 * time.Minute
	// maxLongAgentDownloads bounds the connections that an anonymous caller can
	// hold that long. Downloads above it keep the server's short write timeout.
	maxLongAgentDownloads = 16
)

func (s *EnrollmentService) downloadAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	for _, agent := range s.agents {
		if onboard.AgentFile(agent.Target) != name {
			continue
		}
		file, err := os.Open(agent.Path)
		if err != nil {
			enrollmentError(w, contracts.EnvelopeRejectionStorageUnavailable, http.StatusServiceUnavailable)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			enrollmentError(w, contracts.EnvelopeRejectionStorageUnavailable, http.StatusServiceUnavailable)
			return
		}
		// The server's write timeout suits small answers and would cut off this
		// file on a slow link.
		if s.longDownloads.Add(1) <= maxLongAgentDownloads {
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(agentDownloadTimeout)); err != nil {
				slog.Warn("agent download keeps the server write timeout", "error", err)
			}
		}
		defer s.longDownloads.Add(-1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		http.ServeContent(w, r, name, info.ModTime(), file)
		return
	}
	http.NotFound(w, r)
}

func (s *EnrollmentService) revokeInstaller(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 || hex.EncodeToString(raw) != id {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	installer, _, err := s.repository.RevokeInstaller(r.Context(), id, issuer, subject)
	if errors.Is(err, ErrRepositoryNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, installer)
}

func (s *EnrollmentService) downloadWindowsSetup(w http.ResponseWriter, r *http.Request) {
	if s.windowsSetupFile != "" {
		// The admin reaches this through a plain download link, so the body
		// itself must say how to restore the file.
		const fix = "DeviceAuditSetup.exe is not available on the controller. Restore a readable file at --windows-setup-file (DEVICE_AUDIT_WINDOWS_SETUP_FILE), or unset it to download from the release page, then run controller --check-config."
		f, err := os.Open(s.windowsSetupFile)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, os.ErrNotExist) {
				status = http.StatusNotFound
			}
			http.Error(w, fix, status)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.Error(w, fix, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.microsoft.portable-executable")
		w.Header().Set("Content-Disposition", `attachment; filename="DeviceAuditSetup.exe"`)
		http.ServeContent(w, r, "DeviceAuditSetup.exe", info.ModTime(), f)
		return
	}
	target := s.windowsSetupURL
	if target == "" {
		target = defaultWindowsSetupURL
	}
	http.Redirect(w, r, target, http.StatusFound)
}
