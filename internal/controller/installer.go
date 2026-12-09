package controller

import (
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// maxEnrollmentSettingsBodyBytes holds the largest valid settings document:
// a 16 KiB CA PEM grown by JSON escaping, eight origins and the envelope.
const maxEnrollmentSettingsBodyBytes = 64 << 10

// registerInstallers adds installer onboarding to the enrollment routes. The
// discovery and token routes are public and TLS-only, like bootstrap
// admission; the administrator routes manage settings and installer keys.
func (s *EnrollmentService) registerInstallers(mux *http.ServeMux) {
	mux.Handle("GET /v1/enrollment/discovery", enrollmentTLS(http.HandlerFunc(s.discovery)))
	mux.Handle("POST /v1/enrollment/installer-tokens", enrollmentTLS(http.HandlerFunc(s.redeemInstaller)))
	mux.Handle("GET /admin/enrollment-settings", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.readSettings))))
	mux.Handle("PUT /admin/enrollment-settings", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.saveSettings))))
	mux.Handle("GET /admin/enrollment-installers", enrollmentTLS(s.admin.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.listInstallers))))
	mux.Handle("POST /admin/enrollment-installers", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.createInstaller))))
	mux.Handle("POST /admin/enrollment-installers/{id}/revocation", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.revokeInstaller))))
}

func (s *EnrollmentService) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, contracts.EnrollmentDiscoveryV1{SchemaVersion: contracts.EnrollmentDiscoveryV1Version, DeploymentSHA256: contracts.DeploymentDigestV1(s.repository.deploymentID)})
}

func (s *EnrollmentService) redeemInstaller(w http.ResponseWriter, r *http.Request) {
	key, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	var request contracts.InstallerTokenRequestV1
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	result, err := s.repository.RedeemInstaller(r.Context(), key, request)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (s *EnrollmentService) readSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.repository.EnrollmentSettings(r.Context())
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
	settings, err := s.repository.EnrollmentSettings(r.Context())
	if errors.Is(err, ErrRepositoryNotFound) {
		enrollmentError(w, contracts.EnrollmentRejectionSettingsRequired, http.StatusConflict)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	result, err := s.repository.CreateInstaller(r.Context(), request, settings, issuer, subject)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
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
