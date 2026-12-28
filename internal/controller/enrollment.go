package controller

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/controller/onboard"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const maxEnrollmentBodyBytes = 16 << 10

type EnrollmentService struct {
	repository                  *PostgresRepository
	admin                       *auth.Service
	refuseLegacyInstallerTokens bool
	windowsSetupFile            string
	deploymentCA                string
	defaultOrigin               string
	windowsSetupURL             string
	meshDelivery                *contracts.MeshDeliveryConfigV1
	// agents are the endpoint-agent binaries the onboarding script downloads.
	agents        []onboard.Agent
	longDownloads atomic.Int64
	installCodes  installCodes
	// tlsPin is the base64 SHA-256 of the serving certificate's public key,
	// which the console's curl command pins when the deployment CA is private.
	tlsPin string
}

// SetMeshDelivery configures the admitted mesh delivery parameters returned in
// EnrollmentAcceptedV1 so newly enrolled endpoints can immediately deliver
// signed telemetry without manual file provisioning.
func (s *EnrollmentService) SetMeshDelivery(cfg *contracts.MeshDeliveryConfigV1) error {
	if cfg != nil {
		if err := cfg.Validate(); err != nil {
			return err
		}
	}
	s.meshDelivery = cfg
	return nil
}

func NewEnrollmentService(repository *PostgresRepository, admin *auth.Service) (*EnrollmentService, error) {
	if repository == nil || admin == nil {
		return nil, errors.New("enrollment requires a durable repository and administrator authentication")
	}
	return &EnrollmentService{repository: repository, admin: admin}, nil
}

func (s *EnrollmentService) Register(mux *http.ServeMux) {
	mux.Handle("POST /admin/bootstrap-tokens", enrollmentTLS(s.admin.RequireFreshAdmin(http.HandlerFunc(s.issueToken))))
	mux.Handle("POST /v1/enrollment/challenges", enrollmentTLS(http.HandlerFunc(s.start)))
	mux.Handle("POST /v1/enrollment", enrollmentTLS(http.HandlerFunc(s.admit)))
	mux.Handle("GET /v1/enrollment/mesh-delivery", enrollmentTLS(http.HandlerFunc(s.readMeshDelivery)))
	s.registerInstallers(mux)
}

func enrollmentTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil {
			enrollmentError(w, "tls_required", http.StatusForbidden)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decodeEnrollmentBody(w http.ResponseWriter, r *http.Request, value interface{ Validate() error }, limit int64) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(value); err != nil {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return false
	}
	if err := value.Validate(); err != nil {
		if errors.Is(err, contracts.ErrEnrollmentCAPEMTooLarge) {
			enrollmentError(w, contracts.EnrollmentRejectionCAPEMTooLarge, http.StatusBadRequest)
			return false
		}
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return false
	}
	return true
}

func bootstrapBearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	value := strings.TrimPrefix(values[0], "Bearer ")
	return value, len(value) == contracts.BootstrapSecretBytes*2
}

func (s *EnrollmentService) issueToken(w http.ResponseWriter, r *http.Request) {
	var request contracts.BootstrapTokenRequestV1
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	result, err := s.repository.IssueBootstrapToken(r.Context(), request, issuer, subject)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (s *EnrollmentService) start(w http.ResponseWriter, r *http.Request) {
	token, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	var request contracts.EnrollmentStartV1
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	result, err := s.repository.StartEnrollment(r.Context(), token, request)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *EnrollmentService) admit(w http.ResponseWriter, r *http.Request) {
	token, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	var request contracts.EnrollmentAdmissionV1
	if !decodeEnrollmentBody(w, r, &request, maxEnrollmentBodyBytes) {
		return
	}
	result, err := s.repository.AdmitEnrollment(r.Context(), token, request)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	s.setEnrolledName(w, r, result.DeviceID)
	if s.meshDelivery != nil {
		result.MeshDelivery = s.meshDelivery
	}
	w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...))
	writeJSON(w, http.StatusCreated, result)
}

func (s *EnrollmentService) setEnrolledName(w http.ResponseWriter, r *http.Request, deviceID string) {
	// Admission has committed. A failed display-name lookup must never turn
	// that success into an uncertain response or change the saved receipt.
	var name string
	if err := s.repository.db.QueryRowContext(r.Context(), `SELECT name FROM device_names
		WHERE deployment_id=$1 AND device_id=$2`, s.repository.deploymentID, deviceID).Scan(&name); err == nil {
		w.Header().Set(contracts.EnrolledDeviceNameHeader, name)
	}
}

// readMeshDelivery serves the mesh parameters that admission returns, so an
// identity admitted before the controller provisioned them can fetch them.
// The address carries the mesh PSK, so the caller must hold a live installer
// key: the same credential that obtains these parameters through admission.
func (s *EnrollmentService) readMeshDelivery(w http.ResponseWriter, r *http.Request) {
	key, ok := bootstrapBearer(r)
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusForbidden)
		return
	}
	if err := s.repository.CheckInstallerKey(r.Context(), key); err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	if s.meshDelivery == nil {
		enrollmentError(w, contracts.EnrollmentRejectionMeshDeliveryUnavailable, http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, s.meshDelivery)
}

func enrollmentError(w http.ResponseWriter, reason string, status int) {
	writeJSON(w, status, contracts.EnrollmentErrorV1{SchemaVersion: contracts.EnrollmentErrorV1Version, Reason: reason})
}

func enrollmentRepositoryError(w http.ResponseWriter, err error) {
	var rejection *RepositoryRejection
	if !errors.As(err, &rejection) {
		enrollmentError(w, contracts.EnvelopeRejectionStorageUnavailable, http.StatusServiceUnavailable)
		return
	}
	status := http.StatusForbidden
	switch rejection.Reason {
	case contracts.EnvelopeRejectionInvalidPayload:
		status = http.StatusBadRequest
	case contracts.EnvelopeRejectionChallengeReused, contracts.EnvelopeRejectionEnrollmentConflict, contracts.EnrollmentRejectionDeviceNameTaken:
		status = http.StatusConflict
	case contracts.EnvelopeRejectionStorageUnavailable:
		status = http.StatusServiceUnavailable
	}
	enrollmentError(w, rejection.Reason, status)
}

// SetDefaultOrigin lets a fresh deployment issue installers for the
// controller's own --public-origin before an admin saves any settings. An
// origin that is not a canonical enrollment origin leaves no default.
func (s *EnrollmentService) SetDefaultOrigin(origin string) {
	s.defaultOrigin = ""
	if contracts.CanonicalEnrollmentOriginV1(origin) {
		s.defaultOrigin = origin
	}
}
