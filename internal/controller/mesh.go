package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

type MeshRepository interface {
	NetworkPeerBinding(context.Context, string) (DeviceNetworkBinding, error)
	AcceptEvidence(context.Context, contracts.EvidenceEnvelopeV1) (time.Time, error)
}

// FederatedUpdateRepository optionally extends MeshRepository with durable
// validation and persistence for signed federated updates (FED09 #114).
type FederatedUpdateRepository interface {
	AcceptUpdate(context.Context, contracts.FederatedUpdateV1) (federated.AcceptedUpdate, bool, error)
}

// DiagnosticMeshRepository optionally extends MeshRepository with authenticated
// diagnostic assignment polling and terminal result ingestion (DIA05 #109).
type DiagnosticMeshRepository interface {
	PollDiagnosticAssignments(ctx context.Context, deviceID string, leaseTTL time.Duration) (workflows.PollResponse, error)
	SubmitDiagnosticResult(ctx context.Context, result contracts.DiagnosticResultV1) (workflows.AssignmentRecord, bool, error)
}

// MeshConfig wires the device-only server. Nil Logger and Now use the process defaults.
type MeshConfig struct {
	Node           mesh.Server
	Repository     MeshRepository
	ModelDownloads ModelDownloadRepository
	// EvidenceAdmission bounds concurrent evidence ingestion (OPS05 #144). Nil
	// admits everything. A refused request never reached storage and is not
	// acknowledged, so the endpoint retains its signed envelope and retries.
	EvidenceAdmission *AdmissionLimiter
	// AgentRelease is offered to devices that update themselves. Nil offers none.
	AgentRelease *AgentRelease
	// AcknowledgementKey signs CT04 receipts. It is a controller application
	// key, separate from the mesh key, device keys and any chain signer.
	AcknowledgementKey ed25519.PrivateKey
	Logger             *slog.Logger
	Now                func() time.Time
}

type meshPeerContextKey struct{}

// evidenceAttempt holds what is known about one request when it is answered.
// binding is set only after the tunnel peer is authorized; envelope only after decode.
type evidenceAttempt struct {
	peer     string
	binding  *DeviceNetworkBinding
	envelope *contracts.EvidenceEnvelopeV1
}

// evidenceOutcome is the answer to one request. An empty reason means the
// sample was committed at receivedAt. For rejection, lastSequence is the
// durable mark read under the device lock when it can be disclosed.
type evidenceOutcome struct {
	reason       string
	lastSequence *uint64
	receivedAt   time.Time
}

// MeshHTTPServer exposes only device APIs. Administrator and bootstrap handlers
// belong to the separate HTTPS server and cannot be reached through this mux.
func MeshHTTPServer(cfg MeshConfig) (*http.Server, error) {
	if len(cfg.AcknowledgementKey) != ed25519.PrivateKeySize {
		return nil, errors.New("mesh evidence requires an Ed25519 acknowledgement signing key")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	controllerKeyID, err := contracts.SigningKeyIDV1(cfg.AcknowledgementKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/identity/signing-rotation", func(w http.ResponseWriter, r *http.Request) {
		handleSigningRotation(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/identity/network-rotation/challenges", func(w http.ResponseWriter, r *http.Request) {
		handleNetworkRotationChallenge(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/identity/network-rotation", func(w http.ResponseWriter, r *http.Request) {
		handleNetworkRotation(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/evidence", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		release, cause := cfg.EvidenceAdmission.Acquire(r.Context())
		if cause != "" {
			if cause != "canceled" {
				writeOverloaded(w, cfg.EvidenceAdmission, cause)
			}
			return
		}
		defer release()
		peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
		attempt, outcome := admitEvidence(w, r, cfg, peer)
		status := http.StatusOK
		if outcome.reason != "" {
			logEvidenceRejection(r.Context(), cfg.Logger, attempt, outcome.reason)
			status = evidenceRejectionStatus(outcome.reason)
		}
		ack, ok := signEvidenceAcknowledgement(cfg.AcknowledgementKey, controllerKeyID, attempt, outcome)
		if !ok {
			if outcome.reason == "" {
				// The committed request can recover its receipt on retry.
				cfg.Logger.LogAttrs(r.Context(), slog.LevelError, "evidence acknowledgement failed", slog.String("peer", peer))
				status = http.StatusInternalServerError
			}
			http.Error(w, "evidence was not acknowledged; retain the signed envelope", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if status == http.StatusOK && ack.Status == "accepted" {
			w.Header().Set(contracts.ControllerCapabilitiesHeader, contracts.FormatCapabilitiesHeader(contracts.ControllerCapabilities()...))
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(ack)
	})
	mux.HandleFunc("POST /v1/federated/updates", func(w http.ResponseWriter, r *http.Request) {
		handleFederatedUpdate(w, r, cfg)
	})
	mux.Handle("POST /v1/hardware-identity", cfg.EvidenceAdmission.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handleHardwareIdentity(w, r, cfg) })))
	mux.HandleFunc("GET /v1/peripheral-survey", func(w http.ResponseWriter, r *http.Request) {
		handlePeripheralSurvey(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/peripheral-survey", func(w http.ResponseWriter, r *http.Request) {
		handlePeripheralSurvey(w, r, cfg)
	})
	mux.HandleFunc("GET /v1/performance-feedback", func(w http.ResponseWriter, r *http.Request) {
		handlePerformanceFeedback(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/performance-feedback", func(w http.ResponseWriter, r *http.Request) {
		handlePerformanceFeedback(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/agent-update", func(w http.ResponseWriter, r *http.Request) { handleAgentUpdateCheck(w, r, cfg) })
	mux.HandleFunc("GET /v1/agent-update/agents/{target}", func(w http.ResponseWriter, r *http.Request) { handleAgentUpdateBinary(w, r, cfg) })
	mux.HandleFunc("POST /v1/diagnostics/poll", func(w http.ResponseWriter, r *http.Request) {
		handleDiagnosticPoll(w, r, cfg)
	})
	mux.HandleFunc("POST /v1/diagnostics/results", func(w http.ResponseWriter, r *http.Request) {
		handleDiagnosticResult(w, r, cfg)
	})
	mux.HandleFunc("GET "+contracts.ModelDownloadMetadataPathV1, func(w http.ResponseWriter, r *http.Request) {
		handleModelDownload(w, r, cfg, false)
	})
	mux.HandleFunc("GET "+contracts.ModelDownloadArtifactPrefixV1+"{sha256}", func(w http.ResponseWriter, r *http.Request) {
		handleModelDownload(w, r, cfg, true)
	})
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			peer, err := cfg.Node.PeerKey(conn.RemoteAddr())
			if err != nil {
				peer = ""
			}
			return context.WithValue(ctx, meshPeerContextKey{}, peer)
		}}, nil
}

// admitEvidence returns an empty reason only after durable ingestion committed.
// Every security check runs before the repository is asked to persist anything.
func admitEvidence(w http.ResponseWriter, r *http.Request, cfg MeshConfig, peer string) (evidenceAttempt, evidenceOutcome) {
	attempt := evidenceAttempt{peer: peer}
	reject := func(reason string) (evidenceAttempt, evidenceOutcome) {
		return attempt, evidenceOutcome{reason: reason, receivedAt: cfg.Now()}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	binding, err := cfg.Repository.NetworkPeerBinding(ctx, peer)
	if err != nil || binding.NetworkPublicKey != peer {
		_ = cfg.Node.DisconnectClient(peer)
		if errors.Is(err, ErrRepositoryUnavailable) {
			return reject(contracts.EnvelopeRejectionStorageUnavailable)
		}
		return reject(contracts.EnvelopeRejectionUnauthorizedPeer)
	}
	attempt.binding = &binding
	if r.URL.RawQuery != "" {
		return reject(contracts.EnvelopeRejectionInvalidPayload)
	}
	r.Body = http.MaxBytesReader(w, r.Body, 400<<10)
	defer r.Body.Close()
	var envelope contracts.EvidenceEnvelopeV1
	d := json.NewDecoder(r.Body)
	if d.Decode(&envelope) != nil || d.Decode(new(json.RawMessage)) != io.EOF {
		return reject(contracts.EnvelopeRejectionInvalidPayload)
	}
	attempt.envelope = &envelope
	if reason := authorizeEvidence(ctx, cfg, binding, envelope); reason != "" {
		return reject(reason)
	}
	receivedAt, err := cfg.Repository.AcceptEvidence(ctx, envelope)
	if err != nil {
		// Storage and uncertain COMMIT failures never become success responses.
		var rejection *RepositoryRejection
		if errors.As(err, &rejection) {
			return attempt, evidenceOutcome{reason: rejection.Reason, lastSequence: rejection.LastSequence, receivedAt: cfg.Now()}
		}
		return reject(contracts.EnvelopeRejectionStorageUnavailable)
	}
	recordAgentVersion(r, cfg, binding.DeviceID)
	return attempt, evidenceOutcome{lastSequence: &envelope.Sequence, receivedAt: receivedAt}
}

// signEvidenceAcknowledgement signs a CT04 receipt only for a correlatable
// request that names the admitted peer's own deployment and device. It never
// signs storage_unavailable: a failed COMMIT may still have committed, so the
// controller cannot truthfully state that the request was rejected.
func signEvidenceAcknowledgement(key ed25519.PrivateKey, keyID string, attempt evidenceAttempt, outcome evidenceOutcome) (contracts.AcknowledgementV1, bool) {
	if attempt.binding == nil || attempt.envelope == nil || outcome.reason == contracts.EnvelopeRejectionStorageUnavailable {
		return contracts.AcknowledgementV1{}, false
	}
	e := *attempt.envelope
	if e.DeploymentID != attempt.binding.DeploymentID || e.DeviceID != attempt.binding.DeviceID {
		return contracts.AcknowledgementV1{}, false
	}
	signing, err := e.SigningBytes()
	if err != nil {
		return contracts.AcknowledgementV1{}, false
	}
	digest, err := contracts.EnvelopeRequestSHA256V1(signing, e.Signature)
	if err != nil {
		return contracts.AcknowledgementV1{}, false
	}
	ack := contracts.AcknowledgementV1{
		SchemaVersion: contracts.AcknowledgementV1Version, DeploymentID: e.DeploymentID, DeviceID: e.DeviceID,
		ControllerKeyID: keyID, RequestSchemaVersion: e.SchemaVersion, RequestKeyID: e.SigningKeyID,
		RequestSequence: e.Sequence, RequestSHA256: digest, ReceivedAt: outcome.receivedAt.UTC().Format(time.RFC3339),
		Status: "accepted", LastSequence: outcome.lastSequence,
	}
	if outcome.reason != "" {
		ack.Status, ack.RejectionReason = "rejected", &outcome.reason
	}
	message, err := ack.SigningBytes()
	if err != nil {
		return contracts.AcknowledgementV1{}, false
	}
	ack.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	return ack, true
}

// authorizeEvidence checks the envelope against the peer's current signing key,
// or against a key that rotation has kept in the admitted history. A historical
// key can only recover an exact stored envelope; AcceptEvidence enforces that.
func authorizeEvidence(ctx context.Context, cfg MeshConfig, binding DeviceNetworkBinding, envelope contracts.EvidenceEnvelopeV1) string {
	if envelope.Validate() != nil {
		return contracts.EnvelopeRejectionInvalidPayload
	}
	switch {
	case envelope.DeploymentID != binding.DeploymentID:
		return contracts.EnvelopeRejectionDeploymentMismatch
	case envelope.DeviceID != binding.DeviceID:
		return contracts.EnvelopeRejectionUnauthorizedPeer
	}
	key := binding.SigningPublicKey
	if envelope.SigningKeyID != binding.SigningKeyID {
		repo, ok := cfg.Repository.(interface {
			AdmittedSigningKey(context.Context, string, string) (ed25519.PublicKey, error)
		})
		if !ok {
			return contracts.EnvelopeRejectionKeyMismatch
		}
		historical, err := repo.AdmittedSigningKey(ctx, binding.DeviceID, envelope.SigningKeyID)
		if errors.Is(err, ErrRepositoryNotFound) {
			return contracts.EnvelopeRejectionKeyMismatch
		}
		if err != nil {
			return contracts.EnvelopeRejectionStorageUnavailable
		}
		key = historical
	}
	if envelope.VerifySignature(key) != nil {
		return contracts.EnvelopeRejectionInvalidSignature
	}
	return ""
}

// verifyEvidence authenticates an envelope against the admitted peer's binding.
// Freshness, replay and revocation under lock remain the repository's job.
func verifyEvidence(binding DeviceNetworkBinding, envelope contracts.EvidenceEnvelopeV1) string {
	if envelope.Validate() != nil {
		return contracts.EnvelopeRejectionInvalidPayload
	}
	switch {
	case envelope.DeploymentID != binding.DeploymentID:
		return contracts.EnvelopeRejectionDeploymentMismatch
	case envelope.DeviceID != binding.DeviceID:
		return contracts.EnvelopeRejectionUnauthorizedPeer
	case envelope.SigningKeyID != binding.SigningKeyID:
		return contracts.EnvelopeRejectionKeyMismatch
	case envelope.VerifySignature(binding.SigningPublicKey) != nil:
		return contracts.EnvelopeRejectionInvalidSignature
	}
	return ""
}

func evidenceRejectionStatus(reason string) int {
	switch reason {
	case contracts.EnvelopeRejectionUnauthorizedPeer, contracts.EnvelopeRejectionDeploymentMismatch, contracts.EnvelopeRejectionKeyMismatch:
		return http.StatusForbidden
	case contracts.EnvelopeRejectionInvalidPayload:
		return http.StatusBadRequest
	case contracts.EnvelopeRejectionStorageUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusConflict
	}
}

// logEvidenceRejection emits the one security event for a rejected request.
// The tunnel key is the attributable principal; envelope claims are labelled as
// claims. Payloads, signatures and decode errors are never logged.
func logEvidenceRejection(ctx context.Context, logger *slog.Logger, attempt evidenceAttempt, reason string) {
	level := slog.LevelWarn
	if reason == contracts.EnvelopeRejectionStorageUnavailable {
		level = slog.LevelError
	}
	attrs := []slog.Attr{slog.String("event", "evidence_rejected"), slog.String("reason", reason), slog.String("peer", attempt.peer)}
	if attempt.binding != nil {
		attrs = append(attrs, slog.String("device_id", attempt.binding.DeviceID), slog.String("deployment_id", attempt.binding.DeploymentID))
	}
	if attempt.envelope != nil {
		// Bounded to the opaque ID grammar so a request cannot flood the log.
		if repositoryIDPattern.MatchString(attempt.envelope.DeviceID) {
			attrs = append(attrs, slog.String("claimed_device_id", attempt.envelope.DeviceID))
		}
		if signing, err := attempt.envelope.SigningBytes(); err == nil {
			if digest, err := contracts.EnvelopeRequestSHA256V1(signing, attempt.envelope.Signature); err == nil {
				attrs = append(attrs, slog.String("request_sha256", digest))
			}
		}
	}
	logger.LogAttrs(ctx, level, "evidence rejected", attrs...)
}

type federatedUpdateResponse struct {
	Status          string `json:"status"`
	RoundID         string `json:"round_id,omitempty"`
	CandidateID     string `json:"candidate_id,omitempty"`
	DeviceID        string `json:"device_id,omitempty"`
	Sequence        uint64 `json:"sequence,omitempty"`
	AcceptedAt      string `json:"accepted_at,omitempty"`
	Created         bool   `json:"created,omitempty"`
	RejectionReason string `json:"rejection_reason,omitempty"`
}

func authenticateMeshPeer(ctx context.Context, cfg MeshConfig, peer string) (DeviceNetworkBinding, int, string, bool) {
	binding, err := cfg.Repository.NetworkPeerBinding(ctx, peer)
	if err != nil || binding.NetworkPublicKey != peer {
		_ = cfg.Node.DisconnectClient(peer)
		if errors.Is(err, ErrRepositoryUnavailable) {
			return DeviceNetworkBinding{}, http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable, false
		}
		return DeviceNetworkBinding{}, http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer, false
	}
	return binding, 0, "", true
}

func decodeBoundedMeshJSON(w http.ResponseWriter, r *http.Request, limit int64, target any) (int, string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	if err := d.Decode(target); err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			return http.StatusRequestEntityTooLarge, "payload_too_large", false
		}
		return http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload, false
	}
	if d.Decode(new(json.RawMessage)) != io.EOF {
		return http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload, false
	}
	return 0, "", true
}

func handleFederatedUpdate(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	w.Header().Set("Cache-Control", "no-store")
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	writeJSON := func(status int, body federatedUpdateResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	reject := func(status int, reason string) {
		cfg.Logger.LogAttrs(r.Context(), slog.LevelWarn, "federated update rejected",
			slog.String("event", "federated_update_rejected"), slog.String("reason", reason), slog.String("peer", peer))
		writeJSON(status, federatedUpdateResponse{Status: "rejected", RejectionReason: reason})
	}

	binding, statusCode, reason, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		reject(statusCode, reason)
		return
	}
	updateRepo, ok := cfg.Repository.(FederatedUpdateRepository)
	if !ok {
		reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		return
	}
	if r.URL.RawQuery != "" {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}

	// 4096 binary64 weights base64-encoded (~44 KiB) plus envelope headers fits inside 64 KiB.
	var update contracts.FederatedUpdateV1
	if code, rejReason, ok := decodeBoundedMeshJSON(w, r, 64<<10, &update); !ok {
		reject(code, rejReason)
		return
	}

	if update.Validate() != nil {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}
	switch {
	case update.DeploymentID != binding.DeploymentID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionDeploymentMismatch)
		return
	case update.DeviceID != binding.DeviceID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer)
		return
	case update.SigningKeyID != binding.SigningKeyID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionKeyMismatch)
		return
	case update.VerifySignature(binding.SigningPublicKey) != nil:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionInvalidSignature)
		return
	}

	accepted, created, err := updateRepo.AcceptUpdate(ctx, update)
	if err != nil {
		switch {
		case errors.Is(err, ErrRepositoryUnavailable):
			reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		case errors.Is(err, federated.ErrUpdateInvalid):
			reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		case errors.Is(err, federated.ErrUpdateUnauthorized), errors.Is(err, federated.ErrParticipantNotEligible):
			reject(http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer)
		case errors.Is(err, federated.ErrRoundNotFound):
			reject(http.StatusNotFound, "round_not_found")
		case errors.Is(err, federated.ErrUpdateConflict):
			reject(http.StatusConflict, "update_conflict")
		case errors.Is(err, federated.ErrUpdateReplay):
			reject(http.StatusConflict, contracts.EnvelopeRejectionReplay)
		case errors.Is(err, federated.ErrUpdateExpired), errors.Is(err, federated.ErrRoundNotOpen):
			reject(http.StatusConflict, contracts.EnvelopeRejectionExpired)
		case errors.Is(err, federated.ErrUpdateIncompatible):
			reject(http.StatusConflict, "incompatible_update")
		default:
			reject(http.StatusInternalServerError, contracts.EnvelopeRejectionStorageUnavailable)
		}
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(status, federatedUpdateResponse{
		Status:      "accepted",
		RoundID:     accepted.RoundID,
		CandidateID: accepted.CandidateID,
		DeviceID:    accepted.DeviceID,
		Sequence:    accepted.Sequence,
		AcceptedAt:  accepted.AcceptedAt.UTC().Format(time.RFC3339),
		Created:     created,
	})
}

func handleDiagnosticPoll(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	w.Header().Set("Cache-Control", "no-store")
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	reject := func(status int, reason string) {
		cfg.Logger.LogAttrs(r.Context(), slog.LevelWarn, "diagnostic poll rejected",
			slog.String("event", "diagnostic_poll_rejected"), slog.String("reason", reason), slog.String("peer", peer))
		writeJSON(w, status, workflows.ResultReceipt{Status: "rejected", Reason: reason})
	}
	binding, statusCode, reason, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		reject(statusCode, reason)
		return
	}
	diagRepo, ok := cfg.Repository.(DiagnosticMeshRepository)
	if !ok {
		reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		return
	}
	if r.URL.RawQuery != "" {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	defer r.Body.Close()
	if body, err := io.ReadAll(r.Body); err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			reject(http.StatusRequestEntityTooLarge, "payload_too_large")
			return
		}
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	} else if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && string(trimmed) != "{}" {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}

	poll, err := diagRepo.PollDiagnosticAssignments(ctx, binding.DeviceID, defaultDiagnosticLeaseTTL)
	if err != nil {
		switch {
		case errors.Is(err, workflows.ErrAssignmentDeviceRevoked):
			reject(http.StatusForbidden, contracts.EnvelopeRejectionRevokedKey)
		case errors.Is(err, workflows.ErrAssignmentCorrupt):
			reject(http.StatusInternalServerError, contracts.EnvelopeRejectionStorageUnavailable)
		default:
			reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		}
		return
	}
	writeJSON(w, http.StatusOK, poll)
}

func handleDiagnosticResult(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	w.Header().Set("Cache-Control", "no-store")
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	reject := func(status int, reason string) {
		cfg.Logger.LogAttrs(r.Context(), slog.LevelWarn, "diagnostic result rejected",
			slog.String("event", "diagnostic_result_rejected"), slog.String("reason", reason), slog.String("peer", peer))
		writeJSON(w, status, workflows.ResultReceipt{Status: "rejected", Reason: reason})
	}
	binding, statusCode, reason, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		reject(statusCode, reason)
		return
	}
	diagRepo, ok := cfg.Repository.(DiagnosticMeshRepository)
	if !ok {
		reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		return
	}
	if r.URL.RawQuery != "" {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}
	var result contracts.DiagnosticResultV1
	if code, rejReason, ok := decodeBoundedMeshJSON(w, r, 64<<10, &result); !ok {
		reject(code, rejReason)
		return
	}
	if result.Validate() != nil {
		reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		return
	}
	switch {
	case result.DeploymentID != binding.DeploymentID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionDeploymentMismatch)
		return
	case result.DeviceID != binding.DeviceID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer)
		return
	case result.SigningKeyID != binding.SigningKeyID:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionKeyMismatch)
		return
	case result.VerifySignature(binding.SigningPublicKey) != nil:
		reject(http.StatusForbidden, contracts.EnvelopeRejectionInvalidSignature)
		return
	}

	rec, created, err := diagRepo.SubmitDiagnosticResult(ctx, result)
	if err != nil {
		switch {
		case errors.Is(err, ErrRepositoryUnavailable):
			reject(http.StatusServiceUnavailable, contracts.EnvelopeRejectionStorageUnavailable)
		case errors.Is(err, workflows.ErrAssignmentInvalid):
			reject(http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload)
		case errors.Is(err, workflows.ErrAssignmentDeviceRevoked):
			reject(http.StatusForbidden, contracts.EnvelopeRejectionRevokedKey)
		case errors.Is(err, workflows.ErrAssignmentUnauthorized):
			reject(http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer)
		case errors.Is(err, workflows.ErrAssignmentNotFound):
			reject(http.StatusNotFound, "assignment_not_found")
		case errors.Is(err, workflows.ErrAssignmentReplay):
			reject(http.StatusConflict, contracts.EnvelopeRejectionReplay)
		case errors.Is(err, workflows.ErrAssignmentExpired):
			reject(http.StatusConflict, contracts.EnvelopeRejectionExpired)
		case errors.Is(err, workflows.ErrAssignmentConflict), errors.Is(err, workflows.ErrAssignmentTerminal):
			reject(http.StatusConflict, "assignment_conflict")
		default:
			reject(http.StatusInternalServerError, contracts.EnvelopeRejectionStorageUnavailable)
		}
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	acceptedAt := ""
	if rec.ResultAcceptedAt != nil {
		acceptedAt = rec.ResultAcceptedAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, status, workflows.ResultReceipt{
		Status:       "accepted",
		AssignmentID: rec.AssignmentID,
		DeviceID:     rec.DeviceID,
		State:        string(rec.Status),
		Sequence:     result.Sequence,
		AcceptedAt:   acceptedAt,
		Created:      created,
	})
}
