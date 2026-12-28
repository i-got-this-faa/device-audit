// Package controller implements a bounded, ephemeral telemetry scaffold.
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type Device struct {
	Telemetry      contracts.Telemetry `json:"telemetry"`
	ReceivedAt     time.Time           `json:"received_at"`
	EvidenceDigest string              `json:"evidence_digest"`
	Health         string              `json:"health"`
}

// Config describes the bounded development API and its configured dependencies.
type Config struct {
	MaxDevices     int
	DatabaseStatus string
	SchemaVersion  int
	Auth           *auth.Service
	AuthStatus     string
	ConsoleUI      http.Handler
	Enrollment     *EnrollmentService
	Inventory      *InventoryService
	DeviceState    *DeviceStateService
	Revocation     *RevocationService
	ModelRegistry  *ModelRegistryService
	Diagnostics    *DiagnosticService
	AuditManifests *AuditManifestService
	AuditAnchors   *AuditAnchorService
	MeshStatus     string
	Ops            *OpsHealthService
	Alerts         *AlertService
	// EnrollmentAdmission and QueryAdmission bound concurrent device enrollment
	// and console reads (OPS05 #144). Nil admits everything.
	EnrollmentAdmission *AdmissionLimiter
	QueryAdmission      *AdmissionLimiter
}

type API struct {
	mu             sync.Mutex
	devices        map[string]Device
	maxDevices     int
	database       string
	schema         int
	auth           *auth.Service
	authStatus     string
	consoleUI      http.Handler
	enrollment     *EnrollmentService
	inventory      *InventoryService
	deviceState    *DeviceStateService
	revocation     *RevocationService
	models         *ModelRegistryService
	diagnostics    *DiagnosticService
	auditManifests *AuditManifestService
	auditAnchors   *AuditAnchorService
	meshStatus     string
	ops            *OpsHealthService
	alerts         *AlertService
	enrollAdmit    *AdmissionLimiter
	queryAdmit     *AdmissionLimiter
}

func NewAPI(cfg Config) *API {
	if cfg.MaxDevices < 1 {
		panic("MaxDevices must be positive")
	}
	if cfg.DatabaseStatus == "" {
		cfg.DatabaseStatus = "not_configured"
	}
	if cfg.AuthStatus == "" {
		cfg.AuthStatus = "not_configured"
	}
	if cfg.MeshStatus == "" {
		cfg.MeshStatus = "not_configured"
	}
	var devices map[string]Device
	if cfg.MeshStatus != "mesh" {
		devices = make(map[string]Device)
	} else if cfg.DatabaseStatus != "connected" {
		panic("mesh requires PostgreSQL")
	}
	return &API{
		devices:        devices,
		maxDevices:     cfg.MaxDevices,
		database:       cfg.DatabaseStatus,
		schema:         cfg.SchemaVersion,
		auth:           cfg.Auth,
		authStatus:     cfg.AuthStatus,
		consoleUI:      cfg.ConsoleUI,
		enrollment:     cfg.Enrollment,
		inventory:      cfg.Inventory,
		deviceState:    cfg.DeviceState,
		revocation:     cfg.Revocation,
		models:         cfg.ModelRegistry,
		diagnostics:    cfg.Diagnostics,
		auditManifests: cfg.AuditManifests,
		auditAnchors:   cfg.AuditAnchors,
		meshStatus:     cfg.MeshStatus,
		ops:            cfg.Ops,
		alerts:         cfg.Alerts,
		enrollAdmit:    cfg.EnrollmentAdmission,
		queryAdmit:     cfg.QueryAdmission,
	}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mode, storage := "production", "postgresql"
	if a.devices != nil {
		mode, storage = "development", "memory"
		mux.HandleFunc("POST /v1/telemetry", a.ingest)
		mux.HandleFunc("GET /v1/devices/{id}", a.device)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		enrollment := "not_configured"
		if a.enrollment != nil {
			enrollment = "configured"
		}
		modelRegistry := "not_configured"
		if a.models != nil {
			modelRegistry = "configured"
		}
		auditManifests := "not_configured"
		if a.auditManifests != nil {
			auditManifests = "configured"
		}
		auditAnchors := "not_configured"
		if a.auditAnchors != nil {
			auditAnchors = a.auditAnchors.anchorer.Deployment().EvidenceClass
		}
		diagnostics := "not_configured"
		if a.diagnostics != nil {
			diagnostics = "configured"
		}
		// OPS04 #135: with operational health configured the database state is
		// live, not the value recorded at startup, so a dead dependency never
		// reports ok.
		status, code, database := "ok", http.StatusOK, a.database
		if a.ops != nil {
			ready, dependencies := a.ops.Ready(r.Context())
			if !ready {
				status, code = "degraded", http.StatusServiceUnavailable
			}
			if dependencies[OpsDependencyDatabase] == "failing" {
				database = "unavailable"
			}
		}
		writeJSON(w, code, map[string]any{
			"status":          status,
			"mode":            mode,
			"sample_storage":  storage,
			"database":        database,
			"schema_version":  a.schema,
			"auth":            a.authStatus,
			"mesh":            a.meshStatus,
			"enrollment":      enrollment,
			"model_registry":  modelRegistry,
			"diagnostics":     diagnostics,
			"audit_manifests": auditManifests,
			"audit_anchoring": auditAnchors,
		})
	})
	webconsole.RegisterConsoleUI(mux, a.consoleUI)
	if a.auth != nil {
		a.auth.Register(mux)
	}
	if a.enrollment != nil {
		a.enrollment.Register(mux)
	}
	if a.inventory != nil {
		a.inventory.Register(mux)
	}
	if a.deviceState != nil {
		a.deviceState.Register(mux)
	}
	if a.revocation != nil {
		a.revocation.Register(mux)
	}
	if a.models != nil {
		a.models.Register(mux)
	}
	if a.diagnostics != nil {
		a.diagnostics.Register(mux)
	}
	if a.auditManifests != nil {
		a.auditManifests.Register(mux)
	}
	if a.auditAnchors != nil {
		a.auditAnchors.Register(mux)
	}
	if a.ops != nil {
		a.ops.Register(mux)
	}
	if a.alerts != nil {
		a.alerts.Register(mux)
	}
	return a.admission(mux)
}

// admission puts the enrollment and console read routes behind their limiters.
// Health, readiness, metrics, login and most state-changing console routes stay
// outside, so an overloaded controller can still be observed and administered.
func (a *API) admission(next http.Handler) http.Handler {
	if a.enrollAdmit == nil && a.queryAdmit == nil {
		return next
	}
	enrollment, query := a.enrollAdmit.Wrap(next), a.queryAdmit.Wrap(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/v1/enrollment/challenges" || r.URL.Path == "/v1/enrollment" || r.URL.Path == "/v1/enrollment/installer-tokens"),
			(r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == "/v1/enrollment/discovery" || r.URL.Path == "/v1/enrollment/mesh-delivery" || r.URL.Path == "/v1/enrollment/install.sh" || strings.HasPrefix(r.URL.Path, "/i/")):
			enrollment.ServeHTTP(w, r)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/console/api/") && r.URL.Path != "/console/api/ops/health",
			(r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/v1/notifications",
			r.Method == http.MethodPost && (r.URL.Path == "/console/api/replacement-budget" || r.URL.Path == "/console/api/assistant" ||
				r.URL.Path == "/console/api/component-library/price" || r.URL.Path == "/console/api/component-library/price/remove"):
			query.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func (a *API) ingest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var t contracts.Telemetry
	if err := decoder.Decode(&t); err != nil {
		http.Error(w, "invalid telemetry JSON", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "expected one JSON object", http.StatusBadRequest)
		return
	}
	if err := t.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// This digest binds our normalized Go representation, not source truth or cross-language canonical JSON.
	normalized, err := json.Marshal(t)
	if err != nil {
		http.Error(w, "cannot encode telemetry", http.StatusBadRequest)
		return
	}
	digest := sha256.Sum256(normalized)
	d := Device{Telemetry: t, ReceivedAt: time.Now().UTC(), EvidenceDigest: hex.EncodeToString(digest[:]), Health: "unknown"}
	a.mu.Lock()
	_, exists := a.devices[t.DeviceID]
	if !exists && len(a.devices) >= a.maxDevices {
		a.mu.Unlock()
		http.Error(w, "development device limit reached", http.StatusServiceUnavailable)
		return
	}
	a.devices[t.DeviceID] = d
	a.mu.Unlock()
	writeJSON(w, http.StatusAccepted, d)
}

func (a *API) device(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	d, ok := a.devices[r.PathValue("id")]
	a.mu.Unlock()
	if !ok {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
