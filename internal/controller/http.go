// Package controller implements a bounded, ephemeral telemetry scaffold.
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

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
}

type API struct {
	mu             sync.Mutex
	devices        map[string]Device
	maxDevices     int
	database       string
	schema         int
	auth           *auth.Service
	authStatus     string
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
	return &API{
		devices:        make(map[string]Device),
		maxDevices:     cfg.MaxDevices,
		database:       cfg.DatabaseStatus,
		schema:         cfg.SchemaVersion,
		auth:           cfg.Auth,
		authStatus:     cfg.AuthStatus,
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
	}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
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
			"mode":            "development",
			"sample_storage":  "memory",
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
	mux.HandleFunc("POST /v1/telemetry", a.ingest)
	mux.HandleFunc("GET /v1/devices/{id}", a.device)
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
	return mux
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
