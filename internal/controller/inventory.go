package controller

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type InventoryService struct {
	repository *PostgresRepository
	auth       *auth.Service
}

func NewInventoryService(repository *PostgresRepository, consoleAuth *auth.Service) (*InventoryService, error) {
	if repository == nil || consoleAuth == nil {
		return nil, errors.New("inventory requires a durable repository and console authentication")
	}
	return &InventoryService{repository: repository, auth: consoleAuth}, nil
}

func (s *InventoryService) Register(mux *http.ServeMux) {
	mux.Handle("GET /console/api/hardware-identity", s.auth.RequireRole(auth.RoleViewer, http.HandlerFunc(s.hardwareIdentity)))
	mux.Handle("GET /console/api/devices/{id}/inventory", s.auth.RequireRole(auth.RoleViewer, http.HandlerFunc(s.read)))
	mux.Handle("PUT /console/api/devices/{id}/inventory", s.auth.RequireFreshAdmin(http.HandlerFunc(s.update)))
	mux.Handle("POST /console/api/device-groups", s.auth.RequireFreshAdmin(http.HandlerFunc(s.assignGroup)))
	mux.Handle("PUT /console/api/devices/{id}/name", s.auth.RequireFreshAdmin(http.HandlerFunc(s.renameDevice)))
}

// assignGroup moves up to 1,000 devices into one group, or out of every group.
func (s *InventoryService) assignGroup(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		http.Error(w, "expected group assignment JSON without query parameters", http.StatusBadRequest)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "expected group assignment JSON without query parameters", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	// group_id must be present: only an explicit "" clears membership, so a
	// request that omits it cannot silently take devices out of their labs.
	var wire struct {
		SchemaVersion string   `json:"schema_version"`
		GroupID       *string  `json:"group_id"`
		DeviceIDs     []string `json:"device_ids"`
	}
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(&struct{}{}) != io.EOF || wire.GroupID == nil {
		inventoryError(w, ErrInventoryInvalid)
		return
	}
	request := contracts.DeviceGroupAssignmentV1{SchemaVersion: wire.SchemaVersion, GroupID: *wire.GroupID, DeviceIDs: wire.DeviceIDs}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	result, err := s.repository.AssignDeviceGroup(r.Context(), request, issuer, subject)
	if err != nil {
		inventoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *InventoryService) read(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	query, err := parseInventoryRevision(r, s.repository.deploymentID)
	if err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		http.Error(w, "invalid revision query", http.StatusBadRequest)
		return
	}
	record, err := s.repository.Inventory(r.Context(), r.PathValue("id"), query)
	if err != nil {
		inventoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func parseInventoryRevision(r *http.Request, deploymentID string) (uint64, error) {
	// parseScopedQuery rejects malformed/unlisted parameters and foreign deployments.
	query, err := parseScopedQuery(r, deploymentID, false, "revision")
	if err != nil {
		return 0, err
	}
	values, hasRevision := query["revision"]
	if !hasRevision {
		return 0, nil
	}
	if values[0] == "" {
		return 0, ErrInventoryInvalid
	}
	for _, c := range values[0] {
		if c < '0' || c > '9' {
			return 0, ErrInventoryInvalid
		}
	}
	revision, err := strconv.ParseUint(values[0], 10, 64)
	if err != nil || revision == 0 || revision > contracts.MaxInventoryRevisionV1 {
		return 0, ErrInventoryInvalid
	}
	return revision, nil
}

func (s *InventoryService) update(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		http.Error(w, "expected inventory JSON without query parameters", http.StatusBadRequest)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "expected inventory JSON without query parameters", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	var update contracts.InventoryUpdateV1
	if err := decoder.Decode(&update); err != nil {
		inventoryError(w, ErrInventoryInvalid)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		inventoryError(w, ErrInventoryInvalid)
		return
	}
	if update.DeviceID != r.PathValue("id") {
		inventoryError(w, ErrInventoryInvalid)
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	record, err := s.repository.UpdateInventory(r.Context(), update, issuer, subject)
	if err != nil {
		inventoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, record)
}

func inventoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "inventory or enrolled device not found", http.StatusNotFound)
	case errors.Is(err, ErrInventoryConflict):
		http.Error(w, "inventory revision conflict; reload before updating", http.StatusConflict)
	case errors.Is(err, ErrInventoryRevoked):
		http.Error(w, "device is revoked", http.StatusConflict)
	case errors.Is(err, ErrInventoryInvalid):
		http.Error(w, "invalid inventory update", http.StatusBadRequest)
	default:
		http.Error(w, "inventory unavailable", http.StatusServiceUnavailable)
	}
}
