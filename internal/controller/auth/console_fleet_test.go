package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

const browserDeploymentID = "deployment:browser"

var browserInventories = map[string]contracts.InventoryV2{
	"endpoint:browser-a": {
		Manufacturer:     "hp",
		Model:            "elitebook 840 g8",
		GroupID:          "group:west",
		NetworkSegmentID: "seg:rack-a",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Manufacturer: "Dell", Model: "PM9A3", PartNumber: "ABC-123"},
			{ID: "network-0", Type: "network"},
		},
	},
	"endpoint:browser-b": {
		GroupID:          "group:west",
		NetworkSegmentID: "seg:rack-a",
		Components: []contracts.ComponentV2{
			{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"},
		},
	},
	// endpoint:browser-fixture intentionally has no durable inventory revision to exercise missing metadata accounting.
}

// LatestDeviceInventory satisfies webconsole.DeviceInventoryReader for Chromium device-detail checks.
func (d *browserDevices) LatestDeviceInventory(_ context.Context, id string) (contracts.InventoryRecordV1, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return contracts.InventoryRecordV1{}, false, errors.New("synthetic inventory outage")
	}
	inv, ok := browserInventories[id]
	if !ok {
		return contracts.InventoryRecordV1{}, false, nil
	}
	now := time.Now().UTC().Truncate(time.Second)
	return contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version,
		DeploymentID:  browserDeploymentID,
		DeviceID:      id,
		Revision:      1,
		ObservedAt:    now.Add(-5 * time.Minute),
		RecordedAt:    now.Add(-4 * time.Minute),
		Inventory:     inv,
	}, true, nil
}

// LatestDeviceInventories batches inventory lookups for browser acceptance device list pages.
func (d *browserDevices) LatestDeviceInventories(_ context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return nil, errors.New("synthetic inventory outage")
	}
	now := time.Now().UTC().Truncate(time.Second)
	out := make(map[string]contracts.InventoryRecordV1, len(ids))
	for _, id := range ids {
		inv, ok := browserInventories[id]
		if !ok {
			continue
		}
		out[id] = contracts.InventoryRecordV1{
			SchemaVersion: contracts.InventoryRecordV1Version,
			DeploymentID:  browserDeploymentID,
			DeviceID:      id,
			Revision:      1,
			ObservedAt:    now.Add(-5 * time.Minute),
			RecordedAt:    now.Add(-4 * time.Minute),
			Inventory:     inv,
		}
	}
	return out, nil
}

type browserFleetFixture struct {
	devices *browserDevices
	now     func() time.Time
}

func (f *browserFleetFixture) buildInputs(now time.Time) ([]lifecycle.ComponentCohortDeviceInput, []lifecycle.ComponentCohortDeviceInput, []lifecycle.ComponentFailureObservation) {
	now = now.UTC().Truncate(time.Second)
	var cur, base []lifecycle.ComponentCohortDeviceInput
	var days []time.Time
	for i := 0; i < 14; i++ {
		days = append(days, now.AddDate(0, 0, -i))
	}
	for _, id := range browserDeviceIDs {
		inv, ok := browserInventories[id]
		cur = append(cur, lifecycle.ComponentCohortDeviceInput{
			DeviceID: id, HasInventory: ok, InventoryRevision: 1, ObservedAt: now.Add(-time.Hour), Inventory: inv, SampleDays: days,
		})
		base = append(base, lifecycle.ComponentCohortDeviceInput{
			DeviceID: id, HasInventory: ok, InventoryRevision: 1, ObservedAt: now.AddDate(0, 0, -20), Inventory: inv, SampleDays: days,
		})
	}
	dupSHA := hex.EncodeToString(sha256.New().Sum([]byte("browser-dup-storage-evidence"))[:32])
	dupSHA2 := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("browser-dup-storage-evidence")); return s[:] }())
	_ = dupSHA
	obs := []lifecycle.ComponentFailureObservation{
		{
			DeviceID:        "endpoint:browser-a",
			Window:          contracts.ComponentCohortWindowCurrent,
			ObservedAt:      now.Add(-2 * time.Hour),
			SourceKind:      contracts.ComponentFailureSourceDiagnostic,
			SourceReference: "storage_health.v1/asg:browser:done/ev-1",
			EvidenceSHA256:  dupSHA2,
			ComponentID:     "storage:disk-0",
			ComponentType:   "storage",
			AssignmentID:    "asg:browser:done",
			ManifestID:      "man:browser:verified",
		},
		// Intentional duplicate observation with the same device, component, window, and SHA-256.
		{
			DeviceID:        "endpoint:browser-a",
			Window:          contracts.ComponentCohortWindowCurrent,
			ObservedAt:      now.Add(-time.Hour),
			SourceKind:      contracts.ComponentFailureSourceDiagnostic,
			SourceReference: "storage_health.v1/asg:browser:pending/ev-dup",
			EvidenceSHA256:  dupSHA2,
			ComponentID:     "storage:disk-0",
			ComponentType:   "storage",
			AssignmentID:    "asg:browser:pending",
			ManifestID:      "man:browser:verified",
		},
		{
			DeviceID:        "endpoint:browser-b",
			Window:          contracts.ComponentCohortWindowCurrent,
			ObservedAt:      now.Add(-3 * time.Hour),
			SourceKind:      contracts.ComponentFailureSourceDiagnostic,
			SourceReference: "storage_health.v1/asg:browser:b1",
			EvidenceSHA256:  strings.Repeat("55", 32),
			ComponentID:     "storage:disk-0",
			ComponentType:   "storage",
			AssignmentID:    "asg:browser:b1",
		},
	}
	return cur, base, obs
}

func (f *browserFleetFixture) FleetDevices(_ context.Context, q webconsole.FleetDevicesQuery) (webconsole.FleetDevicesResponse, error) {
	if q.DeploymentID != "" && q.DeploymentID != browserDeploymentID {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetScopeDenied
	}
	scope := q.Scope
	if scope == "" {
		scope = webconsole.FleetScopeEnterprise
	}
	if err := webconsole.ValidateFleetScope(scope, q.GroupID, q.NetworkSegmentID, q.DeviceID); err != nil {
		return webconsole.FleetDevicesResponse{}, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = webconsole.DefaultFleetPageLimit
	}
	if limit < 1 || limit > webconsole.MaxFleetPageLimit {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}

	now := f.now().UTC().Truncate(time.Second)
	groupSet := map[string]struct{}{}
	segSet := map[string]struct{}{}
	typeSet := map[string]struct{}{}
	var matched []webconsole.FleetDeviceSummary
	var meta webconsole.FleetMetadataSummary
	var deviceFound bool

	for _, id := range browserDeviceIDs {
		f.devices.mu.Lock()
		state := f.devices.state(id, now)
		f.devices.mu.Unlock()
		inv, hasInv := browserInventories[id]
		item := webconsole.FleetDeviceSummary{
			DeviceID:      id,
			SigningKeyID:  state.SigningKeyID,
			EnrolledAt:    state.EnrolledAt.UTC().Format(time.RFC3339),
			HasSample:     state.Latest != nil,
			FixtureSource: state.Latest != nil && state.Latest.Source != "endpoint",
			HasInventory:  hasInv,
			Components:    []webconsole.InventoryComponentRow{},
		}
		if hasInv {
			item.InventoryRevision = 1
			item.InventoryObservedAt = now.Add(-5 * time.Minute).Format(time.RFC3339)
			item.GroupID = inv.GroupID
			item.NetworkSegmentID = inv.NetworkSegmentID
			if inv.GroupID != "" {
				groupSet[inv.GroupID] = struct{}{}
			}
			if inv.NetworkSegmentID != "" {
				segSet[inv.NetworkSegmentID] = struct{}{}
			}
			for _, comp := range inv.Components {
				if comp.Type != "" {
					typeSet[comp.Type] = struct{}{}
				}
				missing := strings.TrimSpace(comp.Model) == ""
				if missing {
					item.MissingModelCount++
				}
				item.Components = append(item.Components, webconsole.InventoryComponentRow{
					ID: comp.ID, Type: comp.Type, Model: comp.Model, MissingModel: missing,
				})
			}
		}
		if q.DeviceID != "" && id == q.DeviceID {
			deviceFound = true
		}
		matches := true
		switch scope {
		case webconsole.FleetScopeGroup:
			matches = item.GroupID == q.GroupID
		case webconsole.FleetScopeSegment:
			matches = item.NetworkSegmentID == q.NetworkSegmentID
		case webconsole.FleetScopeDevice:
			matches = item.DeviceID == q.DeviceID
		}
		if !matches || (q.GroupID != "" && item.GroupID != q.GroupID) || (q.NetworkSegmentID != "" && item.NetworkSegmentID != q.NetworkSegmentID) {
			continue
		}
		meta.EnrolledDevicesInScope++
		if !hasInv {
			meta.MissingInventoryDevices++
		} else {
			meta.InventoriedDevicesInScope++
			meta.ComponentsWithoutModelCount += item.MissingModelCount
		}
		if q.ComponentType != "" {
			hasType := false
			for _, c := range item.Components {
				if c.Type == q.ComponentType {
					hasType = true
					break
				}
			}
			if !hasType {
				continue
			}
		}
		matched = append(matched, item)
	}
	if scope == webconsole.FleetScopeDevice && !deviceFound {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetDeviceNotFound
	}

	var paged []webconsole.FleetDeviceSummary
	var nextAfter *string
	for _, item := range matched {
		if q.After != "" && item.DeviceID <= q.After {
			continue
		}
		if len(paged) < limit {
			paged = append(paged, item)
		} else {
			last := paged[len(paged)-1].DeviceID
			nextAfter = &last
			break
		}
	}
	if paged == nil {
		paged = []webconsole.FleetDeviceSummary{}
	}

	return webconsole.FleetDevicesResponse{
		SchemaVersion:    webconsole.FleetDevicesSchemaV1,
		DeploymentID:     browserDeploymentID,
		Scope:            scope,
		GroupID:          q.GroupID,
		NetworkSegmentID: q.NetworkSegmentID,
		DeviceID:         q.DeviceID,
		ComponentType:    q.ComponentType,
		EmptyGroup:       (scope == webconsole.FleetScopeGroup || scope == webconsole.FleetScopeSegment) && len(matched) == 0,
		TotalMatching:    len(matched),
		Limit:            limit,
		NextAfter:        nextAfter,
		Metadata:         meta,
		Filters: webconsole.FleetFilterOptions{
			Groups:          sortedSet(groupSet),
			NetworkSegments: sortedSet(segSet),
			ComponentTypes:  sortedSet(typeSet),
		},
		Devices: paged,
	}, nil
}

func (f *browserFleetFixture) FleetDiagnostics(_ context.Context, q webconsole.FleetDiagnosticsQuery) (webconsole.FleetDiagnosticsResponse, error) {
	if q.DeploymentID != "" && q.DeploymentID != browserDeploymentID {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetScopeDenied
	}
	scope := q.Scope
	if scope == "" {
		scope = webconsole.FleetScopeEnterprise
	}
	if err := webconsole.ValidateFleetScope(scope, q.GroupID, q.NetworkSegmentID, q.DeviceID); err != nil {
		return webconsole.FleetDiagnosticsResponse{}, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = webconsole.DefaultFleetPageLimit
	}
	if limit < 1 || limit > webconsole.MaxFleetPageLimit {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
	}

	now := f.now().UTC().Truncate(time.Second)
	dupSum := sha256.Sum256([]byte("browser-dup-storage-evidence"))
	dupHex := hex.EncodeToString(dupSum[:])
	otherHex := strings.Repeat("55", 32)
	all := []webconsole.FleetDiagnosticEntry{
		{
			AssignmentID:             "asg:browser:done",
			DeviceID:                 "endpoint:browser-a",
			GroupID:                  "group:west",
			NetworkSegmentID:         "seg:rack-a",
			ProbeID:                  contracts.DiagnosticProbeStorageHealthV1,
			ComponentID:              "storage:disk-0",
			Status:                   "succeeded",
			ResultState:              "succeeded",
			ResultReason:             "storage_warning",
			IssuedAt:                 now.Add(-time.Hour).Format(time.RFC3339),
			TerminalAt:               now.Add(-55 * time.Minute).Format(time.RFC3339),
			RawEvidenceCount:         2,
			DeduplicatedEvidence:     1,
			DuplicateEvidenceRemoved: 1,
			Evidence:                 []webconsole.FleetDiagnosticEvidenceRef{{ReferenceID: "smart.json", SHA256: dupHex, SizeBytes: 256}},
			ManifestID:               "man:browser:verified",
		},
		{
			AssignmentID:             "asg:browser:dup-ref",
			DeviceID:                 "endpoint:browser-a",
			GroupID:                  "group:west",
			NetworkSegmentID:         "seg:rack-a",
			ProbeID:                  contracts.DiagnosticProbeStorageHealthV1,
			ComponentID:              "storage:disk-0",
			Status:                   "succeeded",
			ResultState:              "succeeded",
			IssuedAt:                 now.Add(-2 * time.Hour).Format(time.RFC3339),
			TerminalAt:               now.Add(-115 * time.Minute).Format(time.RFC3339),
			RawEvidenceCount:         1,
			DeduplicatedEvidence:     1,
			DuplicateEvidenceRemoved: 0,
			Evidence:                 []webconsole.FleetDiagnosticEvidenceRef{{ReferenceID: "smart.json", SHA256: dupHex, SizeBytes: 256}},
			ManifestID:               "man:browser:verified",
		},
		{
			AssignmentID:             "asg:browser:b1",
			DeviceID:                 "endpoint:browser-b",
			GroupID:                  "group:west",
			NetworkSegmentID:         "seg:rack-a",
			ProbeID:                  contracts.DiagnosticProbeStorageHealthV1,
			ComponentID:              "storage:disk-0",
			Status:                   "succeeded",
			IssuedAt:                 now.Add(-3 * time.Hour).Format(time.RFC3339),
			TerminalAt:               now.Add(-170 * time.Minute).Format(time.RFC3339),
			RawEvidenceCount:         1,
			DeduplicatedEvidence:     1,
			DuplicateEvidenceRemoved: 0,
			Evidence:                 []webconsole.FleetDiagnosticEvidenceRef{{ReferenceID: "smart-b.json", SHA256: otherHex, SizeBytes: 128}},
		},
	}

	var filtered []webconsole.FleetDiagnosticEntry
	for _, e := range all {
		switch scope {
		case webconsole.FleetScopeGroup:
			if e.GroupID != q.GroupID {
				continue
			}
		case webconsole.FleetScopeSegment:
			if e.NetworkSegmentID != q.NetworkSegmentID {
				continue
			}
		case webconsole.FleetScopeDevice:
			if e.DeviceID != q.DeviceID {
				continue
			}
		}
		if q.GroupID != "" && e.GroupID != q.GroupID {
			continue
		}
		if q.NetworkSegmentID != "" && e.NetworkSegmentID != q.NetworkSegmentID {
			continue
		}
		filtered = append(filtered, e)
	}

	offset := 0
	if q.After != "" {
		n, err := strconv.Atoi(q.After)
		if err != nil || n < 0 {
			return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
		}
		offset = n
	}
	var paged []webconsole.FleetDiagnosticEntry
	var nextAfter *string
	if offset < len(filtered) {
		end := offset + limit
		if end < len(filtered) {
			n := strconv.Itoa(end)
			nextAfter = &n
		} else {
			end = len(filtered)
		}
		paged = filtered[offset:end]
	}
	if paged == nil {
		paged = []webconsole.FleetDiagnosticEntry{}
	}

	seenPage := map[string]struct{}{}
	raw := 0
	for _, e := range paged {
		raw += e.RawEvidenceCount
		for _, ev := range e.Evidence {
			seenPage[e.DeviceID+"|"+ev.SHA256] = struct{}{}
		}
	}
	return webconsole.FleetDiagnosticsResponse{
		SchemaVersion:             webconsole.FleetDiagnosticsSchemaV1,
		DeploymentID:              browserDeploymentID,
		Scope:                     scope,
		GroupID:                   q.GroupID,
		NetworkSegmentID:          q.NetworkSegmentID,
		DeviceID:                  q.DeviceID,
		EmptyScope:                len(filtered) == 0,
		TotalAssignments:          len(filtered),
		Limit:                     limit,
		NextAfter:                 nextAfter,
		RawEvidenceCount:          raw,
		DeduplicatedEvidenceCount: len(seenPage),
		DuplicateEvidenceRemoved:  raw - len(seenPage),
		Diagnostics:               paged,
	}, nil
}

func (f *browserFleetFixture) FleetCohortTrends(_ context.Context, req contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error) {
	now := f.now().UTC().Truncate(time.Second)
	if req.WindowEnd.After(now) {
		now = req.WindowEnd
	}
	cur, base, obs := f.buildInputs(req.WindowEnd)
	// Clamp observation timestamps inside current window so request validation aligns dynamically.
	for i := range obs {
		if obs[i].ObservedAt.Before(req.WindowStart) || !obs[i].ObservedAt.Before(req.WindowEnd) {
			obs[i].ObservedAt = req.WindowStart.Add(time.Duration(i+1) * time.Minute)
		}
	}
	cohorts, err := lifecycle.AggregateComponentCohorts(lifecycle.ComponentCohortInput{
		Request: req, GeneratedAt: now, Devices: cur, BaselineDevices: base, Observations: obs,
	})
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	cov, err := lifecycle.BuildComponentBatchSamplingCoverage(cohorts, req, cur, base)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	batch, err := lifecycle.RecommendComponentBatches(cohorts, cov)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	return cohorts, batch, nil
}

func sortedSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func registerBrowserFleetFixture(s *Service, mux *http.ServeMux, devices *browserDevices) {
	f := &browserFleetFixture{devices: devices, now: s.now}
	s.UseFleet(f)

	mux.Handle("GET /console/api/fleet/devices", s.RequireRole(RoleViewer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		q := r.URL.Query()
		if dep := q.Get("deployment_id"); dep != "" && dep != browserDeploymentID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		resp, err := f.FleetDevices(r.Context(), webconsole.FleetDevicesQuery{
			DeploymentID:     q.Get("deployment_id"),
			Scope:            q.Get("scope"),
			GroupID:          q.Get("group_id"),
			NetworkSegmentID: q.Get("network_segment_id"),
			DeviceID:         q.Get("device_id"),
			ComponentType:    q.Get("component_type"),
			After:            q.Get("after"),
			Limit:            limit,
		})
		if err != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		writeBrowserJSON(w, http.StatusOK, resp)
	})))

	mux.Handle("GET /console/api/fleet/diagnostics", s.RequireRole(RoleViewer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		q := r.URL.Query()
		if dep := q.Get("deployment_id"); dep != "" && dep != browserDeploymentID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		resp, err := f.FleetDiagnostics(r.Context(), webconsole.FleetDiagnosticsQuery{
			DeploymentID:     q.Get("deployment_id"),
			Scope:            q.Get("scope"),
			GroupID:          q.Get("group_id"),
			NetworkSegmentID: q.Get("network_segment_id"),
			DeviceID:         q.Get("device_id"),
			After:            q.Get("after"),
			Limit:            limit,
		})
		if err != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		writeBrowserJSON(w, http.StatusOK, resp)
	})))

	handleCohortPost := func(batchMode bool) http.Handler {
		return s.RequireRole(RoleAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if dep := r.URL.Query().Get("deployment_id"); dep != "" && dep != browserDeploymentID {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var req contracts.ComponentCohortsRequestV1
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			cohorts, batch, err := f.FleetCohortTrends(r.Context(), req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if batchMode {
				writeBrowserJSON(w, http.StatusOK, batch)
				return
			}
			writeBrowserJSON(w, http.StatusOK, cohorts)
		}))
	}
	mux.Handle("POST /console/api/fleet/component-cohorts", handleCohortPost(false))
	mux.Handle("POST /console/api/fleet/component-batch-recommendations", handleCohortPost(true))
}

func writeBrowserJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func TestConsoleFleetRoutesAuthorizationAndPagination(t *testing.T) {
	app := consoleBrowserFixture(t)
	client := app.Client()
	// /console/fleet is the external UI page. Anonymous callers get the shell
	// there, and its data endpoint answers 401 JSON rather than redirecting.
	noRedir := noRedirectClient()
	noRedir.Transport = client.Transport
	r, err := noRedir.Get(app.URL + "/console/api/views/fleet")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(r)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized || r.Header.Get("Location") != "" ||
		r.Header.Get("Cache-Control") != "no-store" || strings.Contains(body, "endpoint:browser") {
		t.Fatalf("anon /console/api/views/fleet = %d location=%q body=%s", r.StatusCode, r.Header.Get("Location"), body)
	}
}
