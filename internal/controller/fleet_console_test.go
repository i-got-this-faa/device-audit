package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

func TestFleetConsoleHierarchyPaginationMetadataDeduplicationAndAuth(t *testing.T) {
	const devWestA, devWestB, devEastNoModel, devNoInv = "device:fleet-a", "device:fleet-b", "device:fleet-c", "device:fleet-d"
	b := newForecastDiagnosticBed(t, devWestA, devWestB, devEastNoModel, devNoInv)
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x62}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:fleet-test"}

	factorBytes, err := os.ReadFile("../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	factors, err := lifecycle.LoadFactorSet(factorBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Durable inventories:
	// - devWestA & devWestB share group:west, seg:rack-a, storage/PM9A3
	// - devEastNoModel is in group:east, missing network_segment_id and component model
	// - devNoInv has no inventory revision recorded at all
	for _, item := range []struct {
		id, group, segment, model string
	}{
		{devWestA, "group:west", "seg:rack-a", "PM9A3"},
		{devWestB, "group:west", "seg:rack-a", "PM9A3"},
		{devEastNoModel, "group:east", "", ""},
	} {
		if _, err := b.repo.UpdateInventory(ctx, contracts.InventoryUpdateV1{
			SchemaVersion:    contracts.InventoryUpdateV1Version,
			DeviceID:         item.id,
			ExpectedRevision: 0,
			ObservedAt:       b.clock.Now().UTC(),
			SourceReference:  "inv-fleet:" + item.id,
			Inventory: contracts.InventoryV2{
				GroupID:          item.group,
				NetworkSegmentID: item.segment,
				Components:       []contracts.ComponentV2{{ID: "storage:disk-0", Type: "storage", Model: item.model}},
			},
		}, actor.Issuer, actor.Subject); err != nil {
			t.Fatalf("inventory %s: %v", item.id, err)
		}
	}

	// Only devWestA has a name; diagnostics and per-device pages must carry it.
	if _, err := b.repo.RenameDevice(ctx, devWestA, "west-a", actor.Issuer, actor.Subject); err != nil {
		t.Fatal(err)
	}

	// Trigger/record diagnostic assignments including duplicate evidence artifacts
	// on devWestA & devWestB, and link one diagnostic evidence record into an audit manifest.
	comp := "storage:disk-0"
	dupPayload := []byte(`{"schema_version":"device-audit.probe-evidence.v1","fault":"smart_warning"}`)
	dupSum := sha256.Sum256(dupPayload)
	dupHex := hex.EncodeToString(dupSum[:])
	_ = dupHex

	asgA1, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID: "asg:fleet-a1", DeviceID: devWestA, ProbeID: contracts.DiagnosticProbeStorageHealthV1,
		Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:    contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096}, ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, devWestA, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Executor returns two identical-hash evidence references on one result to test dedup.
	dupRunner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) { return dupPayload, nil })
	resA1, err := workflows.ExecuteAssignedToResult(ctx, dupRunner, asgA1.SignedAssignment, diagKey.Public().(ed25519.PublicKey),
		b.devices[devWestA].signing, b.repo.deploymentID, devWestA, "boot:fleet-1", "ref:dup", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	// Submit a second diagnostic for devWestA with the same evidence SHA-256 so page-level dedup triggers too.
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, resA1); err != nil {
		t.Fatal(err)
	}

	b.clock.Advance(2 * time.Minute)
	asgA2, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID: "asg:fleet-a2", DeviceID: devWestA, ProbeID: contracts.DiagnosticProbeStorageHealthV1,
		Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:    contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096}, ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.PollDiagnosticAssignments(ctx, devWestA, time.Minute); err != nil {
		t.Fatal(err)
	}
	resA2, err := workflows.ExecuteAssignedToResult(ctx, dupRunner, asgA2.SignedAssignment, diagKey.Public().(ed25519.PublicKey),
		b.devices[devWestA].signing, b.repo.deploymentID, devWestA, "boot:fleet-1", "ref:dup", 31, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, resA2); err != nil {
		t.Fatal(err)
	}

	// Store diagnostic audit evidence and create an audit manifest linking it.
	if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{
		SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:fleet:a1",
		Kind: contracts.AuditEvidenceDiagnostic, DeviceID: devWestA, AssignmentID: asgA1.AssignmentID,
		RetentionExpiresAt: b.clock.Now().Add(30 * 24 * time.Hour),
	}, actor); err != nil {
		t.Fatal(err)
	}
	man, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{
		SchemaVersion: contracts.AuditManifestRequestV1Version, ManifestID: "man:fleet:a1",
		PolicyVersion: contracts.AuditManifestPolicyV1,
		ExpiresAt:     b.clock.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second),
		EvidenceIDs:   []string{"ev:fleet:a1"},
	}, auditKey, actor)
	if err != nil {
		t.Fatal(err)
	}

	b.clock.Advance(2 * time.Minute)
	asgB1, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID: "asg:fleet-b1", DeviceID: devWestB, ProbeID: contracts.DiagnosticProbeStorageHealthV1,
		Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &comp},
		Budget:    contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096}, ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	_ = asgB1

	deviceStateSvc, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	b.admin.UseDevices(b.repo.ConsoleDevices())
	b.admin.UseFleet(b.repo.ConsoleFleet())
	b.admin.UseLifecycle(b.repo.ConsoleLifecycle(auditKey.Public().(ed25519.PublicKey), factors))

	handler := NewAPI(Config{
		MaxDevices:  10,
		Auth:        b.admin,
		DeviceState: deviceStateSvc,
	}).Handler()

	viewerCookie, viewerCSRF := b.addSession(t, "viewer:fleet", auth.RoleViewer, 0)
	adminCookie, adminCSRF := b.addSession(t, "admin:fleet", auth.RoleAdmin, 0)

	doReq := func(method, target, cookie, csrf, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
			r.Header.Set("Origin", "https://console.example.test")
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 1. Access control & deployment scoping checks.
	if w := doReq("GET", "/console/api/fleet/devices", "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anon fleet/devices = %d, want 401", w.Code)
	}
	if w := doReq("GET", "/console/api/fleet/diagnostics", "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anon fleet/diagnostics = %d, want 401", w.Code)
	}
	if w := doReq("GET", "/console/api/views/fleet", "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anon /console/api/views/fleet = %d, want 401", w.Code)
	}
	if w := doReq("GET", "/console/api/fleet/devices?deployment_id=deployment:wrong", viewerCookie, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("wrong deployment fleet/devices = %d, want 403", w.Code)
	}
	if w := doReq("GET", "/console/api/fleet/diagnostics?deployment_id=deployment:wrong", viewerCookie, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("wrong deployment fleet/diagnostics = %d, want 403", w.Code)
	}
	if w := doReq("GET", "/console/api/views/fleet?deployment_id=deployment:wrong", viewerCookie, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("wrong deployment /console/api/views/fleet = %d, want 403", w.Code)
	}
	if w := doReq("GET", "/console/api/fleet/devices?scope=device&device_id=device:missing", viewerCookie, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing device fleet/devices = %d, want 404", w.Code)
	}

	cohortReq, _ := json.Marshal(contracts.ComponentCohortsRequestV1{
		Schema:      contracts.ComponentCohortsRequestSchemaV1,
		WindowStart: b.clock.Now().AddDate(0, 0, -7),
		WindowEnd:   b.clock.Now(),
		GroupBy:     contracts.ComponentCohortGroupByComponent,
	})
	if w := doReq("POST", "/console/api/fleet/component-cohorts", viewerCookie, viewerCSRF, string(cohortReq)); w.Code != http.StatusForbidden {
		t.Fatalf("viewer component-cohorts = %d, want 403", w.Code)
	}

	// 2. Bounded keyset pagination on GET /console/api/fleet/devices.
	w1 := doReq("GET", "/console/api/fleet/devices?limit=2", viewerCookie, "", "")
	if w1.Code != http.StatusOK || w1.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("devices page 1 = %d Cache-Control=%q body=%s", w1.Code, w1.Header().Get("Cache-Control"), w1.Body.String())
	}
	var p1 webconsole.FleetDevicesResponse
	if err := json.Unmarshal(w1.Body.Bytes(), &p1); err != nil {
		t.Fatal(err)
	}
	if p1.TotalMatching != 4 || len(p1.Devices) != 2 || p1.NextAfter == nil ||
		p1.Metadata.MissingInventoryDevices != 1 ||
		p1.Metadata.MissingNetworkSegmentDevices != 1 ||
		p1.Metadata.ComponentsWithoutModelCount != 1 {
		t.Fatalf("unexpected fleet devices page 1: %+v", p1)
	}
	w2 := doReq("GET", "/console/api/fleet/devices?limit=2&after="+url.QueryEscape(*p1.NextAfter), viewerCookie, "", "")
	if w2.Code != http.StatusOK {
		t.Fatalf("devices page 2 = %d", w2.Code)
	}
	var p2 webconsole.FleetDevicesResponse
	if err := json.Unmarshal(w2.Body.Bytes(), &p2); err != nil {
		t.Fatal(err)
	}
	if len(p2.Devices) != 2 || p2.NextAfter != nil {
		t.Fatalf("unexpected fleet devices page 2: %+v", p2)
	}
	pageIDs := func(r webconsole.FleetDevicesResponse) []string {
		ids := make([]string, 0, len(r.Devices))
		for _, d := range r.Devices {
			ids = append(ids, d.DeviceID)
		}
		return ids
	}
	if got, want := pageIDs(p1), []string{devWestA, devWestB}; !reflect.DeepEqual(got, want) {
		t.Fatalf("devices page 1 ids = %v, want %v", got, want)
	}
	if got, want := pageIDs(p2), []string{devEastNoModel, devNoInv}; !reflect.DeepEqual(got, want) {
		t.Fatalf("devices page 2 ids = %v, want %v", got, want)
	}

	// 3. Empty group scope & network segment scope filtering.
	wEmpty := doReq("GET", "/console/api/fleet/devices?scope=group&group_id=group:empty", viewerCookie, "", "")
	var emptyResp webconsole.FleetDevicesResponse
	if wEmpty.Code != http.StatusOK || json.Unmarshal(wEmpty.Body.Bytes(), &emptyResp) != nil || !emptyResp.EmptyGroup || len(emptyResp.Devices) != 0 {
		t.Fatalf("empty group response = %d %+v", wEmpty.Code, emptyResp)
	}
	wSeg := doReq("GET", "/console/api/fleet/devices?scope=network_segment&network_segment_id=seg:rack-a", viewerCookie, "", "")
	var segResp webconsole.FleetDevicesResponse
	if wSeg.Code != http.StatusOK || json.Unmarshal(wSeg.Body.Bytes(), &segResp) != nil || segResp.TotalMatching != 2 {
		t.Fatalf("segment response = %d %+v", wSeg.Code, segResp)
	}

	// 4. Bounded pagination + evidence deduplication on GET /console/api/fleet/diagnostics.
	wDiag := doReq("GET", "/console/api/fleet/diagnostics?scope=group&group_id=group:west&limit=3", viewerCookie, "", "")
	if wDiag.Code != http.StatusOK {
		t.Fatalf("fleet diagnostics = %d: %s", wDiag.Code, wDiag.Body.String())
	}
	var dResp webconsole.FleetDiagnosticsResponse
	if err := json.Unmarshal(wDiag.Body.Bytes(), &dResp); err != nil {
		t.Fatal(err)
	}
	if dResp.TotalAssignments != 3 || dResp.RawEvidenceCount != 2 || dResp.DeduplicatedEvidenceCount != 1 || dResp.DuplicateEvidenceRemoved != 1 {
		t.Fatalf("unexpected diagnostic dedup response: %+v", dResp)
	}
	foundManifest := false
	for _, entry := range dResp.Diagnostics {
		if entry.ManifestID == man.ManifestID {
			foundManifest = true
		}
	}
	if !foundManifest {
		t.Fatalf("expected linked manifest %s in diagnostics %+v", man.ManifestID, dResp.Diagnostics)
	}
	for _, entry := range dResp.Diagnostics {
		if want := map[string]string{devWestA: "west-a"}[entry.DeviceID]; entry.DeviceName != want {
			t.Fatalf("diagnostic %s device name = %q, want %q", entry.AssignmentID, entry.DeviceName, want)
		}
	}
	for device, want := range map[string]string{devWestA: `"DeviceName":"west-a"`, devWestB: ""} {
		w := doReq("GET", "/console/api/views/devices/"+url.PathEscape(device)+"/history", viewerCookie, "", "")
		if w.Code != http.StatusOK || (want != "" && !strings.Contains(w.Body.String(), want)) || (want == "" && strings.Contains(w.Body.String(), `"DeviceName"`)) {
			t.Fatalf("history page for %s = %d, want %s:\n%s", device, w.Code, want, w.Body.String())
		}
	}

	// 5. The fleet view JSON as viewer vs admin & /console/api/views/devices/{id}
	// durable inventory.
	wViewer := doReq("GET", "/console/api/views/fleet?scope=group&group_id=group:west&limit=2", viewerCookie, "", "")
	viewerBody := wViewer.Body.String()
	if wViewer.Code != http.StatusOK || !strings.Contains(viewerBody, `"CanAdmin":false`) ||
		!strings.Contains(viewerBody, "Administrator authentication is required") || !strings.Contains(viewerBody, `"NextDiagnosticsURL":"`) {
		t.Fatalf("viewer fleet view missing the denied cohorts notice or next diagnostics pagination:\n%s", viewerBody)
	}
	wAdmin := doReq("GET", "/console/api/views/fleet?scope=group&group_id=group:west&limit=3", adminCookie, adminCSRF, "")
	adminBody := wAdmin.Body.String()
	if wAdmin.Code != http.StatusOK || !strings.Contains(adminBody, `"CanAdmin":true`) || !strings.Contains(adminBody, man.ManifestID) {
		t.Fatalf("admin fleet view missing manifest link:\n%s", adminBody)
	}
	if !strings.Contains(adminBody, `"Cohorts":[`) || !strings.Contains(adminBody, `"ComponentModel":"PM9A3"`) {
		t.Fatalf("admin fleet view has no expected cohort row:\n%s", adminBody)
	}
	wDevice := doReq("GET", "/console/api/views/devices/"+devEastNoModel, viewerCookie, "", "")
	deviceBody := wDevice.Body.String()
	if wDevice.Code != http.StatusOK || !strings.Contains(deviceBody, "group:east") {
		t.Fatalf("device detail view missing inventory hierarchy:\n%s", deviceBody)
	}
	var page struct {
		Inventory struct {
			Detail *webconsole.InventoryRow
		}
	}
	if err := json.Unmarshal(wDevice.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	detail := page.Inventory.Detail
	if detail == nil || len(detail.Components) == 0 || strings.TrimSpace(detail.Components[0].Model) != "" {
		t.Fatalf("device detail view lost the missing-model component: %s", deviceBody)
	}
}
