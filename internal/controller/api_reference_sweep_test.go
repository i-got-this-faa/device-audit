package controller

// DOC07 #146: the execution sweep behind the `executed` cells of
// docs/operations/api-reference.md. Every route row that says
// `executed: <statuses>` must have answered exactly those statuses in this run,
// and no `listed` row may have been run, so a cell cannot claim more or less
// than the test did.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

type apiSweepCase struct {
	route  string // the documented pattern the request exercises
	as     string // anon, viewer, stale, admin (fresh) or bearer
	method string
	target string
	body   string
	ctype  string
	accept string
	want   int
}

type apiSweepFixture struct {
	t        *testing.T
	handler  http.Handler
	mesh     *http.Server
	peer     string
	sessions map[string][2]string // role name -> session, csrf
	subs     map[string]string    // path placeholder -> concrete value
	dep      string
	window   string
}

const apiSweepOrigin = "https://console.example.test"

func newAPISweepFixture(t *testing.T) *apiSweepFixture {
	const devA, devB = "device:sec-a", "device:sec-b"
	b := newForecastDiagnosticBed(t, devA, devB)
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:matrix"}
	factorBytes := mustReadFile(t, "../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	factors, err := lifecycle.LoadFactorSet(factorBytes)
	if err != nil {
		t.Fatal(err)
	}
	for i, dev := range []string{devA, devB} {
		inv := contracts.InventoryUpdateV1{
			SchemaVersion: contracts.InventoryUpdateV1Version, DeviceID: dev, ObservedAt: b.clock.Now().UTC(), SourceReference: "inv-sweep:" + dev,
			Inventory: contracts.InventoryV2{GroupID: "group:" + string(rune('a'+i)), NetworkSegmentID: "segment:" + string(rune('a'+i)),
				Components: []contracts.ComponentV2{{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"}}},
		}
		if _, err := b.repo.UpdateInventory(ctx, inv, actor.Issuer, actor.Subject); err != nil {
			t.Fatal(err)
		}
	}
	asOf := b.startDay.AddDate(0, 0, 27).Add(20 * time.Minute)
	b.clock.Advance(asOf.Sub(b.clock.Now()))
	predA, err := b.repo.evaluateAndRecordDeviceHealth(ctx, b.cfg, devA, asOf, makeSMARTMapReader(forecastDegradedSMART))
	if err != nil {
		t.Fatal(err)
	}
	comp := "storage:disk-0"
	asgA, _, err := b.repo.CreateDiagnosticAssignment(ctx, workflows.AssignmentRequest{
		AssignmentID: "asg:sweep-a", DeviceID: devA, ProbeID: contracts.DiagnosticProbeStorageHealthV1,
		Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &comp}, Budget: contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 4096}, ExpiresInSeconds: 600,
	}, diagKey, workflows.Actor(actor))
	if err != nil {
		t.Fatal(err)
	}
	retention := b.clock.Now().Add(60 * 24 * time.Hour)
	for _, req := range []contracts.AuditEvidenceStoreRequestV1{
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:sweep:a-tel", Kind: contracts.AuditEvidenceTelemetry, DeviceID: devA, Sequence: 29, RetentionExpiresAt: retention},
		{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:sweep:a-pred", Kind: contracts.AuditEvidencePrediction, DeviceID: devA, PredictionID: predA.ID, RetentionExpiresAt: retention},
	} {
		if _, _, err := b.repo.StoreAuditEvidence(ctx, req, actor); err != nil {
			t.Fatal(err)
		}
	}
	man, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{
		SchemaVersion: contracts.AuditManifestRequestV1Version, ManifestID: "man:sweep:a1", PolicyVersion: contracts.AuditManifestPolicyV1,
		ExpiresAt: retention.UTC().Truncate(time.Second), EvidenceIDs: []string{"ev:sweep:a-tel", "ev:sweep:a-pred"},
	}, auditKey, actor)
	if err != nil {
		t.Fatal(err)
	}

	enrollmentSvc, err := NewEnrollmentService(b.repo, b.admin)
	must(t, err)
	inventorySvc, err := NewInventoryService(b.repo, b.admin)
	must(t, err)
	deviceStateSvc, err := NewDeviceStateService(b.repo, b.admin)
	must(t, err)
	deviceStateSvc.UseSustainabilityFactors(factors)
	revocationSvc, err := NewRevocationService(b.repo, b.admin)
	must(t, err)
	modelSvc, err := NewModelRegistryService(b.repo, b.admin, b.publisher.Public().(ed25519.PublicKey))
	must(t, err)
	diagSvc, err := NewDiagnosticService(b.repo, b.admin, diagKey)
	must(t, err)
	manifestSvc, err := NewAuditManifestService(b.repo, b.admin, auditKey)
	must(t, err)
	deployment := anchorTestDeployment()
	repoAnchorStore, err := NewAuditAnchorStore(b.repo, deployment.Domain)
	must(t, err)
	anchorer, err := audit.NewDurableAnchorer(deployment, repoAnchorStore, &anchorTestChain{maxFee: 900}, &anchorTestSigner{}, audit.WithAnchorClock(b.clock.Now))
	must(t, err)
	anchorSvc, err := NewAuditAnchorService(b.repo, repoAnchorStore, anchorer, b.admin)
	must(t, err)
	anchorSvc.UseAuditKey(auditKey.Public().(ed25519.PublicKey))
	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	must(t, err)
	alertSvc, err := NewAlertService(b.repo, b.admin, alertsTestToken)
	must(t, err)
	b.admin.UseDiagnostics(diagSvc.Console())
	b.admin.UseLifecycle(b.repo.ConsoleLifecycle(auditKey.Public().(ed25519.PublicKey), factors))

	// The sweep exercises controller data routes only. The console document
	// routes (the UI shell, /signed-out, /_next) belong to the external Next
	// process, so they stay out of this fixture and are reviewed as `listed`.
	handler := NewAPI(Config{MaxDevices: 10, Auth: b.admin, Enrollment: enrollmentSvc, Inventory: inventorySvc, DeviceState: deviceStateSvc,
		Revocation: revocationSvc, ModelRegistry: modelSvc, Diagnostics: diagSvc, AuditManifests: manifestSvc, AuditAnchors: anchorSvc, Ops: ops, Alerts: alertSvc}).Handler()

	f := &apiSweepFixture{t: t, handler: handler, sessions: map[string][2]string{}, dep: "deployment_id=" + url.QueryEscape(b.repo.deploymentID)}
	for name, spec := range map[string]struct {
		subject string
		role    auth.Role
		age     time.Duration
	}{"viewer": {"viewer:sweep", auth.RoleViewer, 0}, "stale": {"admin:sweep-stale", auth.RoleAdmin, 6 * time.Minute}, "admin": {"admin:sweep-fresh", auth.RoleAdmin, 0}} {
		session, csrf := b.addSession(t, spec.subject, spec.role, spec.age)
		f.sessions[name] = [2]string{session, csrf}
	}
	f.window = "from=" + url.QueryEscape(b.startDay.AddDate(0, 0, -1).Format(time.RFC3339)) + "&to=" + url.QueryEscape(b.clock.Now().Add(time.Minute).Format(time.RFC3339))
	f.subs = map[string]string{"{id}": devA, "{device}": devA, "{assignment}": asgA.AssignmentID, "{round}": "round:sweep", "{manifest}": man.ManifestID,
		"{version}": b.manifest.ModelVersion, "{slot}": "candidate", "{sha256}": strings.Repeat("ab", 32)}

	f.peer = hex.EncodeToString(b.devices[devA].networkPublic[:])
	f.mesh = newMeshTestServer(t, MeshConfig{Node: &meshTestNode{peer: f.peer}, Repository: b.repo, ModelDownloads: b.repo, Now: b.clock.Now})
	return f
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *apiSweepFixture) concrete(path string) string {
	for placeholder, value := range f.subs {
		path = strings.ReplaceAll(path, placeholder, value)
	}
	return path
}

func (f *apiSweepFixture) do(c apiSweepCase) *httptest.ResponseRecorder {
	r := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
	r.TLS = &tls.ConnectionState{}
	if c.ctype != "" {
		r.Header.Set("Content-Type", c.ctype)
	}
	if c.accept != "" {
		r.Header.Set("Accept", c.accept)
	}
	switch c.as {
	case "viewer", "stale", "admin":
		s := f.sessions[c.as]
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: s[0]})
		if c.method != http.MethodGet {
			r.Header.Set("X-CSRF-Token", s[1])
			r.Header.Set("Origin", apiSweepOrigin)
		}
	case "bearer":
		r.Header.Set("Authorization", "Bearer "+opsTestToken)
	case "notifications":
		r.Header.Set("Authorization", "Bearer "+alertsTestToken)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// meshDo serves one request on the mesh mux as the given tunnel peer.
func (f *apiSweepFixture) meshDo(method, target, peer, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
	w := httptest.NewRecorder()
	f.mesh.Handler.ServeHTTP(w, r)
	return w
}

func runAPISweep(t *testing.T, ref apiReference, obs apiObserved) {
	f := newAPISweepFixture(t)
	run := func(c apiSweepCase) {
		w := f.do(c)
		obs.add(c.route, w.Code)
		if c.want != 0 && w.Code != c.want {
			t.Errorf("%s as %s: %s %s = %d, want %d: %.200s", c.route, c.as, c.method, c.target, w.Code, c.want, w.Body.String())
		}
	}

	// 1. Authorization of every route that takes a session, read from the table:
	// anonymous callers are refused, a viewer is refused an administrator route,
	// and a stale administrator session is refused a fresh-administrator route.
	for route, row := range ref.routes {
		cells := strings.Split(row, "|")
		method, path := strings.Fields(route)[0], f.concrete(strings.Fields(route)[1])
		listener, authCell := strings.TrimSpace(cells[3]), strings.TrimSpace(cells[4])
		// A `listed` row is reviewed outside the sweep, so the sweep must not
		// run it: the console shell proxies to the Next process and the test
		// fixture has no UI origin to serve it.
		if strings.HasPrefix(strings.TrimSpace(cells[7]), "listed") {
			continue
		}
		if listener != "console" || strings.HasPrefix(path, "/v1/") && !strings.HasPrefix(path, "/v1/enrollment") {
			continue
		}
		target := path
		if strings.HasPrefix(path, "/console/api/") && method == "GET" {
			target += "?" + f.dep
		}
		body, ctype := "{}", "application/json"
		if strings.HasPrefix(path, "/console/devices/") || strings.HasPrefix(path, "/console/exports") {
			ctype = "application/x-www-form-urlencoded"
		}
		if method == "GET" {
			body = ""
		}
		switch {
		case strings.Contains(authCell, "session") || strings.Contains(authCell, "viewer") || strings.Contains(authCell, "admin"):
			anon := apiSweepCase{route: route, as: "anon", method: method, target: target, body: body, ctype: ctype}
			w := f.do(anon)
			obs.add(route, w.Code)
			if w.Code != http.StatusUnauthorized && w.Code != http.StatusFound {
				t.Errorf("%s: anonymous caller got %d", route, w.Code)
			}
			if strings.Contains(authCell, "admin") {
				run(apiSweepCase{route: route, as: "viewer", method: method, target: target, body: body, ctype: ctype, want: http.StatusForbidden})
			}
			if strings.Contains(authCell, "fresh admin") {
				run(apiSweepCase{route: route, as: "stale", method: method, target: target, body: body, ctype: ctype, want: http.StatusForbidden})
			}
		}
	}

	// 2. Behavior beyond authorization. Each case names the documented status
	// it expects; a surprise fails the test instead of being recorded.
	dev := f.subs["{id}"]
	asg, man, ver := f.subs["{assignment}"], f.subs["{manifest}"], f.subs["{version}"]
	dep, win := f.dep, f.window
	get := func(route, target, as string, want int) apiSweepCase {
		return apiSweepCase{route: route, as: as, method: "GET", target: target, want: want}
	}
	post := func(route, target, as, body string, want int) apiSweepCase {
		return apiSweepCase{route: route, as: as, method: "POST", target: target, body: body, ctype: "application/json", want: want}
	}
	cases := []apiSweepCase{
		get("GET /readyz", "/readyz", "anon", 200),
		get("GET /metrics", "/metrics", "anon", 401),
		get("GET /metrics", "/metrics", "bearer", 200),
		get("GET /v1/notifications", "/v1/notifications", "anon", 401),
		get("GET /v1/notifications", "/v1/notifications", "notifications", 200),
		get("GET /v1/notifications", "/v1/notifications?limit=0", "notifications", 400),
		get("GET /console/api/ops/health", "/console/api/ops/health", "admin", 200),
		get("GET /console/api/alerts", "/console/api/alerts", "viewer", 200),
		get("GET /console/api/alerts", "/console/api/alerts?state=bad", "viewer", 400),
		get("GET /console/api/alerts", "/console/api/alerts?kind=controller_ops", "viewer", 403),
		post("POST /console/api/alerts/{id}/acknowledge", "/console/api/alerts/bad/acknowledge", "admin", `{}`, 400),
		post("POST /console/api/alerts/{id}/acknowledge", "/console/api/alerts/999999/acknowledge", "admin", `{}`, 404),
		get("GET /console/api/devices/{id}/history", "/console/api/devices/"+dev+"/history?"+dep+"&"+win, "viewer", 200),
		get("GET /console/api/devices/{id}/history", "/console/api/devices/"+dev+"/history?"+dep+"&"+win+"&extra=1", "viewer", 400),
		get("GET /console/api/devices/{id}/history", "/console/api/devices/"+dev+"/history?deployment_id=deployment:other&"+win, "viewer", 403),
		get("GET /console/api/devices/{id}/predictions", "/console/api/devices/"+dev+"/predictions?"+dep+"&"+win, "viewer", 200),
		get("GET /console/api/devices/{id}/predictions/latest", "/console/api/devices/"+dev+"/predictions/latest?"+dep, "viewer", 200),
		get("GET /console/api/devices/{id}/predictions/latest", "/console/api/devices/device:unknown/predictions/latest?"+dep, "viewer", 404),
		get("GET /console/api/devices/{id}/forecast", "/console/api/devices/"+dev+"/forecast?"+dep, "viewer", 200),
		get("GET /console/api/devices/{id}/inventory", "/console/api/devices/"+dev+"/inventory?"+dep, "viewer", 200),
		get("GET /console/api/devices/{id}/inventory", "/console/api/devices/device:unknown/inventory?"+dep, "viewer", 404),
		get("GET /console/api/devices/{id}/lifecycle-history", "/console/api/devices/"+dev+"/lifecycle-history?"+dep, "viewer", 200),
		get("GET /console/api/devices/{id}/lifecycle-history", "/console/api/devices/device:unknown/lifecycle-history?"+dep, "viewer", 404),
		get("GET /console/api/devices/{id}/forecast-diagnostics", "/console/api/devices/"+dev+"/forecast-diagnostics?"+dep, "viewer", 200),
		get("GET /console/api/devices/{id}/diagnostics/assignments", "/console/api/devices/"+dev+"/diagnostics/assignments?"+dep, "viewer", 200),
		get("GET /console/api/fleet/devices", "/console/api/fleet/devices?"+dep, "viewer", 200),
		get("GET /console/api/fleet/diagnostics", "/console/api/fleet/diagnostics?"+dep, "viewer", 200),
		get("GET /console/api/diagnostics/assignments/{id}", "/console/api/diagnostics/assignments/"+asg+"?"+dep+"&device_id="+dev, "viewer", 200),
		get("GET /console/api/diagnostics/assignments/{id}", "/console/api/diagnostics/assignments/asg:unknown?"+dep+"&device_id="+dev, "viewer", 404),
		get("GET /console/api/models/{version}", "/console/api/models/"+ver+"?"+dep, "viewer", 200),
		get("GET /console/api/models/{version}", "/console/api/models/unknown.v1?"+dep, "viewer", 404),
		get("GET /console/api/models/{version}/artifact", "/console/api/models/"+ver+"/artifact?"+dep, "admin", 200),
		get("GET /console/api/models/{version}/evaluation", "/console/api/models/"+ver+"/evaluation?"+dep, "viewer", 200),
		get("GET /console/api/models/{version}/promotion", "/console/api/models/"+ver+"/promotion?"+dep, "viewer", 200),
		get("GET /console/api/models/{version}/forecast-source", "/console/api/models/"+ver+"/forecast-source?"+dep, "viewer", 200),
		get("GET /console/api/model-references", "/console/api/model-references?"+dep, "viewer", 200),
		get("GET /console/api/audit-evidence/{id}", "/console/api/audit-evidence/ev:sweep:a-tel?"+dep, "viewer", 200),
		get("GET /console/api/audit-evidence/{id}", "/console/api/audit-evidence/ev:unknown?"+dep, "viewer", 404),
		get("GET /console/api/audit-evidence/{id}/content", "/console/api/audit-evidence/ev:sweep:a-tel/content?"+dep, "admin", 200),
		get("GET /console/api/audit-evidence/{id}/tombstone", "/console/api/audit-evidence/ev:sweep:a-tel/tombstone?"+dep, "viewer", 404),
		get("GET /console/api/audit-manifests/{id}", "/console/api/audit-manifests/"+man+"?"+dep, "admin", 200),
		get("GET /console/api/audit-manifests/{id}", "/console/api/audit-manifests/man:unknown?"+dep, "admin", 404),
		get("GET /console/api/audit-manifests/{id}/verification", "/console/api/audit-manifests/"+man+"/verification?"+dep, "admin", 200),
		get("GET /console/api/audit-manifests/{id}/commitment", "/console/api/audit-manifests/"+man+"/commitment?"+dep, "viewer", 200),
		get("GET /console/api/audit-manifests/{id}/anchor", "/console/api/audit-manifests/"+man+"/anchor?"+dep, "admin", 404),
		post("POST /console/api/audit-manifests/{id}/anchor", "/console/api/audit-manifests/"+man+"/anchor?"+dep, "admin", "", 202),
		get("GET /console/api/audit-manifests/{id}/anchor", "/console/api/audit-manifests/"+man+"/anchor?"+dep, "admin", 200),
		post("POST /console/api/devices/{id}/revocation", "/console/api/devices/"+dev+"/revocation", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/retirement", "/console/api/devices/"+dev+"/retirement", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/removal", "/console/api/devices/"+dev+"/removal", "admin", `{}`, 400),
		post("POST /console/api/models", "/console/api/models?"+dep, "admin", `{}`, 400),
		post("POST /console/api/diagnostics/assignments", "/console/api/diagnostics/assignments", "admin", `{}`, 400),
		post("POST /console/api/diagnostics/assignments/{id}/cancel", "/console/api/diagnostics/assignments/asg:unknown/cancel?device_id="+dev, "admin", `{}`, 404),
		post("POST /console/api/audit-evidence", "/console/api/audit-evidence", "admin", `{}`, 400),
		post("POST /console/api/audit-manifests", "/console/api/audit-manifests", "admin", `{}`, 400),
		post("POST /console/api/fleet/component-cohorts", "/console/api/fleet/component-cohorts", "admin", `{}`, 400),
		post("POST /console/api/fleet/component-batch-recommendations", "/console/api/fleet/component-batch-recommendations", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/lifecycle-recommendations", "/console/api/devices/"+dev+"/lifecycle-recommendations", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/sustainability-assessments", "/console/api/devices/"+dev+"/sustainability-assessments", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/longevity-estimates", "/console/api/devices/"+dev+"/longevity-estimates", "admin", `{}`, 400),
		post("POST /console/api/devices/{id}/forecast-diagnostics", "/console/api/devices/"+dev+"/forecast-diagnostics", "admin", `{}`, 200),
		{route: "PUT /console/api/devices/{id}/inventory", as: "admin", method: "PUT", target: "/console/api/devices/" + dev + "/inventory", body: `{}`, ctype: "application/json", want: 400},
		{route: "PUT /console/api/devices/{id}/name", as: "admin", method: "PUT", target: "/console/api/devices/" + dev + "/name", body: `{}`, ctype: "application/json", want: 400},
		{route: "PUT /console/api/devices/{id}/name", as: "viewer", method: "PUT", target: "/console/api/devices/" + dev + "/name", body: `{}`, ctype: "application/json", want: 403},
		{route: "PUT /console/api/devices/{id}/name", as: "stale", method: "PUT", target: "/console/api/devices/" + dev + "/name", body: `{}`, ctype: "application/json", want: 403},
		{route: "PUT /console/api/devices/{id}/name", as: "admin", method: "PUT", target: "/console/api/devices/" + dev + "/name", body: `{"schema_version":"device-audit.device-name-update.v1","name":"front-desk"}`, ctype: "application/json", want: 200},
		{route: "PUT /console/api/devices/{id}/name", as: "admin", method: "PUT", target: "/console/api/devices/" + "device:unknown" + "/name", body: `{"schema_version":"device-audit.device-name-update.v1","name":"front-desk"}`, ctype: "application/json", want: 404},
		{route: "PUT /console/api/devices/{id}/name", as: "admin", method: "PUT", target: "/console/api/devices/" + "device:sec-b" + "/name", body: `{"schema_version":"device-audit.device-name-update.v1","name":"front-desk"}`, ctype: "application/json", want: 409},
		{route: "POST /console/api/device-groups", as: "admin", method: "POST", target: "/console/api/device-groups", body: `{}`, ctype: "application/json", want: 400},
		{route: "PUT /console/api/model-references/{slot}", as: "admin", method: "PUT", target: "/console/api/model-references/candidate?" + dep, body: `{}`, ctype: "application/json", want: 400},
		post("POST /admin/bootstrap-tokens", "/admin/bootstrap-tokens", "admin", `{}`, 400),
		get("GET /v1/enrollment/discovery", "/v1/enrollment/discovery", "anon", 200),
		post("POST /v1/enrollment/installer-tokens", "/v1/enrollment/installer-tokens", "anon", `{}`, 403),
		get("GET /v1/enrollment/mesh-delivery", "/v1/enrollment/mesh-delivery", "anon", 403),
		get("GET /v1/enrollment/install.sh", "/v1/enrollment/install.sh", "anon", 401),
		get("GET /i/{code}", "/i/ABCDE-12345", "anon", 404),
		get("GET /v1/enrollment/agents/{file}", "/v1/enrollment/agents/endpoint-agent-linux-amd64", "anon", 404),
		get("GET /admin/enrollment-progress", "/admin/enrollment-progress", "admin", 200),
		get("GET /admin/enrollment-settings", "/admin/enrollment-settings", "admin", 404),
		{route: "PUT /admin/enrollment-settings", as: "admin", method: "PUT", target: "/admin/enrollment-settings", body: `{}`, ctype: "application/json", want: 400},
		get("GET /admin/enrollment-installers", "/admin/enrollment-installers", "admin", 200),
		post("POST /admin/enrollment-installers", "/admin/enrollment-installers", "admin", `{}`, 400),
		post("POST /admin/enrollment-installers/{id}/revocation", "/admin/enrollment-installers/"+strings.Repeat("0", 32)+"/revocation", "admin", ``, 404),
		get("GET /admin/enrollment-setup/windows", "/admin/enrollment-setup/windows", "admin", 302),
		post("POST /v1/enrollment/challenges", "/v1/enrollment/challenges", "anon", `{}`, 403),
		post("POST /v1/enrollment", "/v1/enrollment", "anon", `{}`, 403),
		get("GET /auth/callback", "/auth/callback", "anon", 400),
		// Console views are JSON read models. Each route backs one UI page; the
		// fixture has no device, fleet or federated store, so a readable view is
		// still 200 with an explicit not-configured state, while a missing store
		// that the view cannot describe answers 503.
		get("GET /console/api/assistant", "/console/api/assistant", "viewer", 200),
		post("POST /console/api/assistant", "/console/api/assistant", "viewer", `{"question":"What is offline?"}`, 503),
		get("GET /console/api/component-library", "/console/api/component-library", "viewer", 503),
		get("GET /console/api/component-library", "/console/api/component-library?limit=101", "viewer", 400),
		post("POST /console/api/component-library/price", "/console/api/component-library/price", "admin", `{}`, 400),
		post("POST /console/api/component-library/price/remove", "/console/api/component-library/price/remove", "admin", `{}`, 400),
		get("GET /console/api/part-prices", "/console/api/part-prices", "viewer", 200),
		post("POST /console/api/part-prices", "/console/api/part-prices", "viewer", `{}`, 503),
		get("GET /console/api/part-prices/fleet", "/console/api/part-prices/fleet?market=US", "viewer", 503),
		post("POST /console/api/part-prices/fleet", "/console/api/part-prices/fleet", "admin", `{}`, 503),
		get("GET /console/api/hardware-identity", "/console/api/hardware-identity?device_id="+dev, "viewer", 404),
		get("GET /console/api/hardware-identity", "/console/api/hardware-identity", "viewer", 400),
		get("GET /console/api/condition-plan", "/console/api/condition-plan", "viewer", 503),
		get("GET /console/api/replacement-budget", "/console/api/replacement-budget?currency=INR", "admin", 503),
		post("POST /console/api/replacement-budget", "/console/api/replacement-budget?currency=INR", "admin", `{"quotes":[]}`, 400),
		get("GET /console/api/peripheral-surveys", "/console/api/peripheral-surveys", "admin", 503),
		post("POST /console/api/peripheral-surveys", "/console/api/peripheral-surveys", "admin", `{}`, 503),
		post("POST /console/api/peripheral-surveys/reviews", "/console/api/peripheral-surveys/reviews", "admin", `{}`, 503),
		get("GET /console/api/performance-feedback", "/console/api/performance-feedback", "admin", 503),
		post("POST /console/api/performance-feedback", "/console/api/performance-feedback", "admin", `{}`, 503),
		post("POST /console/api/performance-feedback/stop", "/console/api/performance-feedback/stop", "admin", `{}`, 503),
		get("GET /console/api/agent-updates", "/console/api/agent-updates", "admin", 503),
		{route: "PUT /console/api/agent-updates", as: "admin", method: "PUT", target: "/console/api/agent-updates", body: `{"automatic":true}`, ctype: "application/json", want: 503},
		post("POST /console/api/agent-updates/retry", "/console/api/agent-updates/retry", "admin", `{}`, 503),
		get("GET /console/api/dashboard/overview", "/console/api/dashboard/overview", "viewer", 200),
		get("GET /console/api/dashboard/overview", "/console/api/dashboard/overview?extra=1", "viewer", 400),
		get("GET /console/api/views", "/console/api/views", "viewer", 200),
		get("GET /console/api/views/devices", "/console/api/views/devices", "viewer", 200),
		get("GET /console/api/views/devices/{device}", "/console/api/views/devices/"+dev, "viewer", 200),
		get("GET /console/api/views/devices/{device}/history", "/console/api/views/devices/"+dev+"/history", "viewer", 200),
		get("GET /console/api/views/devices/{device}/predictions", "/console/api/views/devices/"+dev+"/predictions", "viewer", 200),
		get("GET /console/api/views/devices/{device}/diagnostics", "/console/api/views/devices/"+dev+"/diagnostics", "viewer", 200),
		get("GET /console/api/views/devices/{device}/lifecycle", "/console/api/views/devices/"+dev+"/lifecycle", "viewer", 403),
		get("GET /console/api/views/devices/{device}/lifecycle", "/console/api/views/devices/"+dev+"/lifecycle", "admin", 200),
		get("GET /console/api/views/federated", "/console/api/views/federated", "viewer", 503),
		get("GET /console/api/views/federated/{round}", "/console/api/views/federated/round:sweep", "viewer", 503),
		get("GET /console/api/views/fleet", "/console/api/views/fleet", "viewer", 200),
		get("GET /console/api/views/insights", "/console/api/views/insights", "viewer", 200),
		post("POST /console/api/fleet/reliability", "/console/api/fleet/reliability", "viewer", `{}`, 503),
		get("GET /console/api/views/insights", "/console/api/views/insights?model=latitude", "viewer", 400),
		get("GET /console/api/views/workflows", "/console/api/views/workflows", "viewer", 200),
		get("GET /console/api/views/access", "/console/api/views/access", "viewer", 403),
		get("GET /console/api/views/access", "/console/api/views/access", "admin", 200),
		get("GET /console/api/views/audit-manifests", "/console/api/views/audit-manifests", "viewer", 403),
		get("GET /console/api/views/audit-manifests", "/console/api/views/audit-manifests", "admin", 200),
		get("GET /console/api/views/audit-manifests/{manifest}", "/console/api/views/audit-manifests/"+man, "viewer", 403),
		get("GET /console/api/views/audit-manifests/{manifest}", "/console/api/views/audit-manifests/"+man, "admin", 200),
		get("GET /console/exports/audit-manifests", "/console/exports/audit-manifests?limit=1", "admin", 200),
		{route: "POST /auth/logout", as: "viewer", method: "POST", target: "/auth/logout", want: 303},
		// The JSON logout answers 204; use the admin session because the viewer
		// session above has just been revoked.
		{route: "POST /auth/logout", as: "admin", method: "POST", target: "/auth/logout", accept: "application/json", want: 204},
	}
	for _, c := range cases {
		run(c)
	}

	// 3. Mesh routes. They answer on a different mux whose only credential is
	// the tunnel peer, so the fixture serves them with a recorded peer key. A
	// peer that is not admitted is refused before any body is read.
	for _, c := range []struct {
		route, method, target string
	}{
		{"POST /v1/evidence", "POST", "/v1/evidence"},
		{"POST /v1/identity/signing-rotation", "POST", "/v1/identity/signing-rotation"},
		{"POST /v1/identity/network-rotation/challenges", "POST", "/v1/identity/network-rotation/challenges"},
		{"POST /v1/identity/network-rotation", "POST", "/v1/identity/network-rotation"},
		{"POST /v1/federated/updates", "POST", "/v1/federated/updates"},
		{"POST /v1/hardware-identity", "POST", "/v1/hardware-identity"},
		{"GET /v1/peripheral-survey", "GET", "/v1/peripheral-survey"},
		{"POST /v1/peripheral-survey", "POST", "/v1/peripheral-survey"},
		{"GET /v1/performance-feedback", "GET", "/v1/performance-feedback"},
		{"POST /v1/performance-feedback", "POST", "/v1/performance-feedback"},
		{"POST /v1/agent-update", "POST", "/v1/agent-update"},
		{"GET /v1/agent-update/agents/{target}", "GET", "/v1/agent-update/agents/linux-amd64"},
		{"POST /v1/diagnostics/poll", "POST", "/v1/diagnostics/poll"},
		{"POST /v1/diagnostics/results", "POST", "/v1/diagnostics/results"},
		{"GET " + contracts.ModelDownloadMetadataPathV1, "GET", contracts.ModelDownloadMetadataPathV1},
		{"GET " + contracts.ModelDownloadArtifactPrefixV1 + "{sha256}", "GET", contracts.ModelDownloadArtifactPrefixV1 + strings.Repeat("ab", 32)},
	} {
		w := f.meshDo(c.method, c.target, "", `{}`)
		obs.add(c.route, w.Code)
		// A body that does not parse is refused as invalid before the peer is
		// looked up on the rotation routes; both outcomes leave nothing committed.
		if w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
			t.Errorf("%s: an unadmitted peer got %d: %.200s", c.route, w.Code, w.Body.String())
		}
	}
	for _, c := range []struct {
		route, method, target, body string
		want                        int
	}{
		{"POST /v1/evidence", "POST", "/v1/evidence", `not json`, 400},
		{"POST /v1/hardware-identity", "POST", "/v1/hardware-identity", `not json`, 400},
		{"GET /v1/peripheral-survey", "GET", "/v1/peripheral-survey", ``, 204},
		{"POST /v1/peripheral-survey", "POST", "/v1/peripheral-survey", `not json`, 400},
		{"GET /v1/performance-feedback", "GET", "/v1/performance-feedback", ``, 200},
		{"POST /v1/performance-feedback", "POST", "/v1/performance-feedback", `not json`, 400},
		{"POST /v1/agent-update", "POST", "/v1/agent-update", `not json`, 400},
		{"GET /v1/agent-update/agents/{target}", "GET", "/v1/agent-update/agents/linux-amd64", ``, 404},
		{"POST /v1/diagnostics/poll", "POST", "/v1/diagnostics/poll", `not json`, 400},
		{"POST /v1/federated/updates", "POST", "/v1/federated/updates", `not json`, 400},
		{"POST /v1/diagnostics/results", "POST", "/v1/diagnostics/results", `not json`, 400},
		{"GET " + contracts.ModelDownloadMetadataPathV1, "GET", contracts.ModelDownloadMetadataPathV1, ``, 200},
		{"GET " + contracts.ModelDownloadArtifactPrefixV1 + "{sha256}", "GET", contracts.ModelDownloadArtifactPrefixV1 + strings.Repeat("ab", 32), ``, 404},
	} {
		w := f.meshDo(c.method, c.target, f.peer, c.body)
		obs.add(c.route, w.Code)
		if w.Code != c.want {
			t.Errorf("%s as an admitted peer: got %d, want %d: %.200s", c.route, w.Code, c.want, w.Body.String())
		}
	}
}

var apiEvidenceCell = strings.NewReplacer(";", " ", ",", " ")

// TestAPIReferenceExecution runs every executable example and the sweep, then
// holds each `executed` cell to exactly the statuses that were observed and
// refuses a `listed` cell for a route that ran.
func TestAPIReferenceExecution(t *testing.T) {
	ref := readAPIReference(t)
	obs := apiObserved{}
	t.Run("examples without database", func(t *testing.T) { runAPIExamplesWithoutDatabase(t, ref, obs) })
	ran := 0
	t.Run("examples against the database", func(t *testing.T) { runAPIExamplesAgainstDatabase(t, ref, obs); ran++ })
	t.Run("sweep", func(t *testing.T) { runAPISweep(t, ref, obs); ran++ })
	if ran < 2 {
		t.Skip("TEST_DATABASE_URL is not set; evidence cells are checked only where the database examples run")
	}
	if dir := os.Getenv("API_REFERENCE_DUMP"); dir != "" {
		var lines []string
		for route, statuses := range obs {
			var list []int
			for status := range statuses {
				list = append(list, status)
			}
			sort.Ints(list)
			lines = append(lines, route+"\t"+strings.Trim(strings.Join(strings.Fields(strings.Trim(fmt.Sprint(list), "[]")), " "), " "))
		}
		sort.Strings(lines)
		_ = os.WriteFile(filepath.Join(dir, "observed.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	}
	for route, row := range ref.routes {
		cells := strings.Split(row, "|")
		evidence := strings.TrimSpace(cells[7])
		seen := []int{}
		for status := range obs[route] {
			seen = append(seen, status)
		}
		sort.Ints(seen)
		if strings.HasPrefix(evidence, "listed") {
			if len(seen) > 0 {
				t.Errorf("%s: the reference says listed but the route ran and answered %v", route, seen)
			}
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(evidence, "executed"))
		rest = strings.TrimPrefix(rest, ":")
		var documented []int
		for _, field := range strings.Fields(apiEvidenceCell.Replace(rest)) {
			status, err := strconv.Atoi(field)
			if err != nil {
				break
			}
			documented = append(documented, status)
		}
		sort.Ints(documented)
		// Every observed status must be one the row documents, apart from the
		// shared 401, 403 and console-page redirect rules.
		listedStatuses := map[int]bool{401: true, 403: true, 302: true}
		for _, field := range strings.Fields(regexp.MustCompile(`\b[1-5]\d\d\b`).ReplaceAllStringFunc(cells[5]+" "+cells[6], func(m string) string { return " " + m + " " })) {
			if status, err := strconv.Atoi(field); err == nil {
				listedStatuses[status] = true
			}
		}
		for _, status := range seen {
			if !listedStatuses[status] {
				t.Errorf("%s: answered %d, which the success and error cells do not document", route, status)
			}
		}
		if !equalInts(seen, documented) {
			t.Errorf("%s: the reference says executed %v, the run observed %v", route, documented, seen)
		}
	}
	for route := range obs {
		if _, ok := ref.routes[route]; !ok {
			t.Errorf("%s ran but is not in the route tables", route)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
