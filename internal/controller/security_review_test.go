package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC05 #62 release authorization review. The route inventory below is the
// reviewed authorization class of every HTTP route the controller registers.
// A new or reclassified route fails TestSecurityReviewRouteInventory until it is
// reviewed here, so a route cannot ship with an accidental weaker class.
const (
	classPublic             = "public"              // no credential; carries no tenant data
	classFixture            = "fixture"             // loopback fixture API, closed by adminOnly on the public listener
	classSession            = "session"             // any signed-in console session
	classViewer             = "viewer"              // viewer or admin session
	classAdmin              = "admin"               // admin session, read only
	classFreshAdmin         = "fresh_admin"         // admin session re-authenticated within five minutes
	classEnrollment         = "enrollment_tls"      // TLS plus a signed enrollment proof; no session
	classMeshPeer           = "mesh_peer"           // admitted, non-revoked network peer bound to one device
	classMetricsToken       = "metrics_token"       // bearer token, only registered when configured
	classNotificationsToken = "notifications_token" // bearer token, only registered when configured
	classOpsReadiness       = "ops_readiness"       // unauthenticated readiness without tenant data
	classLoginTransient     = "login_transient"     // sign-in transaction (state, nonce, PKCE)
)

var reviewedRoutes = map[string]string{
	"GET /healthz":                                                     classPublic,
	"GET /readyz":                                                      classOpsReadiness,
	"GET /metrics":                                                     classMetricsToken,
	"GET /v1/notifications":                                            classNotificationsToken,
	"POST /v1/telemetry":                                               classFixture,
	"GET /v1/devices/{id}":                                             classFixture,
	"GET /auth/login":                                                  classLoginTransient,
	"GET /auth/callback":                                               classLoginTransient,
	"GET /signed-out":                                                  classPublic,
	"GET /auth/session":                                                classSession,
	"POST /auth/logout":                                                classSession,
	"GET /console":                                                     classPublic,
	"GET /console/{path...}":                                           classPublic,
	"GET /_next/{path...}":                                             classPublic,
	"GET /favicon.ico":                                                 classPublic,
	"GET /console/api/assistant":                                       classViewer,
	"POST /console/api/assistant":                                      classViewer,
	"GET /console/api/component-library":                               classViewer,
	"POST /console/api/component-library/price":                        classFreshAdmin,
	"POST /console/api/component-library/price/remove":                 classFreshAdmin,
	"GET /console/api/part-prices":                                     classViewer,
	"GET /console/api/hardware-identity":                               classViewer,
	"GET /console/api/condition-plan":                                  classViewer,
	"POST /console/api/part-prices":                                    classViewer,
	"POST /console/api/fleet/reliability":                              classViewer,
	"GET /console/api/part-prices/fleet":                               classViewer,
	"POST /console/api/part-prices/fleet":                              classAdmin, // caches public listing data only
	"POST /console/api/replacement-budget":                             classAdmin, // read-only calculation with same-origin CSRF
	"GET /console/api/replacement-budget":                              classAdmin,
	"GET /console/api/peripheral-surveys":                              classAdmin,
	"POST /console/api/peripheral-surveys":                             classFreshAdmin,
	"POST /console/api/peripheral-surveys/reviews":                     classFreshAdmin,
	"GET /console/api/agent-updates":                                   classAdmin,
	"PUT /console/api/agent-updates":                                   classFreshAdmin,
	"POST /console/api/agent-updates/retry":                            classFreshAdmin,
	"GET /console/api/performance-feedback":                            classAdmin,
	"POST /console/api/performance-feedback":                           classFreshAdmin,
	"POST /console/api/performance-feedback/stop":                      classFreshAdmin,
	"GET /console/api/dashboard/overview":                              classViewer,
	"GET /console/api/views":                                           classViewer,
	"GET /console/api/views/devices":                                   classViewer,
	"GET /console/api/views/devices/{device}":                          classViewer,
	"GET /console/api/views/devices/{device}/history":                  classViewer,
	"GET /console/api/views/devices/{device}/predictions":              classViewer,
	"GET /console/api/views/devices/{device}/diagnostics":              classViewer,
	"GET /console/api/views/devices/{device}/lifecycle":                classViewer,
	"GET /console/api/views/federated":                                 classViewer,
	"GET /console/api/views/federated/{round}":                         classViewer,
	"GET /console/api/views/fleet":                                     classViewer,
	"GET /console/api/views/insights":                                  classViewer,
	"GET /console/api/views/audit-manifests":                           classViewer,
	"GET /console/api/views/audit-manifests/{manifest}":                classViewer,
	"GET /console/api/views/workflows":                                 classViewer,
	"GET /console/api/views/access":                                    classAdmin,
	"GET /console/exports/devices/{device}/lifecycle":                  classAdmin,
	"GET /console/exports/audit-manifests":                             classAdmin,
	"POST /console/devices/{device}/diagnostics":                       classFreshAdmin,
	"POST /console/devices/{device}/diagnostics/{assignment}/cancel":   classFreshAdmin,
	"POST /console/devices/{device}/lifecycle":                         classFreshAdmin,
	"GET /admin/role-bindings":                                         classAdmin,
	"POST /admin/bootstrap-tokens":                                     classFreshAdmin,
	"GET /admin/enrollment-progress":                                   classAdmin,
	"GET /admin/enrollment-settings":                                   classAdmin,
	"PUT /admin/enrollment-settings":                                   classFreshAdmin,
	"GET /admin/enrollment-installers":                                 classAdmin,
	"POST /admin/enrollment-installers":                                classFreshAdmin,
	"POST /admin/enrollment-installers/{id}/revocation":                classFreshAdmin,
	"GET /admin/enrollment-setup/windows":                              classAdmin,
	"GET /v1/enrollment/discovery":                                     classEnrollment,
	"POST /v1/enrollment/installer-tokens":                             classEnrollment,
	"GET /v1/enrollment/mesh-delivery":                                 classEnrollment,
	"GET /v1/enrollment/install.sh":                                    classEnrollment,
	"GET /v1/enrollment/agents/{file}":                                 classEnrollment,
	"GET /i/{code}":                                                    classEnrollment,
	"POST /v1/enrollment/challenges":                                   classEnrollment,
	"POST /v1/enrollment":                                              classEnrollment,
	"GET /console/api/devices":                                         classViewer,
	"GET /console/api/devices/{id}":                                    classViewer,
	"GET /console/api/devices/{id}/history":                            classViewer,
	"GET /console/api/devices/{id}/predictions":                        classViewer,
	"GET /console/api/devices/{id}/predictions/latest":                 classViewer,
	"GET /console/api/devices/{id}/forecast":                           classViewer,
	"GET /console/api/devices/{id}/inventory":                          classViewer,
	"PUT /console/api/devices/{id}/inventory":                          classFreshAdmin,
	"PUT /console/api/devices/{id}/name":                               classFreshAdmin,
	"POST /console/api/device-groups":                                  classFreshAdmin,
	"POST /console/api/devices/{id}/revocation":                        classFreshAdmin,
	"POST /console/api/devices/{id}/retirement":                        classFreshAdmin,
	"POST /console/api/devices/{id}/removal":                           classFreshAdmin,
	"GET /console/api/devices/{id}/lifecycle-history":                  classViewer,
	"POST /console/api/devices/{id}/lifecycle-recommendations":         classFreshAdmin,
	"POST /console/api/devices/{id}/sustainability-assessments":        classFreshAdmin,
	"POST /console/api/devices/{id}/longevity-estimates":               classFreshAdmin,
	"POST /console/api/devices/{id}/forecast-diagnostics":              classFreshAdmin,
	"GET /console/api/devices/{id}/forecast-diagnostics":               classViewer,
	"GET /console/api/devices/{id}/diagnostics/assignments":            classViewer,
	"POST /console/api/diagnostics/assignments":                        classFreshAdmin,
	"POST /console/api/diagnostics/assignments/{id}/cancel":            classFreshAdmin,
	"GET /console/api/diagnostics/assignments/{id}":                    classViewer,
	"POST /console/api/fleet/component-cohorts":                        classFreshAdmin,
	"POST /console/api/fleet/component-batch-recommendations":          classFreshAdmin,
	"GET /console/api/fleet/devices":                                   classViewer,
	"GET /console/api/fleet/diagnostics":                               classViewer,
	"POST /console/api/audit-evidence":                                 classFreshAdmin,
	"GET /console/api/audit-evidence/{id}":                             classViewer,
	"GET /console/api/audit-evidence/{id}/content":                     classAdmin,
	"GET /console/api/audit-evidence/{id}/tombstone":                   classViewer,
	"POST /console/api/audit-manifests":                                classFreshAdmin,
	"GET /console/api/audit-manifests/{id}":                            classAdmin,
	"GET /console/api/audit-manifests/{id}/verification":               classAdmin,
	"GET /console/api/audit-manifests/{id}/commitment":                 classViewer,
	"POST /console/api/audit-manifests/{id}/anchor":                    classFreshAdmin,
	"GET /console/api/audit-manifests/{id}/anchor":                     classAdmin,
	"GET /console/api/audit-manifests/{id}/anchor/verification":        classAdmin,
	"POST /console/api/models":                                         classFreshAdmin,
	"GET /console/api/models/{version}":                                classViewer,
	"GET /console/api/models/{version}/artifact":                       classAdmin,
	"POST /console/api/models/{version}/evaluation":                    classFreshAdmin,
	"GET /console/api/models/{version}/evaluation":                     classViewer,
	"POST /console/api/models/{version}/promotion":                     classFreshAdmin,
	"GET /console/api/models/{version}/promotion":                      classViewer,
	"GET /console/api/models/{version}/forecast-source":                classViewer,
	"GET /console/api/model-references":                                classViewer,
	"PUT /console/api/model-references/{slot}":                         classFreshAdmin,
	"GET /console/api/ops/health":                                      classAdmin,
	"GET /console/api/alerts":                                          classViewer,
	"POST /console/api/alerts/{id}/acknowledge":                        classFreshAdmin,
	"mesh POST /v1/identity/signing-rotation":                          classMeshPeer,
	"mesh POST /v1/identity/network-rotation/challenges":               classMeshPeer,
	"mesh POST /v1/identity/network-rotation":                          classMeshPeer,
	"mesh POST /v1/evidence":                                           classMeshPeer,
	"mesh POST /v1/federated/updates":                                  classMeshPeer,
	"mesh POST /v1/hardware-identity":                                  classMeshPeer,
	"mesh GET /v1/peripheral-survey":                                   classMeshPeer,
	"mesh POST /v1/peripheral-survey":                                  classMeshPeer,
	"mesh POST /v1/agent-update":                                       classMeshPeer,
	"mesh GET /v1/agent-update/agents/{target}":                        classMeshPeer,
	"mesh GET /v1/performance-feedback":                                classMeshPeer,
	"mesh POST /v1/performance-feedback":                               classMeshPeer,
	"mesh POST /v1/diagnostics/poll":                                   classMeshPeer,
	"mesh POST /v1/diagnostics/results":                                classMeshPeer,
	"mesh GET " + contracts.ModelDownloadMetadataPathV1:                classMeshPeer,
	"mesh GET " + contracts.ModelDownloadArtifactPrefixV1 + "{sha256}": classMeshPeer,
}

var routeLine = regexp.MustCompile(`\bmux\.Handle(?:Func)?\(\s*("(?:[A-Z]+) [^"]*"(?:\s*\+\s*[A-Za-z.0-9]+(?:\s*\+\s*"[^"]*")?)?)\s*,\s*(.*)$`)

// scanRegisteredRoutes reads the route registrations from the Go sources and
// returns "METHOD /path" (prefixed "mesh " for the device listener) to the
// authorization wrapper written on that line. Every registration must start on
// one line with its pattern, so a split registration fails the review instead
// of being skipped.
func scanRegisteredRoutes(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	authFiles, _ := filepath.Glob("auth/*.go")
	files = append(files, authFiles...)
	consoleFiles, err := filepath.Glob("../../apps/web-console/*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, consoleFiles...)
	found := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.Contains(trimmed, "mux.Handle") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			m := routeLine.FindStringSubmatch(trimmed)
			if m == nil {
				t.Fatalf("%s: route registration is not reviewable on one line: %s", name, trimmed)
			}
			pattern := strings.ReplaceAll(m[1], `"`, "")
			pattern = strings.ReplaceAll(pattern, " ", "")
			method := pattern[:strings.IndexAny(pattern, "/+")]
			rest := pattern[len(method):]
			rest = strings.ReplaceAll(rest, "contracts.ModelDownloadMetadataPathV1", contracts.ModelDownloadMetadataPathV1)
			rest = strings.ReplaceAll(rest, "contracts.ModelDownloadArtifactPrefixV1+{sha256}", contracts.ModelDownloadArtifactPrefixV1+"{sha256}")
			rest = strings.TrimPrefix(rest, "+")
			route := method + " " + rest
			if name == "mesh.go" {
				route = "mesh " + route
			}
			found[route] = m[2]
		}
	}
	return found
}

func classOfWrapper(route, wrapper string) string {
	switch {
	case strings.HasPrefix(route, "mesh "):
		return classMeshPeer
	case strings.Contains(wrapper, "RequireFreshAdmin"):
		return classFreshAdmin
	case strings.Contains(wrapper, "RoleAdmin"):
		return classAdmin
	case strings.Contains(wrapper, "RoleViewer"):
		return classViewer
	case strings.Contains(wrapper, "RequireSession"):
		return classSession
	case strings.Contains(wrapper, "enrollmentTLS"):
		return classEnrollment
	}
	return ""
}

// TestSecurityReviewRouteInventory fails when a registered route is not in the
// reviewed inventory, when a reviewed route disappeared, or when a route's
// wrapper is weaker than its reviewed class. It also requires that every
// state-changing console, admin or controller route is fresh-admin or enrollment
// proof gated, with the two session-only exceptions named here.
func TestSecurityReviewRouteInventory(t *testing.T) {
	found := scanRegisteredRoutes(t)
	var problems []string
	for route, wrapper := range found {
		want, ok := reviewedRoutes[route]
		if !ok {
			problems = append(problems, "unreviewed route "+route)
			continue
		}
		got := classOfWrapper(route, wrapper)
		switch want {
		case classPublic, classFixture, classOpsReadiness, classMetricsToken, classNotificationsToken, classLoginTransient:
			if got != "" {
				problems = append(problems, route+" is wrapped as "+got+" but reviewed as "+want)
			}
		default:
			if got != want {
				problems = append(problems, route+" is wrapped as "+got+" but reviewed as "+want)
			}
		}
	}
	for route := range reviewedRoutes {
		if _, ok := found[route]; !ok {
			problems = append(problems, "reviewed route is no longer registered: "+route)
		}
	}
	sessionMutations := map[string]bool{"POST /auth/logout": true}
	for route, class := range reviewedRoutes {
		method := strings.Fields(strings.TrimPrefix(route, "mesh "))[0]
		mutating := method != http.MethodGet
		if !mutating || strings.HasPrefix(route, "mesh ") {
			continue
		}
		switch class {
		case classFreshAdmin, classEnrollment, classFixture:
		case classViewer:
			// These endpoints only read data and may request bounded external work.
			// Role, same-origin CSRF and operator opt-in still apply.
			// The fleet reliability POST carries a structured query body and writes nothing.
			if route != "POST /console/api/assistant" && route != "POST /console/api/part-prices" &&
				route != "POST /console/api/fleet/reliability" {
				problems = append(problems, "state-changing route has class "+class+": "+route)
			}
		case classSession:
			if !sessionMutations[route] {
				problems = append(problems, "state-changing route needs a fresh administrator: "+route)
			}
		case classAdmin:
			// Quotes in this POST are transient calculation inputs; no records are written.
			// Fleet pricing writes only public listings to the price cache.
			if route != "POST /console/api/replacement-budget" && route != "POST /console/api/part-prices/fleet" {
				problems = append(problems, "state-changing route has class "+class+": "+route)
			}
		default:
			problems = append(problems, "state-changing route has class "+class+": "+route)
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("route authorization review failed:\n%s", strings.Join(problems, "\n"))
	}
}

// reviewHandler wires every controller service onto one API handler so every
// registered console and admin route is reachable.
func (b *forecastDiagnosticBed) reviewHandler(t *testing.T) http.Handler {
	t.Helper()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x73}, ed25519.SeedSize))
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x74}, ed25519.SeedSize))
	enrollmentSvc, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	inventorySvc, err := NewInventoryService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	deviceStateSvc, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	revocationSvc, err := NewRevocationService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	modelSvc, err := NewModelRegistryService(b.repo, b.admin, b.publisher.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	diagSvc, err := NewDiagnosticService(b.repo, b.admin, diagKey)
	if err != nil {
		t.Fatal(err)
	}
	manifestSvc, err := NewAuditManifestService(b.repo, b.admin, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	deployment := anchorTestDeployment()
	anchorer, err := audit.NewDurableAnchorer(deployment, audittest.NewMemoryAnchorStore(), &anchorTestChain{maxFee: 900}, &anchorTestSigner{}, audit.WithAnchorClock(b.clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	repoAnchorStore, err := NewAuditAnchorStore(b.repo, deployment.Domain)
	if err != nil {
		t.Fatal(err)
	}
	anchorSvc, err := NewAuditAnchorService(b.repo, repoAnchorStore, anchorer, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewOpsHealthService(b.repo, b.admin, strings.Repeat("m", 32), OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := NewAlertService(b.repo, b.admin, strings.Repeat("n", 32))
	if err != nil {
		t.Fatal(err)
	}
	return NewAPI(Config{
		MaxDevices: 10, Auth: b.admin, Enrollment: enrollmentSvc, Inventory: inventorySvc,
		DeviceState: deviceStateSvc, Revocation: revocationSvc, ModelRegistry: modelSvc,
		Diagnostics: diagSvc, AuditManifests: manifestSvc, AuditAnchors: anchorSvc, Ops: ops, Alerts: alerts,
	}).Handler()
}

// TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers sends every reviewed
// console and admin route an anonymous, a viewer, a stale administrator and,
// for state-changing routes, a fresh administrator without a CSRF token and
// with a foreign Origin. None may reach its handler (a 404 means the route was
// not wired and fails the test), and no refusal may leak tenant identifiers.
func TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers(t *testing.T) {
	const device = "device:review-a"
	b := newForecastDiagnosticBed(t, device)
	handler := b.reviewHandler(t)
	viewer, viewerCSRF := b.addSession(t, "viewer:review", auth.RoleViewer, 0)
	stale, staleCSRF := b.addSession(t, "admin:review-stale", auth.RoleAdmin, 6*time.Minute)
	fresh, freshCSRF := b.addSession(t, "admin:review-fresh", auth.RoleAdmin, 0)

	send := func(method, target, cookie, csrf, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(`{}`))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	expect := func(t *testing.T, w *httptest.ResponseRecorder, who string, statuses ...int) {
		t.Helper()
		for _, s := range statuses {
			if w.Code == s {
				if body := w.Body.String(); strings.Contains(body, device) || strings.Contains(body, "deployment:enrollment-test") {
					t.Fatalf("%s refusal leaked tenant identifiers: %q", who, body)
				}
				return
			}
		}
		t.Fatalf("%s = %d %q, want one of %v", who, w.Code, strings.TrimSpace(w.Body.String()), statuses)
	}
	placeholder := regexp.MustCompile(`\{[a-z0-9]+\}`)
	const origin = "https://console.example.test"
	var routes []string
	for route, class := range reviewedRoutes {
		switch class {
		case classSession, classViewer, classAdmin, classFreshAdmin:
			if !strings.HasPrefix(route, "mesh ") {
				routes = append(routes, route)
			}
		}
	}
	sort.Strings(routes)
	for _, route := range routes {
		class := reviewedRoutes[route]
		method, path, _ := strings.Cut(route, " ")
		target := placeholder.ReplaceAllString(path, "review-x")
		t.Run(route, func(t *testing.T) {
			expect(t, send(method, target, "", "", ""), "anonymous", http.StatusUnauthorized, http.StatusFound, http.StatusSeeOther)
			switch class {
			case classSession, classViewer:
				return
			case classAdmin:
				expect(t, send(method, target, viewer, viewerCSRF, origin), "viewer", http.StatusForbidden)
			case classFreshAdmin:
				expect(t, send(method, target, viewer, viewerCSRF, origin), "viewer", http.StatusForbidden)
				expect(t, send(method, target, stale, staleCSRF, origin), "stale administrator", http.StatusForbidden)
				if method != http.MethodGet {
					expect(t, send(method, target, fresh, "", origin), "fresh administrator without CSRF", http.StatusForbidden)
					expect(t, send(method, target, fresh, freshCSRF, "https://evil.example.test"), "fresh administrator from a foreign origin", http.StatusForbidden)
				}
			}
		})
	}
}

// TestSecurityReviewStepUpWindowAndSessionClockBoundaries pins the exact
// re-authentication window used by every fresh-admin route.
func TestSecurityReviewStepUpWindowAndSessionClockBoundaries(t *testing.T) {
	b := newForecastDiagnosticBed(t, "device:review-clock")
	handler := b.reviewHandler(t)
	call := func(cookie, csrf string) int {
		r := httptest.NewRequest(http.MethodPost, "/console/api/devices/device:review-clock/revocation", strings.NewReader(`{}`))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://console.example.test")
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, tc := range []struct {
		name     string
		age      time.Duration
		accepted bool
	}{
		{"authenticated just now", 0, true},
		{"exactly five minutes", 5 * time.Minute, true},
		{"one second past five minutes", 5*time.Minute + time.Second, false},
		{"authenticated in the future", -time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cookie, csrf := b.addSession(t, "admin:review-clock-"+strings.ReplaceAll(tc.name, " ", "-"), auth.RoleAdmin, tc.age)
			got := call(cookie, csrf)
			// An accepted session reaches the handler, which refuses the empty body with 400.
			if tc.accepted && got != http.StatusBadRequest || !tc.accepted && got != http.StatusForbidden {
				t.Fatalf("session authenticated %v ago: status %d, accepted=%v", tc.age, got, tc.accepted)
			}
		})
	}
	// A session past its idle or absolute lifetime is refused by every role.
	cookie, csrf := b.addSession(t, "admin:review-idle", auth.RoleAdmin, 0)
	b.clock.Advance(16 * time.Minute)
	if got := call(cookie, csrf); got != http.StatusUnauthorized {
		t.Fatalf("idle-expired session status %d, want 401", got)
	}
	cookie, csrf = b.addSession(t, "admin:review-absolute", auth.RoleAdmin, 0)
	for range 34 {
		b.clock.Advance(14 * time.Minute)
		r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, r)
		if recorder.Code != http.StatusOK {
			t.Fatalf("keepalive status=%d", recorder.Code)
		}
	}
	b.clock.Advance(5 * time.Minute) // 8h01m after creation
	if got := call(cookie, csrf); got != http.StatusUnauthorized {
		t.Fatalf("absolute-expired session status %d, want 401", got)
	}
}

// TestSecurityReviewMeshRoutesRefuseUnadmittedPeers walks every device route
// against the durable repository with no peer identity and with a peer that was
// never admitted. Each must be refused with 403 before any body is read, and the
// tunnel peer is disconnected.
func TestSecurityReviewMeshRoutesRefuseUnadmittedPeers(t *testing.T) {
	b := newEnrollmentTestBed(t)
	var routes []string
	for route, class := range reviewedRoutes {
		if class == classMeshPeer {
			routes = append(routes, route)
		}
	}
	sort.Strings(routes)
	for _, route := range routes {
		method, path, _ := strings.Cut(strings.TrimPrefix(route, "mesh "), " ")
		path = strings.ReplaceAll(path, "{sha256}", strings.Repeat("a", 64))
		for _, peer := range []string{"", "unadmitted-peer"} {
			t.Run(route+" peer="+peer, func(t *testing.T) {
				node := &meshTestNode{peer: peer}
				srv := newMeshTestServer(t, MeshConfig{Node: node, Repository: b.repo, ModelDownloads: b.repo, Now: b.clock.Now})
				r := httptest.NewRequest(method, path, strings.NewReader(`{"device_id":"device:any"}`))
				r.Header.Set("Content-Type", "application/json")
				r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
				w := httptest.NewRecorder()
				srv.Handler.ServeHTTP(w, r)
				// Network-rotation completion authenticates inside the repository so a
				// superseded tunnel key can retry its own committed request (NET06 #130);
				// a malformed body from any peer is refused with 400 before any lookup.
				if route == "mesh POST /v1/identity/network-rotation" {
					if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
						t.Fatalf("%s peer=%q = %d %q, want 400 or 403", route, peer, w.Code, w.Body.String())
					}
					return
				}
				if w.Code != http.StatusForbidden {
					t.Fatalf("%s peer=%q = %d %q, want 403", route, peer, w.Code, w.Body.String())
				}
				if !node.disconnected {
					t.Fatalf("%s peer=%q was not disconnected", route, peer)
				}
			})
		}
	}
	// Console, admin and enrollment routes are not reachable through the device listener.
	node := &meshTestNode{peer: "unadmitted-peer"}
	srv := newMeshTestServer(t, MeshConfig{Node: node, Repository: b.repo, ModelDownloads: b.repo, Now: b.clock.Now})
	for _, path := range []string{"/console/api/devices", "/console/api/alerts", "/console/api/models/x/artifact", "/admin/role-bindings", "/admin/bootstrap-tokens", "/v1/enrollment", "/auth/session", "/console/api/ops/health", "/metrics", "/v1/notifications", "/v1/telemetry", "/v1/devices/x"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
			r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, node.peer))
			w := httptest.NewRecorder()
			srv.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("device listener answered %s %s with %d, want 404", method, path, w.Code)
			}
		}
	}
}
