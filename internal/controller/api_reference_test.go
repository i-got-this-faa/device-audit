package controller

// DOC07 #146: docs/operations/api-reference.md is checked against the handlers.
//
// Two checks keep the reference from drifting:
//   - every route registered in production code is documented, and every
//     documented route is registered;
//   - every `api-example` block in the reference is the response a real handler
//     returns, and every `api-request` block is sent to that handler unchanged.
//
// Timestamps and 64-digit hexadecimal digests are normalised on both sides, so
// examples stay readable without freezing clock or random values. Everything
// else, including status codes, field names, units, nulls and plain-text error
// bodies, must match exactly. Examples that need PostgreSQL skip without
// TEST_DATABASE_URL, like the other controller database tests.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const apiReferencePath = "../../docs/operations/api-reference.md"

var (
	apiExampleMarker = regexp.MustCompile(`^<!-- api-(example|request): ([a-z0-9-]+)(?: status=(\d{3}))? -->$`)
	apiRouteRow      = regexp.MustCompile("^\\| (GET|POST|PUT|DELETE) \\| `([^`]+)` \\|")
	apiSourceRoute   = regexp.MustCompile(`"((?:GET|POST|PUT|DELETE|PATCH) /[^"]*)"`)
	apiTimestamp     = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z`)
	apiDigest        = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
)

// apiObserved records which statuses each route answered during this run.
type apiObserved map[string]map[int]bool

func (o apiObserved) add(route string, status int) {
	if o[route] == nil {
		o[route] = map[int]bool{}
	}
	o[route][status] = true
}

type apiReferenceExample struct {
	status  int
	body    string
	request string
}

type apiReference struct {
	routes   map[string]string
	examples map[string]*apiReferenceExample
}

func readAPIReference(t *testing.T) apiReference {
	t.Helper()
	data, err := os.ReadFile(apiReferencePath)
	if err != nil {
		t.Fatal(err)
	}
	ref := apiReference{routes: map[string]string{}, examples: map[string]*apiReferenceExample{}}
	// Git for Windows may check the markdown out with CRLF endings, which would
	// leave a trailing \r on every marker line and every example body.
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		if m := apiRouteRow.FindStringSubmatch(lines[i]); m != nil {
			key := m[1] + " " + m[2]
			if _, dup := ref.routes[key]; dup {
				t.Fatalf("route %q is documented twice", key)
			}
			ref.routes[key] = lines[i]
			continue
		}
		m := apiExampleMarker.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		kind, name := m[1], m[2]
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "```") {
			t.Fatalf("api-%s %s is not followed by a fenced block", kind, name)
		}
		var block []string
		j := i + 2
		for ; j < len(lines) && !strings.HasPrefix(lines[j], "```"); j++ {
			block = append(block, lines[j])
		}
		if j >= len(lines) {
			t.Fatalf("api-%s %s has an unterminated block", kind, name)
		}
		example := ref.examples[name]
		if example == nil {
			example = &apiReferenceExample{}
			ref.examples[name] = example
		}
		text := strings.Join(block, "\n")
		if kind == "request" {
			example.request = text
		} else {
			status, err := strconv.Atoi(m[3])
			if err != nil {
				t.Fatalf("api-example %s needs status=NNN", name)
			}
			example.status, example.body = status, text
		}
		i = j
	}
	return ref
}

// normalizeAPIBody makes a body comparable: JSON is decoded and re-encoded with
// sorted keys, other bodies are trimmed text, and clock and digest values are
// replaced by placeholders.
func normalizeAPIBody(body string) string {
	trimmed := strings.TrimSpace(body)
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err == nil {
		if encoded, err := json.MarshalIndent(value, "", "  "); err == nil {
			trimmed = string(encoded)
		}
	}
	trimmed = apiTimestamp.ReplaceAllString(trimmed, "<time>")
	return apiDigest.ReplaceAllString(trimmed, "<sha256>")
}

func sourceRoutes(t *testing.T) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	for _, dir := range []string{".", "auth", "../../apps/web-console", "../../apps/controller"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range apiSourceRoute.FindAllStringSubmatch(string(data), -1) {
				pattern := m[1]
				// Registered patterns only: an HTTP method inside a message such
				// as "GET /x is not supported" would be a false positive, so
				// require the call that registers it on the same line.
				if !strings.Contains(string(data), `Handle("`+pattern+`"`) && !strings.Contains(string(data), `HandleFunc("`+pattern+`"`) {
					continue
				}
				routes[pattern] = true
			}
		}
	}
	// Registered from contract constants, so the literal scan cannot see them.
	routes["GET "+contracts.ModelDownloadMetadataPathV1] = true
	routes["GET "+contracts.ModelDownloadArtifactPrefixV1+"{sha256}"] = true
	// The asset route is registered with a concatenated file name.
	delete(routes, "GET /console/assets/")
	routes["GET /console/assets/{name}"] = true
	return routes
}

func TestAPIReferenceListsEveryRegisteredRoute(t *testing.T) {
	ref := readAPIReference(t)
	source := sourceRoutes(t)
	if len(source) < 60 {
		t.Fatalf("route scan found only %d routes; the scanner is broken", len(source))
	}
	var missing, stale []string
	for route := range source {
		if _, ok := ref.routes[route]; !ok {
			missing = append(missing, route)
		}
	}
	for route := range ref.routes {
		if !source[route] {
			stale = append(stale, route)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 || len(stale) > 0 {
		t.Fatalf("api-reference.md routes drifted from the handlers.\nregistered but undocumented: %v\ndocumented but not registered: %v", missing, stale)
	}
}

func TestAPIReferenceRouteTableDeclaresAuthAndEvidence(t *testing.T) {
	ref := readAPIReference(t)
	for route, row := range ref.routes {
		cells := strings.Split(row, "|")
		// | method | path | listener | auth | success | errors | checked |
		if len(cells) < 9 {
			t.Fatalf("%s: the row needs listener, auth, success, errors and evidence cells: %s", route, row)
		}
		for i, name := range []string{"method", "path", "listener", "auth", "success", "errors", "evidence"} {
			if strings.TrimSpace(cells[i+1]) == "" {
				t.Fatalf("%s: empty %s cell", route, name)
			}
		}
		evidence := strings.TrimSpace(cells[7])
		if !strings.HasPrefix(evidence, "executed") && !strings.HasPrefix(evidence, "listed") {
			t.Fatalf("%s: evidence must start with executed or listed, got %q", route, evidence)
		}
	}
}

func runAPIExamplesWithoutDatabase(t *testing.T, ref apiReference, obs apiObserved) {
	handler := NewAPI(Config{MaxDevices: 1}).Handler()
	post := func(path, body string) (int, string) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code, w.Body.String()
	}
	invalid := strings.Replace(ref.mustRequest(t, "telemetry"), "device-audit.v1", "v2", 1)
	runs := []struct {
		name, route string
		run         func() (int, string)
	}{
		{"healthz", "GET /healthz", func() (int, string) { return get("/healthz") }},
		{"telemetry-accepted", "POST /v1/telemetry", func() (int, string) { return post("/v1/telemetry", ref.mustRequest(t, "telemetry")) }},
		{"device-read", "GET /v1/devices/{id}", func() (int, string) { return get("/v1/devices/demo-device") }},
		{"device-unknown", "GET /v1/devices/{id}", func() (int, string) { return get("/v1/devices/other-device") }},
		{"telemetry-invalid", "POST /v1/telemetry", func() (int, string) { return post("/v1/telemetry", invalid) }},
		{"telemetry-device-limit", "POST /v1/telemetry", func() (int, string) {
			return post("/v1/telemetry", strings.Replace(ref.mustRequest(t, "telemetry"), "demo-device", "second-device", 1))
		}},
	}
	for _, run := range runs {
		t.Run(run.name, func(t *testing.T) { ref.check(t, obs, run.name, run.route, run.run) })
	}
}

func (r apiReference) mustRequest(t *testing.T, name string) string {
	t.Helper()
	example := r.examples[name]
	if example == nil || example.request == "" {
		t.Fatalf("api-request %s is missing from the reference", name)
	}
	return example.request
}

func (r apiReference) check(t *testing.T, obs apiObserved, name, route string, run func() (int, string)) {
	t.Helper()
	example := r.examples[name]
	if example == nil || example.body == "" {
		t.Fatalf("api-example %s is missing from the reference", name)
	}
	status, body := run()
	obs.add(route, status)
	if dir := os.Getenv("API_REFERENCE_DUMP"); dir != "" {
		// Maintainers: dump the handler output to paste into a changed example.
		var pretty strings.Builder
		var value any
		if json.Unmarshal([]byte(body), &value) == nil {
			encoded, _ := json.MarshalIndent(value, "", "  ")
			pretty.Write(encoded)
		} else {
			pretty.WriteString(strings.TrimSpace(body))
		}
		_ = os.WriteFile(filepath.Join(dir, name+"."+strconv.Itoa(status)), []byte(pretty.String()+"\n"), 0o600)
	}
	if status != example.status {
		t.Fatalf("%s: handler returned %d, the reference says %d: %s", name, status, example.status, body)
	}
	if got, want := normalizeAPIBody(body), normalizeAPIBody(example.body); got != want {
		t.Fatalf("%s: the reference differs from the handler.\nreference:\n%s\nhandler:\n%s", name, want, got)
	}
}

// runAPIExamplesAgainstDatabase drives the authenticated console routes of a
// real controller over PostgreSQL. It skips without TEST_DATABASE_URL.
func runAPIExamplesAgainstDatabase(t *testing.T, ref apiReference, obs apiObserved) {
	b := newEnrollmentTestBed(t)
	for _, id := range []string{"device:a", "device:b", "device:c"} {
		enrollMeshTestDevice(t, b, id)
	}
	cpu, collectedAt, receivedAt := 41.5, b.clock.Now().Add(-time.Minute), b.clock.Now()
	payload, err := json.Marshal(contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: "device:b",
		CollectedAt: collectedAt, Source: "endpoint", LogReferences: []contracts.LogReferenceV2{},
		Metrics: contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
			GPUUtilization: &contracts.MetricV2{Unit: "percent", MissingReason: "sensor_unavailable"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`INSERT INTO device_evidence (deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
		VALUES ($1,'device:b',2,'{}',$2,decode($3,'hex'),$4,$5)`, b.repo.deploymentID, payload, strings.Repeat("ab", 32), collectedAt, receivedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`UPDATE device_enrollments SET last_sequence=2 WHERE device_id='device:b'`); err != nil {
		t.Fatal(err)
	}
	state, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := NewRevocationService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: state, Revocation: revocation}).Handler()
	viewer, viewerCSRF := b.addSession(t, "viewer:test", auth.RoleViewer, 0)
	const origin = "https://console.example.test"
	do := func(method, target, body, session, csrf, origin string) (int, string) {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	scope := "?deployment_id=" + b.repo.deploymentID
	revoke := ref.mustRequest(t, "revocation")
	runs := []struct {
		name, route string
		run         func() (int, string)
	}{
		{"console-devices-page", "GET /console/api/devices", func() (int, string) {
			return do("GET", "/console/api/devices"+scope+"&limit=2", "", viewer, "", "")
		}},
		{"console-devices-last-page", "GET /console/api/devices", func() (int, string) {
			return do("GET", "/console/api/devices"+scope+"&limit=2&after=device:b", "", viewer, "", "")
		}},
		{"console-device-detail", "GET /console/api/devices/{id}", func() (int, string) {
			return do("GET", "/console/api/devices/device:b"+scope, "", viewer, "", "")
		}},
		{"auth-session", "GET /auth/session", func() (int, string) { return do("GET", "/auth/session", "", viewer, "", "") }},
		{"role-bindings", "GET /admin/role-bindings", func() (int, string) { return do("GET", "/admin/role-bindings", "", b.session, "", "") }},
		{"role-bindings-forbidden", "GET /admin/role-bindings", func() (int, string) { return do("GET", "/admin/role-bindings", "", viewer, "", "") }},
		{"console-unauthenticated", "GET /console/api/devices", func() (int, string) { return do("GET", "/console/api/devices"+scope, "", "", "", "") }},
		{"console-invalid-query", "GET /console/api/devices", func() (int, string) {
			return do("GET", "/console/api/devices"+scope+"&limit=101", "", viewer, "", "")
		}},
		{"console-foreign-deployment", "GET /console/api/devices", func() (int, string) {
			return do("GET", "/console/api/devices?deployment_id=deployment:other", "", viewer, "", "")
		}},
		{"console-device-unknown", "GET /console/api/devices/{id}", func() (int, string) {
			return do("GET", "/console/api/devices/device:unknown"+scope, "", viewer, "", "")
		}},
		{"revocation-forbidden-viewer", "POST /console/api/devices/{id}/revocation", func() (int, string) {
			return do("POST", "/console/api/devices/device:c/revocation", revoke, viewer, viewerCSRF, origin)
		}},
		{"revocation-forbidden-csrf", "POST /console/api/devices/{id}/revocation", func() (int, string) {
			return do("POST", "/console/api/devices/device:c/revocation", revoke, b.session, "wrong", origin)
		}},
		{"revocation-created", "POST /console/api/devices/{id}/revocation", func() (int, string) {
			return do("POST", "/console/api/devices/device:c/revocation", revoke, b.session, b.csrf, origin)
		}},
		{"revocation-repeated", "POST /console/api/devices/{id}/revocation", func() (int, string) {
			return do("POST", "/console/api/devices/device:c/revocation", strings.Replace(revoke, "incident:42", "incident:43", 1), b.session, b.csrf, origin)
		}},
		{"revocation-unknown-device", "POST /console/api/devices/{id}/revocation", func() (int, string) {
			return do("POST", "/console/api/devices/device:unknown/revocation", strings.Replace(revoke, "device:c", "device:unknown", 1), b.session, b.csrf, origin)
		}},
	}
	for _, run := range runs {
		t.Run(run.name, func(t *testing.T) { ref.check(t, obs, run.name, run.route, run.run) })
	}
}
