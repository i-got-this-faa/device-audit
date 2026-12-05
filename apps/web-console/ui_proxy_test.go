package webconsole

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestNewConsoleUIValidatesOrigin(t *testing.T) {
	valid := []string{"http://127.0.0.1:3000", "https://console.internal", "http://localhost:3000/"}
	for _, origin := range valid {
		handler, err := NewConsoleUI(origin)
		if err != nil || handler == nil {
			t.Fatalf("origin %q rejected: %v", origin, err)
		}
	}
	for _, origin := range []string{
		"ftp://console.internal", "not a url", "http://user:pass@console.internal",
		"http://console.internal/console", "http://console.internal?a=1", "http://console.internal#f",
	} {
		handler, err := NewConsoleUI(origin)
		if err == nil || handler != nil {
			t.Fatalf("origin %q accepted: %v", origin, err)
		}
	}
	handler, err := NewConsoleUI("")
	if err != nil || handler != nil {
		t.Fatalf("an unset origin must produce no handler: %v %v", handler, err)
	}
}

// consoleUIFixture serves a private UI process that records what the proxy
// forwarded and answers with headers a real UI must not control.
func consoleUIFixture(t *testing.T) (*httptest.Server, *sync.Map) {
	t.Helper()
	var seen sync.Map
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.Path, r)
		w.Header().Set("Set-Cookie", "upstream=secret; Path=/")
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>console</title>"))
	}))
	t.Cleanup(upstream.Close)
	return upstream, &seen
}

func registerUITestMux(t *testing.T, origin string) *http.ServeMux {
	t.Helper()
	consoleUI, err := NewConsoleUI(origin)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterConsoleUI(mux, consoleUI)
	return mux
}

func TestConsoleUIProxyIsolation(t *testing.T) {
	upstream, seen := consoleUIFixture(t)
	mux := registerUITestMux(t, upstream.URL)

	// A signed-in browser session must not reach the private UI process.
	request, err := http.NewRequest(http.MethodGet, "http://controller.example.test/console/devices", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: "session-secret"})
	request.Header.Set("Authorization", "Bearer ops-token")
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("shell status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	stored, _ := seen.Load("/console/devices")
	forwarded, ok := stored.(*http.Request)
	if !ok || forwarded == nil {
		t.Fatal("the UI process saw no request")
	}
	if cookie, err := forwarded.Cookie("__Host-device-audit-session"); err == nil || cookie != nil {
		t.Fatalf("a session cookie reached the UI process: %v", cookie)
	}
	if auth := forwarded.Header.Get("Authorization"); auth != "" {
		t.Fatalf("an Authorization header reached the UI process: %q", auth)
	}
	if host := forwarded.Header.Get("X-Forwarded-Host"); host != "controller.example.test" {
		t.Fatalf("X-Forwarded-Host=%q", host)
	}

	response := recorder.Result()
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("the UI process set cookies on the controller origin: %v", cookies)
	}

	// The controller owns the response policy; the upstream policy is dropped.
	policy := response.Header.Get("Content-Security-Policy")
	if policy == "" || strings.Contains(policy, "default-src *") {
		t.Fatalf("upstream policy survived: %q", policy)
	}
	if response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("X-Frame-Options") != "DENY" ||
		response.Header.Get("Referrer-Policy") != "strict-origin" {
		t.Fatalf("shell security headers missing: %v", response.Header)
	}

	// The nonce the policy pins is the one the UI process read.
	nonce := forwarded.Header.Get("X-Nonce")
	if nonce == "" || !strings.Contains(policy, "'nonce-"+nonce+"'") {
		t.Fatalf("policy %q does not pin the forwarded nonce %q", policy, nonce)
	}
	if !strings.HasPrefix(policy, "default-src 'none'") {
		t.Fatalf("policy is not default-deny: %q", policy)
	}
}

func TestConsoleUIShellRoutes(t *testing.T) {
	upstream, seen := consoleUIFixture(t)
	mux := registerUITestMux(t, upstream.URL)

	// Data, exports and assets stay on the controller origin.
	for _, path := range []string{"/console/api/views", "/console/api/devices", "/console/exports/audit-manifests", "/console/assets/console.css"} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://controller.example.test"+path, nil))
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s was proxied: %d", path, recorder.Code)
		}
		if _, proxied := seen.Load(path); proxied {
			t.Fatalf("%s reached the UI process", path)
		}
	}

	// Compiled assets are cached public content and carry no inline policy.
	for _, path := range []string{"/_next/static/chunk.js", "/favicon.ico"} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://controller.example.test"+path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, recorder.Code)
		}
		if recorder.Header().Get("Content-Security-Policy") != "" {
			t.Fatalf("%s carries a document policy", path)
		}
		if _, served := seen.Load(path); !served {
			t.Fatalf("%s was not served by the UI process", path)
		}
	}

	// The shell is read-only: mutations never reach the UI process.
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "http://controller.example.test/console", strings.NewReader("x=1")))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /console = %d", recorder.Code)
	}

	// Each document draws a fresh nonce.
	nonces := map[string]bool{}
	for range 2 {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://controller.example.test/console", nil))
		var nonce string
		for _, field := range strings.Fields(recorder.Header().Get("Content-Security-Policy")) {
			if n, ok := strings.CutPrefix(field, "'nonce-"); ok {
				nonce = strings.TrimSuffix(n, "'")
				break
			}
		}
		if nonce == "" || nonces[nonce] {
			t.Fatalf("nonce reuse or missing: %q", nonce)
		}
		nonces[nonce] = true
	}
}

func TestConsoleUIUnknownAPIPathsStayOnTheController(t *testing.T) {
	// The API namespace answers GET with 404 from the page shell, and an
	// unknown mutation meets the GET-only shell pattern and is refused with
	// 405. Neither reaches the UI process, so a removed endpoint such as the
	// old model approval cannot be mistaken for a live route.
	upstream, seen := consoleUIFixture(t)
	mux := registerUITestMux(t, upstream.URL)
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/console/api/models/synthetic.1/approval", http.StatusNotFound},
		{http.MethodPost, "/console/api/models/synthetic.1/approval", http.StatusMethodNotAllowed},
		{http.MethodPut, "/console/api/models/synthetic.1/approval", http.StatusMethodNotAllowed},
	} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(c.method, "http://controller.example.test"+c.path, nil))
		if recorder.Code != c.want {
			t.Fatalf("%s %s = %d, want %d", c.method, c.path, recorder.Code, c.want)
		}
		if _, proxied := seen.Load(c.path); proxied {
			t.Fatalf("%s %s reached the UI process", c.method, c.path)
		}
	}
}

func TestConsoleUIUnavailableStates(t *testing.T) {
	// Without a configured origin the shell says so instead of guessing.
	mux := registerUITestMux(t, "")
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://controller.example.test/console", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured shell = %d", recorder.Code)
	}

	// A down UI process is a gateway error, never a fallback page.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		panic("unreachable")
	}))
	url := down.URL
	down.Close()
	mux = registerUITestMux(t, url)
	recorder = httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://controller.example.test/console", nil))
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("unreachable UI = %d", recorder.Code)
	}
}
