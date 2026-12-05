package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

type memoryStore struct {
	mu       sync.Mutex
	logins   map[string]LoginTransaction
	sessions map[string]Session
	bindings map[string]Binding
	fail     bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		logins:   make(map[string]LoginTransaction),
		sessions: make(map[string]Session),
		bindings: make(map[string]Binding),
	}
}

func (m *memoryStore) failIfSet() error {
	if m.fail {
		return errors.New("test store unavailable")
	}
	return nil
}

func key(issuer, subject string) string {
	return issuer + "\x00" + subject
}

func digestKey(digest []byte) string {
	return string(digest)
}

func (m *memoryStore) PutLogin(ctx context.Context, transaction LoginTransaction) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	m.logins[digestKey(transaction.StateDigest)] = transaction
	return nil
}

func (m *memoryStore) ConsumeLogin(ctx context.Context, stateDigest []byte, now time.Time) (LoginTransaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return LoginTransaction{}, err
	}
	transaction, ok := m.logins[digestKey(stateDigest)]
	if !ok || !now.Before(transaction.ExpiresAt) {
		return LoginTransaction{}, ErrNotFound
	}
	delete(m.logins, digestKey(stateDigest))
	return transaction, nil
}

func (m *memoryStore) CreateSession(ctx context.Context, session Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	m.sessions[digestKey(session.IDDigest)] = session
	return nil
}

func (m *memoryStore) Session(ctx context.Context, idDigest []byte) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return Session{}, err
	}
	session, ok := m.sessions[digestKey(idDigest)]
	if !ok {
		return Session{}, ErrNotFound
	}
	return session, nil
}

func (m *memoryStore) TouchSession(ctx context.Context, idDigest []byte, now, idleExpires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	session, ok := m.sessions[digestKey(idDigest)]
	if !ok || session.RevokedAt != nil || !now.Before(session.AbsoluteExpiresAt) || !now.Before(session.IdleExpiresAt) {
		return ErrNotFound
	}
	session.LastSeenAt = now
	session.IdleExpiresAt = idleExpires
	m.sessions[digestKey(idDigest)] = session
	return nil
}

func (m *memoryStore) RevokeSession(ctx context.Context, idDigest []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	session, ok := m.sessions[digestKey(idDigest)]
	if !ok {
		return nil
	}
	if session.RevokedAt == nil {
		session.RevokedAt = &now
	}
	m.sessions[digestKey(idDigest)] = session
	return nil
}

func (m *memoryStore) Binding(ctx context.Context, issuer, subject string) (Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return Binding{}, err
	}
	binding, ok := m.bindings[key(issuer, subject)]
	if !ok {
		return Binding{}, ErrNotFound
	}
	return binding, nil
}

func (m *memoryStore) UpsertBinding(ctx context.Context, binding Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	existing, ok := m.bindings[key(binding.Issuer, binding.Subject)]
	if ok {
		binding.CreatedAt = existing.CreatedAt
	}
	if existing.Role != binding.Role {
		for id, session := range m.sessions {
			if session.Issuer == binding.Issuer && session.Subject == binding.Subject && session.RevokedAt == nil {
				now := binding.UpdatedAt
				session.RevokedAt = &now
				m.sessions[id] = session
			}
		}
	}
	m.bindings[key(binding.Issuer, binding.Subject)] = binding
	return nil
}

func (m *memoryStore) Bindings(ctx context.Context, issuer string) ([]Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return nil, err
	}
	bindings := make([]Binding, 0)
	for _, binding := range m.bindings {
		if binding.Issuer == issuer {
			bindings = append(bindings, binding)
		}
	}
	return bindings, nil
}

func (m *memoryStore) RevokeSubjectSessions(ctx context.Context, issuer, subject string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failIfSet(); err != nil {
		return err
	}
	for id, session := range m.sessions {
		if session.Issuer == issuer && session.Subject == subject && session.RevokedAt == nil {
			session.RevokedAt = &now
			m.sessions[id] = session
		}
	}
	return nil
}

func (m *memoryStore) removeBinding(issuer, subject string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.bindings, key(issuer, subject))
}

func (m *memoryStore) setFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fail
}

type stubProvider struct{}

func (stubProvider) AuthCodeURL(ctx context.Context, state, nonce, codeVerifier string) (string, error) {
	return "https://id.example.test/authorize", nil
}

func (stubProvider) Exchange(ctx context.Context, code, codeVerifier, nonce string) (Identity, error) {
	return Identity{}, errors.New("not used")
}

func newMiddlewareService(t *testing.T) (*Service, *memoryStore, *testClock, *bytes.Buffer) {
	t.Helper()
	store := newMemoryStore()
	clock := &testClock{now: time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)}
	var logs bytes.Buffer
	service, err := NewService(Config{
		Issuer:       "https://id.example.test",
		PublicOrigin: "https://console.example.test",
		Store:        store,
		Provider:     stubProvider{},
		Now:          clock.Now,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, store, clock, &logs
}

func addSession(t *testing.T, store *memoryStore, clock *testClock, subject string, role Role) (string, string) {
	t.Helper()
	issuer := "https://id.example.test"
	now := clock.Now()
	if err := store.UpsertBinding(context.Background(), Binding{Issuer: issuer, Subject: subject, Role: role, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	sessionID, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(context.Background(), Session{
		IDDigest:          digest(sessionID),
		CSRFToken:         csrf,
		Issuer:            issuer,
		Subject:           subject,
		Role:              role,
		CreatedAt:         now,
		AuthenticatedAt:   now,
		LastSeenAt:        now,
		IdleExpiresAt:     now.Add(15 * time.Minute),
		AbsoluteExpiresAt: now.Add(8 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return sessionID, csrf
}

func newTestServer(t *testing.T, service *Service) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	service.Register(mux)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func request(t *testing.T, client *http.Client, target, method, body string, headers map[string]string, sessionID string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	if sessionID != "" {
		req.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: sessionID})
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func TestMiddlewareRejectsUnauthenticatedExpiredAndWrongScope(t *testing.T) {
	service, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, service)
	viewerID, viewerCSRF := addSession(t, store, clock, "viewer-1", RoleViewer)
	adminID, adminCSRF := addSession(t, store, clock, "admin-1", RoleAdmin)
	client := noRedirectClient()

	response := request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, "")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous console status=%d", response.StatusCode)
	}
	if location := response.Header.Get("Location"); location != "" {
		t.Fatalf("anonymous console location=%q", location)
	}
	response.Body.Close()

	response = request(t, client, server.URL+"/admin/role-bindings", http.MethodGet, "", map[string]string{"Accept": "application/json"}, "")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous admin status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, viewerID)
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("viewer console status=%d cache=%q", response.StatusCode, response.Header.Get("Cache-Control"))
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !strings.Contains(string(body), "viewer-1") || !strings.Contains(string(body), "viewer") {
		t.Fatalf("viewer console body=%s", body)
	}

	response = request(t, client, server.URL+"/admin/role-bindings", http.MethodGet, "", map[string]string{
		"Accept":           "application/json",
		"X-Forwarded-User": "admin-1",
		"X-Device-Id":      "device-admin",
		"Authorization":    "Bearer fake-token",
	}, viewerID)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("forged header admin status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = request(t, client, server.URL+"/admin/role-bindings", http.MethodGet, "", map[string]string{"Accept": "application/json"}, adminID)
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("admin list status=%d cache=%q", response.StatusCode, response.Header.Get("Cache-Control"))
	}
	adminBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !strings.Contains(string(adminBody), `"issuer":"https://id.example.test"`) {
		t.Fatalf("admin list body=%s", adminBody)
	}

	// Roles come from GitHub team membership; there is no role mutation route.
	response = request(t, client, server.URL+"/admin/role-bindings", http.MethodPost,
		`{"subject":"new-admin","role":"admin"}`,
		map[string]string{"Accept": "application/json", "Content-Type": "application/json", "Origin": "https://console.example.test", "X-CSRF-Token": adminCSRF}, adminID)
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("role mutation status=%d", response.StatusCode)
	}
	response.Body.Close()
	_ = viewerCSRF
}

func readBody(response *http.Response) string {
	body, _ := io.ReadAll(response.Body)
	return string(body)
}

func TestSessionExpiryAndRoleRevocation(t *testing.T) {
	service, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, service)
	client := noRedirectClient()

	id, _ := addSession(t, store, clock, "idle-user", RoleViewer)
	clock.Advance(14*time.Minute + 59*time.Second)
	response := request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("session before idle expiry status=%d", response.StatusCode)
	}
	response.Body.Close()
	clock.Advance(15 * time.Minute)
	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session at idle expiry status=%d", response.StatusCode)
	}
	response.Body.Close()

	absoluteID, _ := addSession(t, store, clock, "absolute-user", RoleViewer)
	for elapsed := time.Duration(0); elapsed < 7*time.Hour+50*time.Minute; elapsed += 10 * time.Minute {
		clock.Advance(10 * time.Minute)
		response = request(t, client, server.URL+"/auth/session", http.MethodGet, "", map[string]string{"Accept": "application/json"}, absoluteID)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("session at %s status=%d", elapsed+10*time.Minute, response.StatusCode)
		}
		response.Body.Close()
	}
	clock.Advance(10 * time.Minute)
	response = request(t, client, server.URL+"/auth/session", http.MethodGet, "", map[string]string{"Accept": "application/json"}, absoluteID)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session at absolute expiry status=%d", response.StatusCode)
	}
	response.Body.Close()

	revokedID, _ := addSession(t, store, clock, "removed-user", RoleViewer)
	store.removeBinding("https://id.example.test", "removed-user")
	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, revokedID)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("removed role status=%d", response.StatusCode)
	}
	response.Body.Close()
	if err := store.UpsertBinding(context.Background(), Binding{Issuer: "https://id.example.test", Subject: "removed-user", Role: RoleViewer}); err != nil {
		t.Fatal(err)
	}
	response = request(t, client, server.URL+"/auth/session", http.MethodGet, "", nil, revokedID)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("restored binding revived revoked session: status=%d", response.StatusCode)
	}
	response.Body.Close()

	changedID, _ := addSession(t, store, clock, "changed-user", RoleViewer)
	changed, _ := store.Binding(context.Background(), "https://id.example.test", "changed-user")
	changed.Role = RoleAdmin
	if err := store.UpsertBinding(context.Background(), changed); err != nil {
		t.Fatal(err)
	}
	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, changedID)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale role session gained new authority: status=%d", response.StatusCode)
	}
	response.Body.Close()
}

func TestCSRFOriginAndLogoutRevocation(t *testing.T) {
	service, store, clock, logs := newMiddlewareService(t)
	server := newTestServer(t, service)
	client := noRedirectClient()
	id, csrf := addSession(t, store, clock, "viewer-1", RoleViewer)

	response := request(t, client, server.URL+"/auth/logout", http.MethodPost, "", map[string]string{"Accept": "text/html"}, "")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous HTML mutation status=%d", response.StatusCode)
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/auth/logout", http.MethodPost, "_csrf="+csrf, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, id)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without origin status=%d logs=%s", response.StatusCode, logs.String())
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/auth/logout", http.MethodPost, "_csrf="+csrf, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://attacker.example"}, id)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("logout with foreign origin status=%d", response.StatusCode)
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/auth/logout", http.MethodPost, "_csrf=wrong", map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.test"}, id)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("logout with wrong csrf status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = request(t, client, server.URL+"/auth/logout", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout status=%d", response.StatusCode)
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET logout invalidated session: status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = request(t, client, server.URL+"/auth/logout", http.MethodPost, "_csrf="+csrf, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.test"}, id)
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/signed-out" {
		t.Fatalf("logout status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	if !strings.Contains(strings.Join(response.Header.Values("Set-Cookie"), "\n"), defaultSessionCookie+"=;") {
		t.Fatalf("logout did not clear cookie: %v", response.Header.Values("Set-Cookie"))
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/auth/session", http.MethodGet, "", map[string]string{"Accept": "application/json"}, id)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed session status=%d", response.StatusCode)
	}
	response.Body.Close()
}

func TestStoreOutageFailsClosed(t *testing.T) {
	service, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, service)
	client := noRedirectClient()
	id, _ := addSession(t, store, clock, "viewer-1", RoleViewer)
	store.setFail(true)
	response := request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("store outage status=%d", response.StatusCode)
	}
	response.Body.Close()
	response = request(t, client, server.URL+"/auth/login", http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("login store outage status=%d", response.StatusCode)
	}
	response.Body.Close()
	store.setFail(false)
	response = request(t, client, server.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "text/html"}, id)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("session after store recovery status=%d", response.StatusCode)
	}
	response.Body.Close()
}

type recordingTransport struct {
	base      http.RoundTripper
	mu        sync.Mutex
	responses []http.Header
}

func (r *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := r.base.RoundTrip(request)
	if response != nil {
		r.mu.Lock()
		r.responses = append(r.responses, response.Header.Clone())
		r.mu.Unlock()
	}
	return response, err
}

func (r *recordingTransport) setCookies() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var cookies []string
	for _, header := range r.responses {
		cookies = append(cookies, header.Values("Set-Cookie")...)
	}
	return cookies
}

func testTLSClient(base http.RoundTripper) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:       jar,
		Transport: base,
		Timeout:   10 * time.Second,
	}
}

func testTLSRoots(app, issuer *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(app.Certificate())
	pool.AddCert(issuer.Certificate())
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

const (
	testGitHubOrg  = "acme"
	testGitHubTeam = "console-admins"
)

func newGitHubTestBed(t *testing.T) (*Service, *fakeGitHub, *httptest.Server, *bytes.Buffer, *testClock, *http.Transport) {
	t.Helper()
	fake := newFakeGitHub(t, "console-client", "client-secret", testGitHubOrg, testGitHubTeam)
	store := newMemoryStore()
	clock := &testClock{now: time.Now().UTC()}
	var logs bytes.Buffer
	mux := http.NewServeMux()
	app := httptest.NewTLSServer(mux)
	t.Cleanup(app.Close)
	base := &http.Transport{TLSClientConfig: testTLSRoots(app, fake.server)}
	provider := NewGitHubProvider(GitHubConfig{
		ClientID:     "console-client",
		ClientSecret: "client-secret",
		RedirectURL:  app.URL + "/auth/callback",
		Org:          testGitHubOrg,
		AdminTeam:    testGitHubTeam,
		WebURL:       fake.URL(),
		APIURL:       fake.URL(),
		HTTPClient:   &http.Client{Transport: base, Timeout: 10 * time.Second},
		Now:          clock.Now,
	})
	service, err := NewService(Config{
		Issuer:       GitHubIssuer,
		PublicOrigin: app.URL,
		Store:        store,
		Provider:     provider,
		RequiredAMR:  "mfa",
		Now:          clock.Now,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	service.Register(mux)
	return service, fake, app, &logs, clock, base
}

type sessionBody struct {
	Issuer    string `json:"issuer"`
	Subject   string `json:"subject"`
	Role      string `json:"role"`
	CSRFToken string `json:"csrf_token"`
}

func readSession(t *testing.T, client *http.Client, app string) (int, sessionBody) {
	t.Helper()
	response, err := client.Get(app + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body sessionBody
	if response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
	}
	return response.StatusCode, body
}

// consoleSignIn runs the browser sign-in flow end to end. The callback lands on
// an admin-only JSON route because /console itself is served by the external
// UI origin in production, not by the controller.
func consoleSignIn(t *testing.T, client *http.Client, app string) (int, string) {
	t.Helper()
	response, err := client.Get(app + "/auth/login?return_to=/admin/role-bindings")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode, readBody(response)
}

func TestGitHubTeamMemberWith2FASignsInAsAdmin(t *testing.T) {
	service, fake, app, logs, _, base := newGitHubTestBed(t)
	store := service.store.(*memoryStore)
	recorder := &recordingTransport{base: base}
	client := testTLSClient(recorder)

	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusOK {
		t.Fatalf("login flow status=%d body=%s logs=%s", status, body, logs.String())
	}
	if !strings.Contains(body, `"subject":"1001"`) || !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("role bindings body=%s", body)
	}
	// The console view is the browser's data contract: JSON with the signed-in
	// subject, never a server-rendered page.
	view := request(t, client, app.URL+"/console/api/views", http.MethodGet, "", map[string]string{"Accept": "application/json"}, "")
	viewBody := readBody(view)
	view.Body.Close()
	if view.StatusCode != http.StatusOK || view.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(viewBody, `"Subject":"1001"`) || !strings.Contains(viewBody, `"Role":"admin"`) {
		t.Fatalf("console view status=%d cache=%q body=%s", view.StatusCode, view.Header.Get("Cache-Control"), viewBody)
	}
	joinedCookies := strings.Join(recorder.setCookies(), "\n")
	if !strings.Contains(joinedCookies, defaultSessionCookie+"=") || !strings.Contains(joinedCookies, "Secure") ||
		!strings.Contains(joinedCookies, "HttpOnly") || !strings.Contains(joinedCookies, "SameSite=Lax") || strings.Contains(joinedCookies, "Domain=") {
		t.Fatalf("session cookie attributes: %s", joinedCookies)
	}
	// The subject is the numeric GitHub user ID, never the renameable login.
	status, session := readSession(t, client, app.URL)
	if status != http.StatusOK || session.Issuer != GitHubIssuer || session.Subject != "1001" || session.Role != "admin" || session.CSRFToken == "" {
		t.Fatalf("session status=%d body=%+v", status, session)
	}
	if binding, err := store.Binding(context.Background(), GitHubIssuer, "1001"); err != nil || binding.Role != RoleAdmin {
		t.Fatalf("binding=%+v err=%v", binding, err)
	}
	response := request(t, client, app.URL+"/admin/role-bindings", http.MethodGet, "", map[string]string{"Accept": "application/json"}, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin read status=%d", response.StatusCode)
	}
	response.Body.Close()
	sessionCookie := findCookie(client.Jar.Cookies(mustParse(t, app.URL)), defaultSessionCookie)

	logoutClient := &http.Client{Jar: client.Jar, Transport: client.Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response = request(t, logoutClient, app.URL+"/auth/logout", http.MethodPost, "_csrf="+session.CSRFToken,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": app.URL}, "")
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
	response.Body.Close()
	if status, _ := readSession(t, client, app.URL); status != http.StatusUnauthorized {
		t.Fatalf("session after logout status=%d", status)
	}

	joined := logs.String()
	for _, secret := range []string{fake.LastCode(), fake.LastToken(), session.CSRFToken, sessionCookie.Value, "client-secret"} {
		if secret == "" || strings.Contains(joined, secret) {
			t.Fatalf("logs contain a reusable secret or a secret is missing: %q", secret)
		}
	}
}

// The service clock moves during the GitHub exchange, as it does in
// production. AuthenticatedAt is stamped after the callback began.
func TestGitHubSignInSucceedsWhenTheClockMovesDuringExchange(t *testing.T) {
	_, fake, app, logs, clock, base := newGitHubTestBed(t)
	fake.onToken = func() { clock.Advance(time.Second) }
	client := testTLSClient(base)
	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusOK {
		t.Fatalf("sign-in status=%d body=%s logs=%s", status, body, logs.String())
	}
}

func TestGitHubNonMemberIsDeniedAndLosesExistingSessions(t *testing.T) {
	service, fake, app, logs, clock, base := newGitHubTestBed(t)
	store := service.store.(*memoryStore)
	// A former member still holds a session from before their removal.
	now := clock.Now()
	if err := store.UpsertBinding(context.Background(), Binding{Issuer: GitHubIssuer, Subject: "2002", Role: RoleAdmin, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	oldSession, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(context.Background(), Session{IDDigest: digest(oldSession), CSRFToken: "csrf", Issuer: GitHubIssuer, Subject: "2002", Role: RoleAdmin,
		CreatedAt: now, AuthenticatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(15 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	fake.SetUser(fakeGitHubUser{ID: 2002, Login: "former-member", TwoFactor: true, Member: false})
	client := testTLSClient(base)
	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusForbidden {
		t.Fatalf("non-member status=%d body=%s", status, body)
	}
	if cookie := findCookie(client.Jar.Cookies(mustParse(t, app.URL)), defaultSessionCookie); cookie != nil {
		t.Fatalf("non-member received a session cookie: %v", cookie)
	}
	if !strings.Contains(logs.String(), "reason=no_role") {
		t.Fatalf("denial reason not logged: %s", logs.String())
	}
	response := request(t, noFollowJarClient(t, base), app.URL+"/auth/session", http.MethodGet, "", nil, oldSession)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("former member's session status=%d", response.StatusCode)
	}
}

func TestGitHubSignInWithout2FAIsDeniedWhenMFAIsRequired(t *testing.T) {
	service, fake, app, logs, _, base := newGitHubTestBed(t)
	fake.SetUser(fakeGitHubUser{ID: 3003, Login: "no-2fa", TwoFactor: false, Member: true})
	client := testTLSClient(base)
	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusForbidden || !strings.Contains(logs.String(), "reason=mfa_required") {
		t.Fatalf("missing 2FA status=%d body=%s logs=%s", status, body, logs.String())
	}
	if cookie := findCookie(client.Jar.Cookies(mustParse(t, app.URL)), defaultSessionCookie); cookie != nil {
		t.Fatalf("missing 2FA received session cookie: %v", cookie)
	}
	if _, err := service.store.Binding(context.Background(), GitHubIssuer, "3003"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a denied sign-in created a binding: %v", err)
	}
}

// signInSteps runs login and the GitHub authorization without following the
// callback, so a test can tamper with or replay it.
func signInSteps(t *testing.T, client *http.Client, app string) (callbackURL string, loginCookie *http.Cookie) {
	t.Helper()
	response := request(t, client, app+"/auth/login?return_to=/console", http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusFound {
		t.Fatalf("login start status=%d", response.StatusCode)
	}
	authorizeURL := response.Header.Get("Location")
	response.Body.Close()
	loginCookie = findCookie(client.Jar.Cookies(mustParse(t, app)), defaultLoginCookie)
	if loginCookie == nil {
		t.Fatal("login cookie missing before callback")
	}
	response = request(t, client, authorizeURL, http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusFound {
		t.Fatalf("authorize status=%d body=%s", response.StatusCode, readBody(response))
	}
	callbackURL = response.Header.Get("Location")
	response.Body.Close()
	return callbackURL, loginCookie
}

func noFollowJarClient(t *testing.T, base http.RoundTripper) *http.Client {
	return &http.Client{Jar: mustJar(t), Transport: base, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func TestGitHubCallbackRejectsReplay(t *testing.T) {
	_, _, app, _, _, base := newGitHubTestBed(t)
	client := noFollowJarClient(t, base)
	callbackURL, loginCookie := signInSteps(t, client, app.URL)
	response := request(t, client, callbackURL, http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback status=%d body=%s", response.StatusCode, readBody(response))
	}
	response.Body.Close()
	client.Jar.SetCookies(mustParse(t, app.URL), []*http.Cookie{loginCookie})
	replay := request(t, client, callbackURL, http.MethodGet, "", map[string]string{}, "")
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback status=%d", replay.StatusCode)
	}
	replay.Body.Close()
}

func TestFailedTokenExchangeDoesNotLogCode(t *testing.T) {
	_, _, app, logs, _, base := newGitHubTestBed(t)
	client := noFollowJarClient(t, base)
	callbackURL, _ := signInSteps(t, client, app.URL)
	tampered := strings.Replace(callbackURL, "code=", "code=invalid-code", 1)
	response := request(t, client, tampered, http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid code status=%d body=%s", response.StatusCode, readBody(response))
	}
	response.Body.Close()
	if strings.Contains(logs.String(), "invalid-code") {
		t.Fatalf("logs contain authorization code: %s", logs.String())
	}
}

func TestGitHubOutageFailsNewSignInButKeepsExistingSession(t *testing.T) {
	_, fake, app, logs, _, base := newGitHubTestBed(t)
	client := testTLSClient(base)
	if status, _ := readSession(t, client, app.URL); status != http.StatusUnauthorized {
		t.Fatalf("anonymous session status=%d", status)
	}
	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusOK {
		t.Fatalf("sign-in status=%d body=%s logs=%s", status, body, logs.String())
	}
	other := noFollowJarClient(t, base)
	callbackURL, _ := signInSteps(t, other, app.URL)
	fake.server.Close()
	if status, _ := readSession(t, client, app.URL); status != http.StatusOK {
		t.Fatalf("existing session during GitHub outage status=%d", status)
	}
	response := request(t, other, callbackURL, http.MethodGet, "", map[string]string{}, "")
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("new sign-in during GitHub outage status=%d", response.StatusCode)
	}
}

func TestLoginTransactionExpiryAndStateMismatch(t *testing.T) {
	_, _, app, _, clock, base := newGitHubTestBed(t)
	client := noFollowJarClient(t, base)
	callbackURL, _ := signInSteps(t, client, app.URL)
	clock.Advance(5 * time.Minute)
	response := request(t, client, callbackURL, http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired login status=%d", response.StatusCode)
	}
	response.Body.Close()

	callbackURL, _ = signInSteps(t, client, app.URL)
	tampered := strings.Replace(callbackURL, "state=", "state=wrong", 1)
	response = request(t, client, tampered, http.MethodGet, "", map[string]string{}, "")
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered state status=%d", response.StatusCode)
	}
	response.Body.Close()
	if cookie := findCookie(client.Jar.Cookies(mustParse(t, app.URL)), defaultSessionCookie); cookie != nil {
		t.Fatalf("a bad state received a session cookie: %v", cookie)
	}
}

// A GitHub sign-in older than five minutes may read but not change state.
func TestStaleGitHubAdminSessionCannotChangeState(t *testing.T) {
	_, _, app, logs, clock, base := newGitHubTestBed(t)
	client := testTLSClient(base)
	status, body := consoleSignIn(t, client, app.URL)
	if status != http.StatusOK {
		t.Fatalf("sign-in status=%d body=%s", status, body)
	}
	_, session := readSession(t, client, app.URL)
	if session.Role != "admin" {
		t.Fatalf("session=%+v", session)
	}
	clock.Advance(5*time.Minute + time.Second)
	if status, _ := readSession(t, client, app.URL); status != http.StatusOK {
		t.Fatalf("stale session read status=%d", status)
	}
	noFollow := &http.Client{Jar: client.Jar, Transport: client.Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response := request(t, noFollow, app.URL+"/console/devices/device-1/lifecycle", http.MethodPost, "_csrf="+session.CSRFToken,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": app.URL}, "")
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || !strings.Contains(logs.String(), "reason=fresh_authentication_required") {
		t.Fatalf("stale admin mutation status=%d logs=%s", response.StatusCode, logs.String())
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func mustJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

func TestIssuerChangeRejectsPersistedSessions(t *testing.T) {
	service, store, clock, _ := newMiddlewareService(t)
	id, csrf := addSession(t, store, clock, "old-admin", RoleAdmin)
	oldIssuer := service.issuer
	service.issuer = "https://replacement-id.example.test"
	server := newTestServer(t, service)
	for _, path := range []string{"/auth/session", "/console/api/views", "/admin/role-bindings"} {
		response := request(t, noRedirectClient(), server.URL+path, http.MethodGet, "", map[string]string{"Accept": "application/json"}, id)
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized || response.Header.Get("Location") != "" {
			t.Errorf("old issuer session at %s: status=%d location=%q", path, response.StatusCode, response.Header.Get("Location"))
		}
	}
	response := request(t, noRedirectClient(), server.URL+"/console/devices/device-1/lifecycle", http.MethodPost, "_csrf="+csrf, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.test"}, id)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("old issuer session mutation status=%d", response.StatusCode)
	}
	// A denied session must stay revoked if the operator later restores the issuer.
	service.issuer = oldIssuer
	response = request(t, noRedirectClient(), server.URL+"/auth/session", http.MethodGet, "", nil, id)
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("issuer rollback revived session: status=%d", response.StatusCode)
	}
}
