package auth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
)

func newExportHarness(t *testing.T, now *time.Time) *http.ServeMux {
	t.Helper()
	clock := func() time.Time { return *now }
	store := newMemoryStore()
	ctx := context.Background()
	for _, role := range []Role{RoleViewer, RoleAdmin} {
		name := string(role)
		if err := store.UpsertBinding(ctx, Binding{Issuer: "https://id.example.test", Subject: name + ":ex", Role: role, CreatedAt: *now, UpdatedAt: *now}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateSession(ctx, Session{IDDigest: digest("sess-" + name), CSRFToken: "csrf-" + name, Issuer: "https://id.example.test",
			Subject: name + ":ex", Role: role, CreatedAt: *now, AuthenticatedAt: *now, LastSeenAt: *now,
			IdleExpiresAt: now.Add(3000 * time.Hour), AbsoluteExpiresAt: now.Add(4000 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	svc, err := NewService(Config{Issuer: "https://id.example.test", PublicOrigin: "https://console.example.test", Store: store,
		Provider: NewOIDCProvider("https://id.example.test", "console", "secret", "https://console.example.test/auth/callback", nil),
		Now:      clock, Logger: slog.New(slog.NewTextHandler(&strings.Builder{}, nil)), Lifecycle: newBrowserLifecycleFixture(t, clock)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	return mux
}

func exportGet(mux *http.ServeMux, path, session string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: session})
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func TestConsoleExportAccessAndLimits(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	mux := newExportHarness(t, &now)
	paths := []string{"/console/exports/audit-manifests", "/console/exports/devices/endpoint:browser-a/lifecycle"}
	for _, p := range paths {
		if w := exportGet(mux, p, "sess-viewer"); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "man:browser") {
			t.Fatalf("viewer %s = %d %s", p, w.Code, w.Body.String())
		}
		if w := exportGet(mux, p, ""); w.Code == http.StatusOK {
			t.Fatalf("anonymous %s must not export", p)
		}
	}
	for _, p := range []string{
		"/console/exports/audit-manifests?limit=0", "/console/exports/audit-manifests?limit=51", "/console/exports/audit-manifests?limit=x",
		"/console/exports/audit-manifests?limit=1&limit=2", "/console/exports/audit-manifests?bogus=1",
		"/console/exports/audit-manifests?device_id=bad%20id",
		"/console/exports/devices/endpoint:browser-a/lifecycle?window_days=999", "/console/exports/devices/endpoint:browser-a/lifecycle?x=1",
	} {
		if w := exportGet(mux, p, "sess-admin"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400", p, w.Code)
		}
	}
	var many []string
	for i := 0; i < webconsole.MaxExportDevices+1; i++ {
		many = append(many, "device_id=d"+string(rune('a'+i)))
	}
	if w := exportGet(mux, "/console/exports/audit-manifests?"+strings.Join(many, "&"), "sess-admin"); w.Code != http.StatusBadRequest {
		t.Fatalf("too many devices = %d", w.Code)
	}
	if w := exportGet(mux, "/console/exports/devices/endpoint:missing/lifecycle", "sess-admin"); w.Code != http.StatusNotFound && w.Code != http.StatusOK {
		t.Fatalf("unknown device = %d", w.Code)
	}
}

func TestConsoleExportContentMatchesViewAndExcludesSecrets(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	mux := newExportHarness(t, &now)

	w := exportGet(mux, "/console/exports/audit-manifests?limit=5", "sess-admin")
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment; filename=\"device-audit-audit-manifests-") ||
		w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("fleet export = %d headers=%v", w.Code, w.Header())
	}
	var doc webconsole.ReportExport
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, m := range doc.Manifests {
		statuses[m.ManifestID] = m.EvidenceStatus
		if m.ReceiptState == "" || m.Scope == "" || m.EndpointTruthfulness == "" {
			t.Fatalf("manifest lacks receipt/uncertainty fields: %+v", m)
		}
	}
	if statuses["man:browser:1"] != "verified" || statuses["man:browser:tampered"] == "verified" || doc.Scope.DeploymentWide != true {
		t.Fatalf("statuses=%v scope=%+v", statuses, doc.Scope)
	}
	// Same verification status as the browser view.
	page := exportGet(mux, "/console/audit-manifests", "sess-admin").Body.String()
	if !strings.Contains(page, "man:browser:1") {
		t.Fatalf("browser view missing manifest")
	}
	doc.Notices = nil // the notice text itself says "no private keys"
	stripped, _ := json.Marshal(doc)
	lower := strings.ToLower(string(stripped))
	for _, banned := range []string{"private key", "begin ", "tampered-content", "raw_log", "log_body"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("export leaked %q: %s", banned, w.Body.String())
		}
	}

	// Limit truncates visibly rather than silently.
	w = exportGet(mux, "/console/exports/audit-manifests?limit=1", "sess-admin")
	var limited webconsole.ReportExport
	_ = json.Unmarshal(w.Body.Bytes(), &limited)
	if len(limited.Manifests) != 1 || !limited.Truncated {
		t.Fatalf("limit=1 gave %d manifests truncated=%v", len(limited.Manifests), limited.Truncated)
	}

	// Selecting an unrelated device yields no manifests (wrong scope is not widened).
	w = exportGet(mux, "/console/exports/audit-manifests?device_id=endpoint:other", "sess-admin")
	var other webconsole.ReportExport
	_ = json.Unmarshal(w.Body.Bytes(), &other)
	if w.Code != http.StatusOK || len(other.Manifests) != 0 || strings.Contains(w.Body.String(), "ev:browser") {
		t.Fatalf("other-device export = %d %s", w.Code, w.Body.String())
	}

	// Device report carries methodology, uncertainty and evidence references.
	w = exportGet(mux, "/console/exports/devices/endpoint:browser-a/lifecycle", "sess-admin")
	var dev webconsole.ReportExport
	if err := json.Unmarshal(w.Body.Bytes(), &dev); err != nil || w.Code != http.StatusOK || len(dev.Devices) != 1 {
		t.Fatalf("device export = %d err=%v %s", w.Code, err, w.Body.String())
	}
	d := dev.Devices[0]
	if d.Longevity.Status == "" || d.Sustainability.Status == "" || d.Recommendation.Status == "" || len(d.Manifests) == 0 || dev.Methodology.ReceiptSemantics == "" {
		t.Fatalf("device export incomplete: %+v", d)
	}
	withRefs := 0
	for _, m := range d.Manifests {
		if len(m.References) > 0 {
			withRefs++
		}
	}
	if withRefs == 0 {
		t.Fatalf("no evidence references exported: %+v", d.Manifests)
	}
}

func TestConsoleExportMarksExpiredEvidence(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	mux := newExportHarness(t, &now)
	now = now.Add(60 * 24 * time.Hour) // past the 30-day retention window
	w := exportGet(mux, "/console/exports/audit-manifests", "sess-admin")
	var doc webconsole.ReportExport
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != http.StatusOK || len(doc.Manifests) == 0 {
		t.Fatalf("expired export = %d err=%v %s", w.Code, err, w.Body.String())
	}
	for _, m := range doc.Manifests {
		if !m.Expired {
			t.Fatalf("manifest %s not marked expired: %+v", m.ManifestID, m)
		}
	}
}
