package auth

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type libraryFixture struct{ ComponentStore }

func (libraryFixture) ComponentLibrary(_ context.Context, req c.FleetReliabilityRequestV1) (c.ComponentLibrary, error) {
	rate := 2.0 / 65
	return c.ComponentLibrary{Current: req.ReliabilityWindowV1, Previous: *req.BaselineWindow, Entries: []c.ComponentEntry{
		{ID: strings.Repeat("a", 64), ComponentKey: c.ComponentKey{Type: "storage", Manufacturer: "hp", Model: "drive"}, AcrossMakers: true, Devices: 65, Current: c.ComponentWindow{Observed: 65, ObservedDays: 65, Affected: 2, Rate: &rate},
			Breakdown: []c.ComponentBreakdown{{Manufacturer: "lenovo", Devices: 25, Current: 1}, {Manufacturer: "hp", Devices: 40, Removed: 1, Current: 1}},
			Members:   []c.ComponentDevice{{ID: "device:a", Name: "lab-one", Manufacturer: "hp", Current: true, Installed: false}, {ID: "device:b", Name: "lab-two", Manufacturer: "lenovo", Current: true, Installed: true}}},
		{ID: strings.Repeat("b", 64), ComponentKey: c.ComponentKey{Type: "memory", Manufacturer: "hp", Model: "ram"}, Breakdown: []c.ComponentBreakdown{{Manufacturer: "hp", Devices: 2}}, Devices: 2},
	}}, nil
}

func TestComponentLibraryViewer(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.components = libraryFixture{}
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:components", RoleViewer)
	get := func(query string, want int) string {
		t.Helper()
		resp := request(t, noRedirectClient(), server.URL+"/console/api/component-library?"+query, "GET", "", nil, viewer)
		defer resp.Body.Close()
		body := readBody(resp)
		if resp.StatusCode != want {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, body)
		}
		return body
	}
	filtered := get("type=storage&component_maker=HP&device_maker=lenovo&fails_across_makers=true", 200)
	if !strings.Contains(filtered, `"devices":65`) || strings.Contains(filtered, "lab-one") || !strings.Contains(filtered, `"total":1`) {
		t.Fatal(filtered)
	}
	if body := get("id="+strings.Repeat("a", 64), 200); !strings.Contains(body, "lab-one") {
		t.Fatal(body)
	}
	if body := get("sort=-devices&limit=1&offset=1", 200); !strings.Contains(body, `"devices":2`) || strings.Contains(body, "storage") {
		t.Fatal(body)
	}
	get("id="+strings.Repeat("c", 64), 404)
	get("type=storage&type=memory", 400)
}

type manualTestStore struct {
	libraryFixture
	mu      sync.Mutex
	subject string
	amount  int64
}

func (m *manualTestStore) SetManualPrice(_ context.Context, id, market string, amount int64, note, issuer, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.amount = amount
	m.subject = subject
	return nil
}
func (m *manualTestStore) RemoveManualPrice(_ context.Context, id, market string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.amount = 0
	return nil
}
func (m *manualTestStore) ComponentPrice(_ context.Context, key c.ComponentKey, market string) (pricing.FleetPart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var p pricing.FleetPart
	if m.amount > 0 {
		p.Manual = &pricing.ManualPrice{Market: market, AmountMinor: m.amount, SetAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), Note: "internal note"}
	}
	return p, nil
}

func TestManualComponentPriceAccess(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	fixture := &manualTestStore{}
	s.components = fixture
	server := newTestServer(t, s)
	viewer, vcsrf := addSession(t, store, clock, "viewer:components", RoleViewer)
	admin, csrf := addSession(t, store, clock, "admin:components", RoleAdmin)
	const origin = "https://console.example.test"
	post := func(path, cookie, token, site, body string, want int) {
		t.Helper()
		resp := request(t, noRedirectClient(), server.URL+"/console/api/component-library/price"+path, "POST", body, map[string]string{"Content-Type": "application/json", "Origin": site, "X-CSRF-Token": token}, cookie)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, readBody(resp))
		}
	}
	key := `{"id":"` + strings.Repeat("a", 64) + `","market":"US"`
	save := key + `,"amount_minor":1250}`
	remove := key + `}`
	post("", viewer, vcsrf, origin, save, 403)
	post("", admin, "bad", origin, save, 403)
	post("", admin, csrf, "https://other.example.test", save, 403)
	post("", admin, csrf, origin, key+`,"amount_minor":0}`, 400)
	post("", admin, csrf, origin, save, 204)
	post("/remove", viewer, vcsrf, origin, remove, 403)
	if fixture.amount != 1250 || fixture.subject != "admin:components" {
		t.Fatalf("saved %d by %s", fixture.amount, fixture.subject)
	}
	resp := request(t, noRedirectClient(), server.URL+"/console/api/component-library?id="+strings.Repeat("a", 64)+"&market=US", "GET", "", nil, viewer)
	body := readBody(resp)
	resp.Body.Close()
	if !strings.Contains(body, `"provider":"manual"`) || strings.Contains(body, "internal note") {
		t.Fatal(body)
	}
	post("/remove", admin, csrf, origin, remove, 204)
	if fixture.amount != 0 {
		t.Fatal("price remained")
	}
}
