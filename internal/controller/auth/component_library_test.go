package auth

import (
	"context"
	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"strings"
	"testing"
)

type libraryFixture struct{ ComponentStore }

func (libraryFixture) ComponentLibrary(_ context.Context, req c.FleetReliabilityRequestV1) (c.ComponentLibrary, error) {
	return c.ComponentLibrary{Current: req.ReliabilityWindowV1, Previous: *req.BaselineWindow, Entries: []c.ComponentEntry{
		{ID: strings.Repeat("a", 64), ComponentKey: c.ComponentKey{Type: "storage", Manufacturer: "hp", Model: "drive"}, AcrossMakers: true, Devices: 65,
			Breakdown: []c.ComponentBreakdown{{Manufacturer: "lenovo"}, {Manufacturer: "hp"}}, Members: []c.ComponentDevice{{ID: "device:a", Name: "lab-one"}}},
		{ID: strings.Repeat("b", 64), ComponentKey: c.ComponentKey{Type: "memory", Manufacturer: "hp"}, Devices: 2},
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
