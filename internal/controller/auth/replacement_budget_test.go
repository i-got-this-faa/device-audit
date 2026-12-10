package auth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

type testBudgetLifecycle struct{ webconsole.LifecycleConsole }

func (testBudgetLifecycle) ReplacementBudgetDevice(_ context.Context, id string) (webconsole.SavedLifecycleInputs, string, error) {
	system, repair := 500.0, 80.0
	kind := "storage"
	saved := webconsole.SavedLifecycleInputs{PartCategory: &kind, Inputs: contracts.CostAgeInputsV2{Currency: "INR", ReplacementCostMajor: &system, RepairCostMajor: &repair}}
	if id == "endpoint:browser-a" {
		return saved, "repair", nil
	}
	return saved, "replace", nil
}

func TestReplacementBudgetAdminScenarios(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{})
	s.UseLifecycle(testBudgetLifecycle{})
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:budget", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:budget", RoleAdmin)
	client := noRedirectClient()
	call := func(id, query string, want int) string {
		t.Helper()
		r := request(t, client, server.URL+"/console/api/replacement-budget?"+query, "GET", "", map[string]string{"Accept": "application/json"}, id)
		defer r.Body.Close()
		b := readBody(r)
		if r.StatusCode != want || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d: %s want %d", r.StatusCode, b, want)
		}
		return b
	}
	call("", "currency=INR", 401)
	call(viewer, "currency=INR", 403)
	call(admin, "currency=INR&disposal_minor=500", 400)
	call(admin, "currency=INR&device=endpoint:browser-fixture", 422)
	raw := call(admin, "currency=INR&system_cost_minor=45000&disposal_minor=500&resale_minor=1000", 200)
	if strings.Contains(raw, "endpoint:browser-fixture") {
		t.Fatal("fixture affected budget")
	}
	var answer struct {
		Plan           lifecycle.ReplacementBudget `json:"plan"`
		ReplaceAllNet  *lifecycle.BudgetRange      `json:"replace_all_net"`
		EvidenceLedNet *lifecycle.BudgetRange      `json:"evidence_led_net"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Plan.FleetSize != 2 || answer.Plan.Repair != 1 || answer.Plan.ReplacePercent == nil || *answer.Plan.ReplacePercent != 50 ||
		answer.Plan.CostAvoided == nil || answer.Plan.CostAvoided.Low != 37000 ||
		answer.ReplaceAllNet == nil || answer.ReplaceAllNet.Low != 89000 ||
		answer.EvidenceLedNet == nil || answer.EvidenceLedNet.Low != 52500 {
		t.Fatalf("unexpected report %s", raw)
	}
}
