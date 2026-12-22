package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type namedDevicesWrapper struct {
	webconsole.DeviceReader
	names map[string]string
}

func (w namedDevicesWrapper) DeviceStates(ctx context.Context, after string, limit int) (contracts.DeviceStatePageV1, error) {
	page, err := w.DeviceReader.DeviceStates(ctx, after, limit)
	if err != nil {
		return page, err
	}
	for i := range page.Devices {
		if name, ok := w.names[page.Devices[i].DeviceID]; ok {
			page.Devices[i].Name = name
		}
	}
	return page, nil
}

func (w namedDevicesWrapper) DeviceState(ctx context.Context, id string) (contracts.DeviceStateV1, error) {
	state, err := w.DeviceReader.DeviceState(ctx, id)
	if err != nil {
		return state, err
	}
	if name, ok := w.names[state.DeviceID]; ok {
		state.Name = name
	}
	return state, nil
}

func (w namedDevicesWrapper) LatestDeviceInventory(ctx context.Context, id string) (contracts.InventoryRecordV1, bool, error) {
	if r, ok := w.DeviceReader.(webconsole.DeviceInventoryReader); ok {
		return r.LatestDeviceInventory(ctx, id)
	}
	return contracts.InventoryRecordV1{}, false, nil
}

func (w namedDevicesWrapper) LatestDeviceInventories(ctx context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	if r, ok := w.DeviceReader.(webconsole.DeviceInventoryReader); ok {
		return r.LatestDeviceInventories(ctx, ids)
	}
	return map[string]contracts.InventoryRecordV1{}, nil
}

func TestDeviceNamesOnConditionPlanBudgetAssistantAndPartPrices(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	const (
		namedID   = "endpoint:browser-a"
		unnamedID = "endpoint:browser-b"
		devName   = "lab-alpha-01"
	)
	baseDevices := assistantTestDevices{&browserDevices{observed: map[string]time.Duration{}}}
	s.UseDevices(namedDevicesWrapper{
		DeviceReader: baseDevices,
		names:        map[string]string{namedID: devName},
	})
	s.UseLifecycle(testBudgetLifecycle{newBrowserLifecycleFixture(t, clock.Now)})

	var seenSummary []assistant.FleetSummary
	s.assistant = fleetAssistantFunc(func(_ context.Context, _ string, summary assistant.FleetSummary) (assistant.Explanation, error) {
		seenSummary = append(seenSummary, summary)
		return assistant.Explanation{Text: "Checked readings."}, nil
	})
	stubPricing := &stubPartPricing{
		markets: []string{"US"},
		result: pricing.SearchResult{
			Provider: "ebay", Market: "US", Currency: "USD", CheckedAt: clock.Now(),
			Leads: []pricing.Lead{
				{Title: "Dell ABC-123", Seller: "s1", URL: "https://example.com/1", Currency: "USD", PriceMinor: 4000, Condition: "new"},
			},
		},
	}
	s.pricing = stubPricing
	s.fleetParts = &scopedFleetParts{
		byDevice: map[string][]pricing.FleetPart{
			namedID:   {{PublicPart: pricing.PublicPart{Manufacturer: "Dell", PartNumber: "ABC-123"}, Type: "storage", Devices: 1}},
			unnamedID: {{PublicPart: pricing.PublicPart{Manufacturer: "Dell", PartNumber: "ABC-123"}, Type: "storage", Devices: 1}},
		},
	}

	server := newTestServer(t, s)
	admin, adminCSRF := addSession(t, store, clock, "admin:names", RoleAdmin)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:names", RoleViewer)
	client := noRedirectClient()

	// 1. Condition plan carries device_name for named devices and omits it for unnamed devices.
	res := request(t, client, server.URL+"/console/api/condition-plan", "GET", "", map[string]string{"Accept": "application/json"}, viewer)
	body := readBody(res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("condition-plan status=%d body=%s", res.StatusCode, body)
	}
	var plan contracts.ConditionPlanV1
	if err := json.Unmarshal([]byte(body), &plan); err != nil {
		t.Fatal(err)
	}
	foundNamed, foundUnnamed := false, false
	for _, d := range plan.Devices {
		switch d.DeviceID {
		case namedID:
			foundNamed = true
			if d.DeviceName != devName {
				t.Fatalf("condition-plan named device got %q, want %q", d.DeviceName, devName)
			}
		case unnamedID:
			foundUnnamed = true
			if d.DeviceName != "" {
				t.Fatalf("condition-plan unnamed device got %q, want empty", d.DeviceName)
			}
		}
	}
	if !foundNamed || !foundUnnamed {
		t.Fatalf("condition-plan missing test devices: named=%v unnamed=%v", foundNamed, foundUnnamed)
	}

	// 2. Replacement budget carries DeviceName on plan.Devices and top-level device_names map.
	res = request(t, client, server.URL+"/console/api/replacement-budget?currency=USD&device="+url.QueryEscape(namedID)+"&device="+url.QueryEscape(unnamedID), "GET", "", map[string]string{"Accept": "application/json"}, admin)
	body = readBody(res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("replacement-budget status=%d body=%s", res.StatusCode, body)
	}
	var budgetResp struct {
		DeviceNames map[string]string `json:"device_names"`
		Plan        struct {
			Devices []struct {
				DeviceID   string `json:"DeviceID"`
				DeviceName string `json:"DeviceName"`
			} `json:"Devices"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(body), &budgetResp); err != nil {
		t.Fatal(err)
	}
	if budgetResp.DeviceNames[namedID] != devName {
		t.Fatalf("replacement-budget device_names[%s] = %q, want %q", namedID, budgetResp.DeviceNames[namedID], devName)
	}
	if _, exists := budgetResp.DeviceNames[unnamedID]; exists {
		t.Fatalf("replacement-budget device_names should omit unnamed device: %+v", budgetResp.DeviceNames)
	}
	for _, d := range budgetResp.Plan.Devices {
		if d.DeviceID == namedID && d.DeviceName != devName {
			t.Fatalf("plan device %s got name %q, want %q", d.DeviceID, d.DeviceName, devName)
		}
		if d.DeviceID == unnamedID && d.DeviceName != "" {
			t.Fatalf("plan device %s got name %q, want empty", d.DeviceID, d.DeviceName)
		}
	}

	// 3. Fleet assistant returns device_name in console JSON but NEVER sends it to the LLM provider.
	res = request(t, client, server.URL+"/console/api/assistant", "POST",
		`{"question":"What is wrong?","device_id":"`+namedID+`"}`,
		map[string]string{"Accept": "application/json", "Content-Type": "application/json", "Origin": "https://console.example.test", "X-CSRF-Token": viewerCSRF},
		viewer)
	body = readBody(res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("assistant status=%d body=%s", res.StatusCode, body)
	}
	var assistantResp struct {
		DeviceName string `json:"device_name"`
	}
	if err := json.Unmarshal([]byte(body), &assistantResp); err != nil {
		t.Fatal(err)
	}
	if assistantResp.DeviceName != devName {
		t.Fatalf("assistant console response device_name = %q, want %q", assistantResp.DeviceName, devName)
	}
	if len(seenSummary) != 1 {
		t.Fatalf("expected 1 LLM summary, got %d", len(seenSummary))
	}
	rawSummary, _ := json.Marshal(seenSummary[0])
	if strings.Contains(string(rawSummary), devName) || strings.Contains(string(rawSummary), namedID) {
		t.Fatalf("LLM payload must never contain device name or ID: %s", rawSummary)
	}

	// 4. Fleet part prices returns device_name on GET, and NEVER sends it to the price provider on POST.
	res = request(t, client, server.URL+"/console/api/part-prices/fleet?market=US&device_id="+url.QueryEscape(namedID), "GET", "", map[string]string{"Accept": "application/json"}, viewer)
	body = readBody(res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fleet part-prices GET named status=%d body=%s", res.StatusCode, body)
	}
	var fpNamed struct {
		DeviceName string `json:"device_name"`
	}
	if err := json.Unmarshal([]byte(body), &fpNamed); err != nil || fpNamed.DeviceName != devName {
		t.Fatalf("fleet part-prices GET named = %+v err=%v", fpNamed, err)
	}

	res = request(t, client, server.URL+"/console/api/part-prices/fleet?market=US&device_id="+url.QueryEscape(unnamedID), "GET", "", map[string]string{"Accept": "application/json"}, viewer)
	body = readBody(res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || strings.Contains(body, `"device_name"`) {
		t.Fatalf("fleet part-prices GET unnamed status=%d body=%s (must omit device_name)", res.StatusCode, body)
	}

	res = request(t, client, server.URL+"/console/api/part-prices/fleet", "POST",
		`{"market":"US","device_id":"`+namedID+`","public_parts_confirmed":true}`,
		map[string]string{"Accept": "application/json", "Content-Type": "application/json", "Origin": "https://console.example.test", "X-CSRF-Token": adminCSRF},
		admin)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fleet part-prices POST status=%d", res.StatusCode)
	}
	if len(stubPricing.lookups) != 1 || stubPricing.lookups[0].Manufacturer != "Dell" || stubPricing.lookups[0].PartNumber != "ABC-123" {
		t.Fatalf("price provider received unexpected part: %+v", stubPricing.lookups)
	}
}

type stubNamedFederatedReader struct {
	snapshot webconsole.FederatedRoundSnapshot
}

func (r stubNamedFederatedReader) FederatedRounds(context.Context, string, int) ([]webconsole.FederatedRoundSummary, string, error) {
	return nil, "", nil
}

func (r stubNamedFederatedReader) FederatedRound(context.Context, string) (webconsole.FederatedRoundSnapshot, error) {
	return r.snapshot, nil
}

type stubNamedFleetConsole struct {
	webconsole.FleetConsole
	names map[string]string
}

func (c stubNamedFleetConsole) DeviceNames(_ context.Context, ids []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, id := range ids {
		if name, ok := c.names[id]; ok {
			out[id] = name
		}
	}
	return out, nil
}

func (c stubNamedFleetConsole) FleetDevices(_ context.Context, _ webconsole.FleetDevicesQuery) (webconsole.FleetDevicesResponse, error) {
	return webconsole.FleetDevicesResponse{
		Devices: []webconsole.FleetDeviceSummary{{DeviceID: "endpoint:a", Name: c.names["endpoint:a"]}},
	}, nil
}

func (c stubNamedFleetConsole) FleetDiagnostics(_ context.Context, _ webconsole.FleetDiagnosticsQuery) (webconsole.FleetDiagnosticsResponse, error) {
	return webconsole.FleetDiagnosticsResponse{}, nil
}

func (c stubNamedFleetConsole) FleetCohortTrends(_ context.Context, _ contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error) {
	return contracts.ComponentCohortsV1{
		Cohorts: []contracts.ComponentCohortV1{{
			CohortID: "cohort:1", ComponentType: "storage", ComponentModel: "PM9A3",
			Evidence: []contracts.ComponentCohortFailureEvidenceV1{
				{EvidenceID: "ev:1", DeviceID: "endpoint:a", ComponentID: "storage:disk-0"},
				{EvidenceID: "ev:2", DeviceID: "endpoint:b", ComponentID: "storage:disk-0"},
			},
		}},
	}, contracts.ComponentBatchRecommendationsV1{}, nil
}

func TestFederatedAndFleetCohortViewsCarryDeviceNames(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	// Federated round view populates DeviceName for named participants and empty for unnamed.
	fedView, status, err := webconsole.FederatedRound(t.Context(), stubNamedFederatedReader{
		snapshot: webconsole.FederatedRoundSnapshot{
			Record: federated.RoundRecord{
				Status: federated.RoundOpen,
				Round: contracts.FederatedRoundV1{
					RoundID: "round:1",
					Participants: []contracts.FederatedParticipantV1{
						{DeviceID: "endpoint:a", Eligibility: "eligible"},
						{DeviceID: "endpoint:b", Eligibility: "eligible"},
					},
				},
			},
			DeviceNames: map[string]string{"endpoint:a": "lab-a-001"},
		},
	}, url.Values{}, "round:1", true)
	if err != nil || status != http.StatusOK {
		t.Fatalf("FederatedRound status=%d err=%v", status, err)
	}
	if len(fedView.Participants) != 2 || fedView.Participants[0].DeviceName != "lab-a-001" || fedView.Participants[1].DeviceName != "" {
		t.Fatalf("unexpected federated participant names: %+v", fedView.Participants)
	}

	// Fleet cohort evidence populates DeviceName via DeviceNameReader.
	fleetView, status, err := webconsole.Fleet(t.Context(), stubNamedFleetConsole{
		names: map[string]string{"endpoint:a": "lab-a-001"},
	}, url.Values{"scope": {"device"}, "device_id": {"endpoint:a"}}, true, now)
	if err != nil || status != http.StatusOK {
		t.Fatalf("Fleet status=%d err=%v", status, err)
	}
	if fleetView.DeviceName != "lab-a-001" {
		t.Fatalf("fleetView.DeviceName = %q, want lab-a-001", fleetView.DeviceName)
	}
	if len(fleetView.Cohorts) != 1 || len(fleetView.Cohorts[0].Evidence) != 2 {
		t.Fatalf("unexpected cohort evidence: %+v", fleetView.Cohorts)
	}
	if fleetView.Cohorts[0].Evidence[0].DeviceName != "lab-a-001" || fleetView.Cohorts[0].Evidence[1].DeviceName != "" {
		t.Fatalf("unexpected cohort evidence device names: %+v", fleetView.Cohorts[0].Evidence)
	}
}
