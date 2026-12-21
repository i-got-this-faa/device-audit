// Package webconsole provides the controller's console read models.
package webconsole

import (
	"encoding/json"
	"net/http"
)

type Binding struct {
	Subject string
	Role    string
}

type Page struct {
	Title   string
	Section string
	// DeviceName is the memorable name of the device a per-device page
	// shows, so every tab can lead with it. Empty when the device has none.
	DeviceName      string `json:",omitempty"`
	Subject         string
	Role            string
	CSRFToken       string
	ExpiresAt       string
	Message         string
	Bindings        []Binding
	Overview        *OverviewView       `json:",omitempty"`
	Devices         *DeviceView         `json:",omitempty"`
	Inventory       *InventoryView      `json:",omitempty"`
	History         *HistoryView        `json:",omitempty"`
	Predictions     *PredictionView     `json:",omitempty"`
	Diagnostics     *DiagnosticsView    `json:",omitempty"`
	Lifecycle       *LifecycleView      `json:",omitempty"`
	AuditManifests  *AuditManifestsView `json:",omitempty"`
	Fleet           *FleetView          `json:",omitempty"`
	Insights        *InsightsView       `json:",omitempty"`
	FederatedRounds *FederatedListView  `json:",omitempty"`
	FederatedRound  *FederatedRoundView `json:",omitempty"`
}

type deviceLink struct {
	Label, URL string
	Current    bool
}

type deviceNavigation struct {
	ID    string
	Links []deviceLink
}

// DeviceNavigation keeps the same destinations on every per-device page while
// leaving authorization and evidence errors to the existing handlers.
func (p Page) DeviceNavigation() *deviceNavigation {
	var id, base, current string
	switch {
	case p.Inventory != nil && p.Inventory.Detail != nil:
		id, base = p.Inventory.Detail.ID, p.Inventory.Detail.URL
	case p.History != nil && p.History.State != "not-found":
		id, base, current = p.History.DeviceID, p.History.DeviceURL, "/history"
	case p.Predictions != nil && p.Predictions.State != "not-found":
		id, base, current = p.Predictions.DeviceID, p.Predictions.DeviceURL, "/predictions"
	case p.Diagnostics != nil && p.Diagnostics.State != "not-found":
		id, base, current = p.Diagnostics.DeviceID, p.Diagnostics.DeviceURL, "/diagnostics"
	case p.Lifecycle != nil && !p.Lifecycle.AccessDenied && !p.Lifecycle.FatalError:
		id, base, current = p.Lifecycle.DeviceID, p.Lifecycle.DeviceURL, "/lifecycle"
	}
	if base == "" {
		return nil
	}
	links := []deviceLink{{"Overview", base, current == ""}, {"History", base + "/history", current == "/history"},
		{"Predictions", base + "/predictions", current == "/predictions"}, {"Diagnostics", base + "/diagnostics", current == "/diagnostics"}}
	if p.Role == "admin" {
		links = append(links, deviceLink{"Lifecycle", base + "/lifecycle", current == "/lifecycle"})
	}
	if current == "" {
		id = "" // The overview already shows the device ID beside its status.
	}
	return &deviceNavigation{ID: id, Links: links}
}

func (p Page) MarshalJSON() ([]byte, error) {
	type readModel Page
	return json.Marshal(struct {
		readModel
		DeviceNavigation *deviceNavigation `json:",omitempty"`
	}{readModel(p), p.DeviceNavigation()})
}

func WritePage(w http.ResponseWriter, status int, page Page) error {
	data, err := json.Marshal(page)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err = w.Write(data)
	return err
}
