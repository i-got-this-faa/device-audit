package auth

import (
	"encoding/json"
	"net/http"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
)

func (s *Service) dashboardOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "dashboard overview does not accept query parameters", http.StatusBadRequest)
		return
	}
	view, err := webconsole.Overview(r.Context(), s.devices, false, s.now())
	if err != nil {
		s.logger.Error("dashboard overview read failed", "error", err)
		http.Error(w, "fleet overview unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view.DashboardSnapshot())
}
