package auth

import (
	"encoding/json"
	"net/http"
	"strings"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
)

func (s *Service) dashboardOverview(w http.ResponseWriter, r *http.Request) {
	var filter webconsole.OverviewFilter
	if r.URL.RawQuery != "" {
		query := r.URL.Query()
		for key, values := range query {
			if len(values) != 1 || values[0] == "" {
				http.Error(w, "invalid dashboard overview filter", http.StatusBadRequest)
				return
			}
			switch key {
			case "signal":
				if !webconsole.ValidOverviewSignal(values[0]) {
					http.Error(w, "invalid signal filter", http.StatusBadRequest)
					return
				}
				filter.Signal = values[0]
			case "subsystem":
				if !webconsole.ValidOverviewSubsystem(values[0]) {
					http.Error(w, "invalid subsystem filter", http.StatusBadRequest)
					return
				}
				filter.Subsystem = values[0]
			case "freshness":
				if !webconsole.ValidOverviewFreshness(values[0]) {
					http.Error(w, "invalid freshness filter", http.StatusBadRequest)
					return
				}
				filter.Freshness = webconsole.Freshness(values[0])
			case "search":
				if !webconsole.ValidOverviewSearch(values[0]) {
					http.Error(w, "invalid search filter", http.StatusBadRequest)
					return
				}
				filter.Search = strings.TrimSpace(values[0])
			default:
				http.Error(w, "dashboard overview does not accept query parameter "+key, http.StatusBadRequest)
				return
			}
		}
	}
	view, err := webconsole.OverviewFiltered(r.Context(), s.devices, false, s.now(), filter)
	if err != nil {
		s.logger.Error("dashboard overview read failed", "error", err)
		http.Error(w, "fleet overview unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view.DashboardSnapshot())
}
