package auth

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type browserAlertsFixture struct {
	mu     sync.Mutex
	alerts []contracts.AlertV1
	empty  bool
	fail   bool
	now    func() time.Time
}

func newBrowserAlertsFixture(now func() time.Time) *browserAlertsFixture {
	f := &browserAlertsFixture{now: now}
	f.reset()
	return f
}

func (f *browserAlertsFixture) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.now().UTC()
	devB := "endpoint:browser-b"
	nameB := "lab-b-002"
	compBat := "battery:bat0"
	compRelay := "relay_unavailable"
	f.empty = false
	f.fail = false
	f.alerts = []contracts.AlertV1{
		{
			ID:         3,
			Kind:       contracts.AlertKindControllerOps,
			Severity:   contracts.AlertSeverityCritical,
			State:      contracts.AlertStateOpen,
			Component:  &compRelay,
			Summary:    "The DERP relay did not accept a connection within three seconds.",
			OpenedAt:   t.Add(-10 * time.Minute),
			LastSeenAt: t.Add(-time.Minute),
		},
		{
			ID:         2,
			Kind:       contracts.AlertKindComponentCritical,
			Severity:   contracts.AlertSeverityCritical,
			State:      contracts.AlertStateOpen,
			DeviceID:   &devB,
			DeviceName: &nameB,
			Component:  &compBat,
			Summary:    "Component battery:bat0 critical: Battery health.",
			OpenedAt:   t.Add(-2 * time.Hour),
			LastSeenAt: t.Add(-5 * time.Minute),
		},
		{
			ID:         1,
			Kind:       contracts.AlertKindDeviceSilent,
			Severity:   contracts.AlertSeverityWarning,
			State:      contracts.AlertStateOpen,
			DeviceID:   &devB,
			DeviceName: &nameB,
			Summary:    "Device has not reported telemetry for more than 24 hours.",
			OpenedAt:   t.Add(-26 * time.Hour),
			LastSeenAt: t.Add(-2 * time.Minute),
		},
	}
}

func registerBrowserAlertsFixture(s *Service, mux *http.ServeMux) *browserAlertsFixture {
	f := newBrowserAlertsFixture(s.now)

	mux.Handle("GET /console/api/alerts", s.RequireRole(RoleViewer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		role, _ := SessionRole(r.Context())
		isAdmin := role == RoleAdmin
		q := r.URL.Query()
		stateFilter := q.Get("state")
		if stateFilter == "" {
			stateFilter = "open"
		}
		severityFilter := q.Get("severity")
		kindFilter := q.Get("kind")
		deviceFilter := q.Get("device")
		if kindFilter == string(contracts.AlertKindControllerOps) && !isAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		limit := 50
		if raw := q.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 100 {
				http.Error(w, "invalid alert query", http.StatusBadRequest)
				return
			}
			limit = n
		}
		var afterID int64
		if raw := q.Get("after"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n <= 0 {
				http.Error(w, "invalid alert query", http.StatusBadRequest)
				return
			}
			afterID = n
		}

		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail {
			http.Error(w, "alerts unavailable", http.StatusServiceUnavailable)
			return
		}
		page := contracts.AlertPageV1{
			SchemaVersion: contracts.AlertsPageV1Version,
			DeploymentID:  "deployment:browser-fixture",
			Limit:         limit,
			Alerts:        []contracts.AlertV1{},
		}
		if f.empty {
			writeBrowserJSON(w, http.StatusOK, page)
			return
		}
		var matched []contracts.AlertV1
		for _, a := range f.alerts {
			if !isAdmin && a.Kind == contracts.AlertKindControllerOps {
				continue
			}
			if a.ResolvedAt == nil {
				page.OpenCount++
				if a.AcknowledgedAt == nil {
					page.UnacknowledgedCount++
				}
				if a.Severity == contracts.AlertSeverityCritical {
					page.CriticalCount++
				}
			}
			switch stateFilter {
			case "open":
				if a.ResolvedAt != nil {
					continue
				}
			case "unacknowledged":
				if a.ResolvedAt != nil || a.AcknowledgedAt != nil {
					continue
				}
			case "acknowledged":
				if a.ResolvedAt != nil || a.AcknowledgedAt == nil {
					continue
				}
			case "resolved":
				if a.ResolvedAt == nil {
					continue
				}
			case "all":
			default:
				http.Error(w, "invalid alert query", http.StatusBadRequest)
				return
			}
			if severityFilter != "" && string(a.Severity) != severityFilter {
				continue
			}
			if kindFilter != "" && string(a.Kind) != kindFilter {
				continue
			}
			if deviceFilter != "" && (a.DeviceID == nil || *a.DeviceID != deviceFilter) {
				continue
			}
			if afterID > 0 && a.ID >= afterID {
				continue
			}
			matched = append(matched, a)
		}
		if len(matched) > limit {
			next := strconv.FormatInt(matched[limit-1].ID, 10)
			page.NextAfter = &next
			matched = matched[:limit]
		}
		page.Alerts = matched
		writeBrowserJSON(w, http.StatusOK, page)
	})))

	mux.Handle("POST /console/api/alerts/{id}/acknowledge", s.RequireFreshAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "invalid alert query", http.StatusBadRequest)
			return
		}
		_, subject, _ := SessionIdentity(r.Context())
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail {
			http.Error(w, "alerts unavailable", http.StatusServiceUnavailable)
			return
		}
		for i := range f.alerts {
			if f.alerts[i].ID == id {
				if f.alerts[i].ResolvedAt != nil {
					http.Error(w, "alert is already resolved", http.StatusConflict)
					return
				}
				if f.alerts[i].AcknowledgedAt == nil {
					now := f.now().UTC()
					sub := subject
					f.alerts[i].AcknowledgedAt = &now
					f.alerts[i].AcknowledgedBy = &sub
					f.alerts[i].State = contracts.AlertStateAcknowledged
				}
				writeBrowserJSON(w, http.StatusOK, contracts.AlertAcknowledgeResponseV1{
					SchemaVersion: contracts.AlertAcknowledgeV1Version,
					Alert:         f.alerts[i],
				})
				return
			}
		}
		http.Error(w, "alert not found", http.StatusNotFound)
	})))

	return f
}
