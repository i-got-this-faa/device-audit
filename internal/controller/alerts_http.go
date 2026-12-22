package controller

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const alertMinimumNotificationsTokenSize = 24

// AlertService serves the console alert routes and the optional bearer-token
// notification feed.
type AlertService struct {
	repository         *PostgresRepository
	auth               *auth.Service
	notificationsToken string
}

// NewAlertService constructs the alert HTTP service. consoleAuth may be nil to
// leave console routes unregistered. notificationsToken, when non-empty, enables
// GET /v1/notifications and must be at least 24 bytes.
func NewAlertService(repository *PostgresRepository, consoleAuth *auth.Service, notificationsToken string) (*AlertService, error) {
	if repository == nil {
		return nil, errors.New("alerts require a durable repository")
	}
	notificationsToken = strings.TrimSpace(notificationsToken)
	if notificationsToken != "" && len(notificationsToken) < alertMinimumNotificationsTokenSize {
		return nil, fmt.Errorf("notifications token must be at least %d bytes", alertMinimumNotificationsTokenSize)
	}
	return &AlertService{
		repository:         repository,
		auth:               consoleAuth,
		notificationsToken: notificationsToken,
	}, nil
}

// Register mounts the console alert routes and, when configured, the pull-based
// notification feed.
func (s *AlertService) Register(mux *http.ServeMux) {
	if s.auth != nil {
		mux.Handle("GET /console/api/alerts", s.auth.RequireRole(auth.RoleViewer, http.HandlerFunc(s.listAlerts)))
		mux.Handle("POST /console/api/alerts/{id}/acknowledge", s.auth.RequireFreshAdmin(http.HandlerFunc(s.acknowledgeAlert)))
	}
	if s.notificationsToken != "" {
		mux.HandleFunc("GET /v1/notifications", s.notifications)
	}
}

func (s *AlertService) listAlerts(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	query, err := parseScopedQuery(r, s.repository.deploymentID, false, "deployment_id", "state", "severity", "kind", "device", "limit", "after")
	if err != nil {
		alertHTTPError(w, err)
		return
	}
	role, ok := auth.SessionRole(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	isAdmin := role == auth.RoleAdmin

	filter := AlertListFilter{
		State:      "open",
		IncludeOps: isAdmin,
		Limit:      contracts.AlertPageDefaultV1,
	}
	if values, ok := query["state"]; ok {
		switch values[0] {
		case "open", "unacknowledged", "acknowledged", "resolved", "all":
			filter.State = values[0]
		default:
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
	}
	if values, ok := query["severity"]; ok {
		sev := contracts.AlertSeverityV1(values[0])
		if !sev.Valid() {
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
		filter.Severity = sev
	}
	if values, ok := query["kind"]; ok {
		kind := contracts.AlertKindV1(values[0])
		if !kind.Valid() {
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
		if kind.AdminOnly() && !isAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		filter.Kind = kind
	}
	if values, ok := query["device"]; ok {
		if !repositoryIDPattern.MatchString(values[0]) {
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
		filter.DeviceID = values[0]
	}
	if values, ok := query["limit"]; ok {
		limit, err := parseStrictInt(values[0], 1, contracts.AlertPageMaxV1)
		if err != nil {
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
		filter.Limit = limit
	}
	if values, ok := query["after"]; ok {
		afterID, err := parseStrictPositiveInt64(values[0])
		if err != nil {
			alertHTTPError(w, ErrAlertInvalid)
			return
		}
		filter.AfterID = afterID
	}

	page, err := s.repository.ListAlerts(r.Context(), filter)
	if err != nil {
		alertHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *AlertService) acknowledgeAlert(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false, "deployment_id"); err != nil {
		alertHTTPError(w, err)
		return
	}
	alertID, err := parseStrictPositiveInt64(r.PathValue("id"))
	if err != nil {
		alertHTTPError(w, ErrAlertInvalid)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || contentType != "application/json" {
			http.Error(w, "expected empty body or JSON object", http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		var empty struct{}
		if err := dec.Decode(&empty); err != nil {
			http.Error(w, "expected empty JSON object", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			http.Error(w, "expected one JSON object", http.StatusBadRequest)
			return
		}
	}

	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	alert, err := s.repository.AcknowledgeAlert(r.Context(), alertID, issuer, subject)
	if err != nil {
		alertHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, contracts.AlertAcknowledgeResponseV1{
		SchemaVersion: contracts.AlertAcknowledgeV1Version,
		Alert:         alert,
	})
}

func (s *AlertService) notifications(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	header := r.Header.Get("Authorization")
	token, found := strings.CutPrefix(header, "Bearer ")
	if !found || subtle.ConstantTimeCompare([]byte(token), []byte(s.notificationsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="notifications"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.ForceQuery && r.URL.RawQuery == "" {
		http.Error(w, "invalid notification query", http.StatusBadRequest)
		return
	}
	query, err := parseStrictQuery(r.URL.RawQuery, "after", "limit")
	if err != nil {
		http.Error(w, "invalid notification query", http.StatusBadRequest)
		return
	}
	after := ""
	if values, ok := query["after"]; ok {
		if _, err := parseNotificationCursor(values[0]); err != nil {
			http.Error(w, "invalid notification query", http.StatusBadRequest)
			return
		}
		after = values[0]
	}
	limit := contracts.AlertPageDefaultV1
	if values, ok := query["limit"]; ok {
		limit, err = parseStrictInt(values[0], 1, contracts.AlertPageMaxV1)
		if err != nil {
			http.Error(w, "invalid notification query", http.StatusBadRequest)
			return
		}
	}
	page, err := s.repository.ListNotifications(r.Context(), after, limit)
	if err != nil {
		http.Error(w, "notifications unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func parseStrictQuery(rawQuery string, allowed ...string) (url.Values, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, ErrAlertInvalid
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allowedSet[k] = true
	}
	for k, v := range values {
		if !allowedSet[k] || len(v) != 1 || v[0] == "" {
			return nil, ErrAlertInvalid
		}
	}
	return values, nil
}

func parseStrictInt(raw string, minVal, maxVal int) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal || strconv.Itoa(v) != raw {
		return 0, ErrAlertInvalid
	}
	return v, nil
}

func parseStrictPositiveInt64(raw string) (int64, error) {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 || strconv.FormatInt(v, 10) != raw {
		return 0, ErrAlertInvalid
	}
	return v, nil
}

func alertHTTPError(w http.ResponseWriter, err error) {
	setNoStoreHeaders(w)
	switch {
	case errors.Is(err, ErrDeviceStateScope):
		http.Error(w, "selected deployment is not available", http.StatusForbidden)
	case errors.Is(err, ErrDeviceStateInvalid), errors.Is(err, ErrAlertInvalid):
		http.Error(w, "invalid alert query", http.StatusBadRequest)
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "alert not found", http.StatusNotFound)
	case errors.Is(err, ErrAlertAlreadyResolved):
		http.Error(w, "alert is already resolved", http.StatusConflict)
	default:
		http.Error(w, "alerts unavailable", http.StatusServiceUnavailable)
	}
}
