// Package auth implements the console's GitHub sign-in, server-side sessions
// and role-based authorization. The identity provider decides the role at each
// sign-in: for GitHub, active membership of one configured team grants admin.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type Role string

const (
	RoleViewer Role = "viewer"
	RoleAdmin  Role = "admin"
)

func (r Role) Valid() bool {
	return r == RoleViewer || r == RoleAdmin
}

// Allows reports whether this role has the required role. Admin inherits viewer.
func (r Role) Allows(required Role) bool {
	return r == RoleAdmin || r == required
}

type LoginTransaction struct {
	StateDigest  []byte
	Nonce        string
	CodeVerifier string
	ReturnTo     string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

type Session struct {
	IDDigest          []byte
	CSRFToken         string
	Issuer            string
	Subject           string
	Role              Role
	CreatedAt         time.Time
	AuthenticatedAt   time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         *time.Time
}

type Binding struct {
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	Role      Role      `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

var ErrNotFound = errors.New("console auth record not found")

// Store is the durable authorization and session boundary. An error other than
// ErrNotFound must be treated as an unavailable store and fail closed.
type Store interface {
	PutLogin(ctx context.Context, transaction LoginTransaction) error
	// ConsumeLogin atomically consumes an unexpired, unused transaction.
	ConsumeLogin(ctx context.Context, stateDigest []byte, now time.Time) (LoginTransaction, error)
	CreateSession(ctx context.Context, session Session) error
	Session(ctx context.Context, idDigest []byte) (Session, error)
	TouchSession(ctx context.Context, idDigest []byte, now, idleExpires time.Time) error
	RevokeSession(ctx context.Context, idDigest []byte, now time.Time) error
	Binding(ctx context.Context, issuer, subject string) (Binding, error)
	// UpsertBinding atomically revokes subject sessions when the role changes.
	UpsertBinding(ctx context.Context, binding Binding) error
	Bindings(ctx context.Context, issuer string) ([]Binding, error)
	RevokeSubjectSessions(ctx context.Context, issuer, subject string, now time.Time) error
}

const (
	defaultSessionCookie = "__Host-device-audit-session"
	defaultLoginCookie   = "__Host-device-audit-login"
	defaultSessionIdle   = 15 * time.Minute
	defaultSessionMax    = 8 * time.Hour
	defaultLoginLifetime = 5 * time.Minute
)

// Config describes one configured sign-in deployment. Issuer and PublicOrigin are
// operator configuration, never values supplied by a request.
type Config struct {
	Issuer          string
	PublicOrigin    string
	Store           Store
	Provider        IdentityProvider
	Logger          *slog.Logger
	Now             func() time.Time
	SessionCookie   string
	LoginCookie     string
	SessionIdle     time.Duration
	SessionAbsolute time.Duration
	LoginLifetime   time.Duration
	RequiredAMR     string
	// Devices reads enrolled devices for console pages. Nil means no
	// deployment is configured; pages then say so instead of showing fixtures.
	Devices webconsole.DeviceReader
	// Diagnostics backs the per-device diagnostics page and its request and
	// cancel forms. Nil means diagnostics are not configured.
	Diagnostics webconsole.DiagnosticConsole
	// Federated reads federated rounds for the console. Nil means no
	// deployment is configured; the pages then say so.
	Federated webconsole.FederatedReader
	// Fleet backs enterprise, group, network-segment, and device hierarchy views.
	Fleet webconsole.FleetConsole
	// Lifecycle reads/edits validated device lifecycle inputs and verifies audit manifests.
	Lifecycle webconsole.LifecycleConsole
	// Insights compares issue rates by maker, model and manufacture year.
	Insights webconsole.InsightsConsole
	// Assistant is nil unless an operator explicitly enabled a server-side provider.
	Assistant     FleetAssistant
	Pricing       PartPricing
	PriceSchedule *pricing.Schedule
	Components    ComponentStore
	// FleetParts lists the fleet's catalog part numbers for market estimates.
	FleetParts pricing.FleetParts
	Surveys    SurveyAdmin
	Feedback   FeedbackAdmin
	// AgentUpdates approves endpoint agent releases.
	AgentUpdates AgentUpdateAdmin
}

type Service struct {
	issuer          string
	publicOrigin    string
	store           Store
	provider        IdentityProvider
	logger          *slog.Logger
	now             func() time.Time
	sessionCookie   string
	loginCookie     string
	sessionIdle     time.Duration
	sessionAbsolute time.Duration
	loginLifetime   time.Duration
	requiredAMR     string
	devices         webconsole.DeviceReader
	diagnostics     webconsole.DiagnosticConsole
	federated       webconsole.FederatedReader
	fleet           webconsole.FleetConsole
	lifecycle       webconsole.LifecycleConsole
	insights        webconsole.InsightsConsole
	assistant       FleetAssistant
	pricing         PartPricing
	priceSchedule   *pricing.Schedule
	components      ComponentStore
	fleetParts      pricing.FleetParts
	surveys         SurveyAdmin
	feedback        FeedbackAdmin
	agentUpdates    AgentUpdateAdmin
}

func NewService(cfg Config) (*Service, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("sign-in issuer is required")
	}
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme == "" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("sign-in issuer must be an absolute URL without a query or fragment")
	}
	if issuer.Scheme != "https" && !(issuer.Scheme == "http" && isLoopbackHost(issuer.Hostname())) {
		return nil, errors.New("sign-in issuer must use https outside loopback development")
	}
	origin, err := url.Parse(cfg.PublicOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("public origin must be an absolute scheme and host without a path")
	}
	if origin.Scheme != "https" && !(origin.Scheme == "http" && isLoopbackHost(origin.Hostname())) {
		return nil, errors.New("public origin must use https outside loopback development")
	}
	publicOrigin := origin.Scheme + "://" + origin.Host
	if cfg.Store == nil {
		return nil, errors.New("console auth store is required")
	}
	if cfg.Provider == nil {
		return nil, errors.New("identity provider is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SessionCookie == "" {
		cfg.SessionCookie = defaultSessionCookie
	}
	if cfg.LoginCookie == "" {
		cfg.LoginCookie = defaultLoginCookie
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = defaultSessionIdle
	}
	if cfg.SessionAbsolute <= 0 {
		cfg.SessionAbsolute = defaultSessionMax
	}
	if cfg.LoginLifetime <= 0 {
		cfg.LoginLifetime = defaultLoginLifetime
	}
	if cfg.SessionIdle > cfg.SessionAbsolute {
		return nil, errors.New("session idle lifetime cannot exceed absolute lifetime")
	}
	return &Service{
		issuer:          cfg.Issuer,
		publicOrigin:    publicOrigin,
		store:           cfg.Store,
		provider:        cfg.Provider,
		logger:          cfg.Logger,
		now:             cfg.Now,
		sessionCookie:   cfg.SessionCookie,
		loginCookie:     cfg.LoginCookie,
		sessionIdle:     cfg.SessionIdle,
		sessionAbsolute: cfg.SessionAbsolute,
		loginLifetime:   cfg.LoginLifetime,
		requiredAMR:     strings.TrimSpace(cfg.RequiredAMR),
		devices:         cfg.Devices,
		diagnostics:     cfg.Diagnostics,
		federated:       cfg.Federated,
		fleet:           cfg.Fleet,
		lifecycle:       cfg.Lifecycle,
		insights:        cfg.Insights,
		assistant:       cfg.Assistant,
		pricing:         cfg.Pricing,
		priceSchedule:   cfg.PriceSchedule,
		components:      cfg.Components,
		fleetParts:      cfg.FleetParts,
		surveys:         cfg.Surveys,
		feedback:        cfg.Feedback,
		agentUpdates:    cfg.AgentUpdates,
	}, nil
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.Handle("GET /auth/session", s.RequireSession(http.HandlerFunc(s.sessionInfo)))
	mux.Handle("POST /auth/logout", s.RequireSession(http.HandlerFunc(s.logout)))
	mux.Handle("GET /console/api/views", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/assistant", s.RequireRole(RoleViewer, http.HandlerFunc(s.assistantStatus)))
	mux.Handle("POST /console/api/assistant", s.RequireRole(RoleViewer, http.HandlerFunc(s.askAssistant)))
	mux.Handle("GET /console/api/component-library", s.RequireRole(RoleViewer, http.HandlerFunc(s.componentLibrary)))
	mux.Handle("POST /console/api/component-library/price", s.RequireFreshAdmin(http.HandlerFunc(s.saveComponentPrice)))
	mux.Handle("POST /console/api/component-library/price/remove", s.RequireFreshAdmin(http.HandlerFunc(s.removeComponentPrice)))
	mux.Handle("GET /console/api/part-prices", s.RequireRole(RoleViewer, http.HandlerFunc(s.partPricesStatus)))
	mux.Handle("POST /console/api/part-prices", s.RequireRole(RoleViewer, http.HandlerFunc(s.partPrices)))
	mux.Handle("GET /console/api/part-prices/fleet", s.RequireRole(RoleViewer, http.HandlerFunc(s.fleetPartPrices)))
	mux.Handle("POST /console/api/part-prices/fleet", s.RequireRole(RoleAdmin, http.HandlerFunc(s.priceFleetParts)))
	mux.Handle("GET /console/api/condition-plan", s.RequireRole(RoleViewer, http.HandlerFunc(s.conditionPlan)))
	mux.Handle("GET /console/api/replacement-budget", s.RequireRole(RoleAdmin, http.HandlerFunc(s.replacementBudget)))
	mux.Handle("POST /console/api/replacement-budget", s.RequireRole(RoleAdmin, http.HandlerFunc(s.replacementBudget)))
	mux.Handle("GET /console/api/peripheral-surveys", s.RequireRole(RoleAdmin, http.HandlerFunc(s.listPeripheralSurveys)))
	mux.Handle("POST /console/api/peripheral-surveys", s.RequireFreshAdmin(http.HandlerFunc(s.createPeripheralSurvey)))
	mux.Handle("POST /console/api/peripheral-surveys/reviews", s.RequireFreshAdmin(http.HandlerFunc(s.reviewPeripheralSurvey)))
	mux.Handle("GET /console/api/performance-feedback", s.RequireRole(RoleAdmin, http.HandlerFunc(s.performanceFeedback)))
	mux.Handle("POST /console/api/performance-feedback", s.RequireFreshAdmin(http.HandlerFunc(s.createFeedbackSchedule)))
	mux.Handle("POST /console/api/performance-feedback/stop", s.RequireFreshAdmin(http.HandlerFunc(s.stopFeedbackSchedule)))
	mux.Handle("GET /console/api/agent-updates", s.RequireRole(RoleAdmin, http.HandlerFunc(s.agentUpdateReport)))
	mux.Handle("PUT /console/api/agent-updates", s.RequireFreshAdmin(http.HandlerFunc(s.setAgentUpdatePolicy)))
	mux.Handle("POST /console/api/agent-updates/retry", s.RequireFreshAdmin(http.HandlerFunc(s.retryAgentUpdates)))
	mux.Handle("GET /console/api/dashboard/overview", s.RequireRole(RoleViewer, http.HandlerFunc(s.dashboardOverview)))
	mux.Handle("GET /console/api/views/devices", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/devices/{device}", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/devices/{device}/history", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/devices/{device}/predictions", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/devices/{device}/diagnostics", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/devices/{device}/lifecycle", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/federated", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/federated/{round}", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/fleet", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/insights", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("POST /console/api/fleet/reliability", s.RequireRole(RoleViewer, http.HandlerFunc(s.fleetReliability)))
	mux.Handle("POST /console/devices/{device}/diagnostics", s.RequireFreshAdmin(http.HandlerFunc(s.requestDiagnostic)))
	mux.Handle("POST /console/devices/{device}/diagnostics/{assignment}/cancel", s.RequireFreshAdmin(http.HandlerFunc(s.cancelDiagnostic)))
	mux.Handle("POST /console/devices/{device}/lifecycle", s.RequireFreshAdmin(http.HandlerFunc(s.saveDeviceLifecycle)))
	mux.Handle("GET /console/api/views/audit-manifests", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/audit-manifests/{manifest}", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/exports/devices/{device}/lifecycle", s.RequireRole(RoleAdmin, http.HandlerFunc(s.exportDeviceLifecycle)))
	mux.Handle("GET /console/exports/audit-manifests", s.RequireRole(RoleAdmin, http.HandlerFunc(s.exportAuditManifests)))
	mux.Handle("GET /console/api/views/workflows", s.RequireRole(RoleViewer, http.HandlerFunc(s.console)))
	mux.Handle("GET /console/api/views/access", s.RequireRole(RoleAdmin, http.HandlerFunc(s.console)))
	mux.Handle("GET /admin/role-bindings", s.RequireRole(RoleAdmin, http.HandlerFunc(s.listBindings)))
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	returnTo := r.URL.Query().Get("return_to")
	if returnTo == "" {
		returnTo = "/console"
	}
	if !allowedReturnTo(returnTo) {
		http.Error(w, "invalid login return path", http.StatusBadRequest)
		return
	}
	state, err := randomToken(32)
	if err != nil {
		http.Error(w, "cannot start login", http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken(32)
	if err != nil {
		http.Error(w, "cannot start login", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		http.Error(w, "cannot start login", http.StatusInternalServerError)
		return
	}
	now := s.now().UTC()
	transaction := LoginTransaction{
		StateDigest:  digest(state),
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     returnTo,
		CreatedAt:    now,
		ExpiresAt:    now.Add(s.loginLifetime),
	}
	if err := s.store.PutLogin(r.Context(), transaction); err != nil {
		s.logger.Error("console login transaction failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	authorizationURL, err := s.provider.AuthCodeURL(r.Context(), state, nonce, verifier)
	if err != nil {
		s.logger.Error("sign-in redirect failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, s.cookie(s.loginCookie, base64.RawURLEncoding.EncodeToString(transaction.StateDigest), now.Add(s.loginLifetime)))
	http.Redirect(w, r, authorizationURL, http.StatusFound)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	s.clearCookie(w, s.loginCookie)
	if errorCode := r.URL.Query().Get("error"); errorCode != "" {
		s.rejectLogin(w, r, "provider_error", http.StatusBadRequest, nil)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		s.rejectLogin(w, r, "missing_state_or_code", http.StatusBadRequest, nil)
		return
	}
	cookie, err := r.Cookie(s.loginCookie)
	if err != nil {
		s.rejectLogin(w, r, "missing_login_cookie", http.StatusBadRequest, nil)
		return
	}
	cookieDigest, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(cookieDigest) != sha256.Size {
		s.rejectLogin(w, r, "invalid_login_cookie", http.StatusBadRequest, nil)
		return
	}
	stateDigest := digest(state)
	if subtle.ConstantTimeCompare(cookieDigest, stateDigest) != 1 {
		s.rejectLogin(w, r, "state_mismatch", http.StatusBadRequest, nil)
		return
	}
	now := s.now().UTC()
	transaction, err := s.store.ConsumeLogin(r.Context(), stateDigest, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.rejectLogin(w, r, "transaction_invalid", http.StatusBadRequest, nil)
			return
		}
		s.logger.Error("console login transaction read failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	identity, err := s.provider.Exchange(r.Context(), code, transaction.CodeVerifier, transaction.Nonce)
	if err != nil {
		s.rejectLogin(w, r, "identity_rejected", http.StatusBadRequest, err)
		return
	}
	// The exchange takes real time and the provider stamps AuthenticatedAt
	// when it finishes, so judge freshness against the clock after it.
	now = s.now().UTC()
	if identity.Issuer != s.issuer || subtle.ConstantTimeCompare([]byte(identity.Nonce), []byte(transaction.Nonce)) != 1 {
		s.rejectLogin(w, r, "identity_mismatch", http.StatusForbidden, nil)
		return
	}
	if identity.AuthenticatedAt.IsZero() || identity.AuthenticatedAt.After(now) || now.Sub(identity.AuthenticatedAt) > 5*time.Minute || identity.AuthenticatedAt.Before(transaction.CreatedAt.Truncate(time.Second)) {
		s.rejectLogin(w, r, "fresh_authentication_required", http.StatusForbidden, nil)
		return
	}
	if !identity.Role.Valid() {
		// The role is decided at every sign-in. An account that no longer
		// qualifies also loses the sessions it still holds.
		if err := s.store.RevokeSubjectSessions(r.Context(), identity.Issuer, identity.Subject, now); err != nil {
			s.logger.Error("console session revocation failed", "error", err)
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		s.rejectLogin(w, r, "no_role", http.StatusForbidden, nil)
		return
	}
	if s.requiredAMR != "" && !contains(identity.AMR, s.requiredAMR) {
		s.rejectLogin(w, r, "mfa_required", http.StatusForbidden, nil)
		return
	}
	if err := s.grantRole(r.Context(), identity, now); err != nil {
		s.logger.Error("console role grant failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	sessionID, err := randomToken(32)
	if err != nil {
		http.Error(w, "cannot create session", http.StatusInternalServerError)
		return
	}
	csrfToken, err := randomToken(32)
	if err != nil {
		http.Error(w, "cannot create session", http.StatusInternalServerError)
		return
	}
	session := Session{
		IDDigest:          digest(sessionID),
		CSRFToken:         csrfToken,
		Issuer:            identity.Issuer,
		Subject:           identity.Subject,
		Role:              identity.Role,
		CreatedAt:         now,
		AuthenticatedAt:   identity.AuthenticatedAt,
		LastSeenAt:        now,
		IdleExpiresAt:     minTime(now.Add(s.sessionIdle), now.Add(s.sessionAbsolute)),
		AbsoluteExpiresAt: now.Add(s.sessionAbsolute),
	}
	if existingCookie, cookieErr := r.Cookie(s.sessionCookie); cookieErr == nil && existingCookie.Value != "" {
		if err := s.store.RevokeSession(r.Context(), digest(existingCookie.Value), now); err != nil {
			s.logger.Error("console session rotation failed", "error", err)
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if err := s.store.CreateSession(r.Context(), session); err != nil {
		s.logger.Error("console session creation failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, s.cookie(s.sessionCookie, sessionID, session.AbsoluteExpiresAt))
	s.logger.Info("console login", "issuer", identity.Issuer, "subject", identity.Subject, "role", identity.Role, "granted_by", identity.GrantedBy)
	http.Redirect(w, r, transaction.ReturnTo, http.StatusSeeOther)
}

// grantRole records the binding for the role this sign-in grants, with
// identity.GrantedBy as the journal actor. An unchanged binding is not written.
func (s *Service) grantRole(ctx context.Context, identity Identity, now time.Time) error {
	binding, err := s.store.Binding(ctx, identity.Issuer, identity.Subject)
	switch {
	case err == nil && binding.Role == identity.Role:
		return nil
	case err == nil:
		binding.Role, binding.UpdatedAt = identity.Role, now
	case errors.Is(err, ErrNotFound):
		binding = Binding{Issuer: identity.Issuer, Subject: identity.Subject, Role: identity.Role, CreatedAt: now, UpdatedAt: now}
	default:
		return err
	}
	ctx = context.WithValue(ctx, roleActorKey{}, roleActor{Issuer: identity.Issuer, Subject: identity.GrantedBy})
	return s.store.UpsertBinding(ctx, binding)
}

type roleActorKey struct{}

// roleActor is who changed a role binding, for the revocation journal.
type roleActor struct{ Issuer, Subject string }

func (s *Service) rejectLogin(w http.ResponseWriter, r *http.Request, reason string, status int, err error) {
	if err != nil {
		// Provider errors can include unbounded response bodies. Log only the
		// error type so a code, token or provider payload cannot reach the log.
		s.logger.Warn("console login rejected", "reason", reason, "error_type", fmt.Sprintf("%T", err))
	} else {
		s.logger.Warn("console login rejected", "reason", reason)
	}
	if wantsAuthPage(r) {
		http.Redirect(w, r, "/console/sign-in?state=denied", http.StatusSeeOther)
		return
	}
	s.writePage(w, status, webconsole.Page{Title: "Sign-in denied", Message: "Your organization sign-in could not be completed. Try signing in again or contact your administrator."})
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	current, ok := sessionFrom(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if err := s.store.RevokeSession(r.Context(), current.Session.IDDigest, s.now().UTC()); err != nil {
		s.logger.Error("console logout failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	s.clearCookie(w, s.sessionCookie)
	s.clearCookie(w, s.loginCookie)
	s.logger.Info("console logout", "issuer", current.Session.Issuer, "subject", current.Session.Subject, "role", current.Role)
	if r.Header.Get("Accept") == "application/json" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/signed-out", http.StatusSeeOther)
}

func (s *Service) sessionInfo(w http.ResponseWriter, r *http.Request) {
	current, ok := sessionFrom(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	noStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Session-Expires-At", minTime(current.Session.IdleExpiresAt, current.Session.AbsoluteExpiresAt).Format(time.RFC3339Nano))
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":     current.Session.Issuer,
		"subject":    current.Session.Subject,
		"role":       current.Role,
		"csrf_token": current.Session.CSRFToken,
	})
}

func (s *Service) console(w http.ResponseWriter, r *http.Request) {
	current, ok := sessionFrom(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	page := webconsole.Page{Title: "Workspace", Section: "overview", Subject: current.Session.Subject,
		Role: string(current.Role), CSRFToken: current.Session.CSRFToken,
		ExpiresAt: minTime(current.Session.IdleExpiresAt, current.Session.AbsoluteExpiresAt).Format(time.RFC3339Nano)}
	status := http.StatusOK
	path := "/console" + strings.TrimPrefix(r.URL.Path, "/console/api/views")
	switch path {
	case "/console":
		view, err := webconsole.Overview(r.Context(), s.devices, current.Role == RoleAdmin, s.now())
		if err != nil {
			s.logger.Error("console overview read failed", "error", err)
			status = http.StatusServiceUnavailable
		}
		page.Overview = view
	case "/console/devices":
		page.Title, page.Section = "Devices", "devices"
		status = s.devicePage(r, &page, "")
	case "/console/workflows":
		page.Title, page.Section = "Workflows", "workflows"
	case "/console/federated":
		page.Title, page.Section = "Federated rounds", "federated"
		view, rstatus, err := webconsole.FederatedRounds(r.Context(), s.federated, r.URL.Query())
		if err != nil {
			s.logger.Error("console federated rounds read failed", "error", err)
		}
		page.FederatedRounds, status = view, rstatus
	case "/console/audit-manifests":
		page.Title, page.Section = "Audit reports", "audit_manifests"
		view, mstatus, err := webconsole.BuildAuditManifestsView(r.Context(), s.lifecycle, current.Role == RoleAdmin, s.now())
		if err != nil {
			s.logger.Error("console audit manifests read failed", "error", err)
		}
		page.AuditManifests, status = view, mstatus
	case "/console/fleet":
		page.Title, page.Section = "Fleet hierarchy & component trends", "fleet"
		// Parse the raw query so a malformed filter is rejected rather than
		// silently dropped (r.URL.Query discards unparsable pairs).
		fleetQuery, qerr := url.ParseQuery(r.URL.RawQuery)
		if qerr != nil {
			page.Fleet, status = &webconsole.FleetView{State: "invalid", CanAdmin: current.Role == RoleAdmin}, http.StatusBadRequest
			break
		}
		view, fstatus, err := webconsole.Fleet(r.Context(), s.fleet, fleetQuery, current.Role == RoleAdmin, s.now())
		if err != nil {
			s.logger.Error("console fleet hierarchy read failed", "error", err)
		}
		page.Fleet, status = view, fstatus
	case "/console/insights":
		page.Title, page.Section = "Hardware insights", "insights"
		view, istatus, err := webconsole.Insights(r.Context(), s.insights, r.URL.RawQuery, s.now())
		if err != nil {
			s.logger.Error("console hardware insights read failed", "error", err)
		}
		page.Insights, status = view, istatus
	case "/console/access":
		page.Title, page.Section = "Console access", "access"
		bindings, err := s.store.Bindings(r.Context(), s.issuer)
		if err != nil {
			s.unavailable(w, r)
			return
		}
		for _, binding := range bindings {
			page.Bindings = append(page.Bindings, webconsole.Binding{Subject: binding.Subject, Role: string(binding.Role)})
		}
	default:
		if manifestID := r.PathValue("manifest"); manifestID != "" {
			page.Title, page.Section = "Audit manifest", "audit_manifests"
			view, mstatus, err := webconsole.BuildAuditManifestDetailView(r.Context(), s.lifecycle, manifestID, current.Role == RoleAdmin, s.now())
			if err != nil {
				s.logger.Error("console audit manifest detail read failed", "manifest_id", manifestID, "error", err)
			}
			page.AuditManifests, status = view, mstatus
		} else if roundID := r.PathValue("round"); roundID != "" {
			page.Title, page.Section = "Federated round", "federated"
			view, rstatus, err := webconsole.FederatedRound(r.Context(), s.federated, r.URL.Query(), roundID, current.Role == RoleAdmin)
			if err != nil {
				s.logger.Error("console federated round read failed", "error", err)
			}
			page.FederatedRound, status = view, rstatus
		} else if deviceID := r.PathValue("device"); deviceID != "" {
			if webconsole.IsDeviceLifecyclePath(path) {
				page.Title, page.Section = "Device lifecycle", "devices"
				view, lstatus, err := webconsole.BuildDeviceLifecycleView(r.Context(), s.lifecycle, deviceID, r.URL.Query(), current.Role == RoleAdmin, page.CSRFToken, s.now())
				if err != nil {
					s.logger.Error("console lifecycle read failed", "device_id", deviceID, "error", err)
				}
				page.Lifecycle, status = view, lstatus
			} else if webconsole.IsDeviceDiagnosticsPath(path) {
				page.Title, page.Section = "Device diagnostics", "devices"
				status = s.diagnosticsPage(r, &page, deviceID, current.Role)
			} else if webconsole.IsDevicePredictionsPath(path) {
				page.Title, page.Section = "Device predictions", "devices"
				status = s.predictionsPage(r, &page, deviceID)
			} else if webconsole.IsDeviceHistoryPath(path) {
				page.Title, page.Section = "Device history", "devices"
				status = s.historyPage(r, &page, deviceID)
			} else {
				page.Title, page.Section = "Device detail", "devices"
				status = s.devicePage(r, &page, deviceID)
			}
			page.DeviceName = s.deviceName(r, deviceID)
		}
	}
	s.writePage(w, status, page)
}

// devicePage shows named fixtures only when ?fixture= selects them; otherwise
// it reads the enrolled inventory. A read failure is never replaced by fixtures.
func (s *Service) devicePage(r *http.Request, page *webconsole.Page, deviceID string) int {
	query := r.URL.Query()
	if query.Has("fixture") {
		var status int
		page.Devices, status = webconsole.FixtureDevices(query, deviceID)
		return status
	}
	inventory, status, err := webconsole.EnrolledDevices(r.Context(), s.devices, query, deviceID, s.now())
	if err != nil {
		s.logger.Error("console device read failed", "error", err)
	}
	page.Inventory = inventory
	return status
}

// deviceName reads a device's name for the page title. A missing device or a
// failed read leaves it empty: the page's own read reports the problem.
func (s *Service) deviceName(r *http.Request, deviceID string) string {
	if s.devices == nil || r.URL.Query().Has("fixture") {
		return ""
	}
	state, err := s.devices.DeviceState(r.Context(), deviceID)
	if err != nil {
		return ""
	}
	return state.Name
}

// historyPage always reads the durable repository; history has no fixture mode.
func (s *Service) historyPage(r *http.Request, page *webconsole.Page, deviceID string) int {
	history, status, err := webconsole.DeviceHistory(r.Context(), s.devices, r.URL.Query(), deviceID, s.now())
	if err != nil {
		s.logger.Error("console history read failed", "error", err)
	}
	page.History = history
	return status
}

// predictionsPage always reads the durable repository; it has no fixture mode.
func (s *Service) predictionsPage(r *http.Request, page *webconsole.Page, deviceID string) int {
	predictions, status, err := webconsole.DevicePredictions(r.Context(), s.devices, r.URL.Query(), deviceID, s.now())
	if err != nil {
		s.logger.Error("console prediction read failed", "error", err)
	}
	page.Predictions = predictions
	return status
}

// diagnosticsPage reads the durable assignment store; it has no fixture mode.
func (s *Service) diagnosticsPage(r *http.Request, page *webconsole.Page, deviceID string, role Role) int {
	view, status, err := webconsole.DeviceDiagnostics(r.Context(), s.diagnostics, r.URL.Query(), deviceID, role == RoleAdmin, page.CSRFToken)
	if err != nil {
		s.logger.Error("console diagnostics read failed", "error", err)
	}
	page.Diagnostics = view
	return status
}

// UseDiagnostics configures the diagnostics page after the diagnostic signing
// key is loaded. Call it before Register.
func (s *Service) UseDiagnostics(diagnostics webconsole.DiagnosticConsole) {
	s.diagnostics = diagnostics
}

// UseLifecycle configures the device lifecycle and audit report pages after
// the repository, audit public key, and factor set are loaded.
func (s *Service) UseLifecycle(lifecycle webconsole.LifecycleConsole) {
	s.lifecycle = lifecycle
}

// UseInsights configures the hardware insights page.
func (s *Service) UseInsights(insights webconsole.InsightsConsole) {
	s.insights = insights
}

// UseFleet configures the fleet hierarchy and component trend views.
func (s *Service) UseFleet(fleet webconsole.FleetConsole) {
	s.fleet = fleet
}

// UseDevices configures the enrolled device inventory reader after initialization.
func (s *Service) UseDevices(devices webconsole.DeviceReader) {
	s.devices = devices
}

// writeExport serves a bounded report as a JSON attachment. The route
// middleware has already required an administrator session.
func (s *Service) writeExport(w http.ResponseWriter, r *http.Request, doc *webconsole.ReportExport, status int, err error, deviceID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(code int, message string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if doc == nil {
		if err != nil {
			s.logger.Error("console export refused", "path", r.URL.Path, "status", status, "error", err)
		}
		switch status {
		case http.StatusForbidden:
			fail(status, "administrator role required")
		case http.StatusNotFound:
			fail(status, "not found")
		case http.StatusServiceUnavailable:
			fail(status, "report export is unavailable")
		default:
			fail(http.StatusInternalServerError, "report export failed")
		}
		return
	}
	data, merr := webconsole.MarshalExport(doc)
	if errors.Is(merr, webconsole.ErrExportTooLarge) {
		fail(http.StatusRequestEntityTooLarge, merr.Error())
		return
	}
	if merr != nil {
		s.logger.Error("console export encode failed", "error", merr)
		fail(http.StatusInternalServerError, "report export failed")
		return
	}
	current, _ := sessionFrom(r.Context())
	s.logger.Info("console report exported", "kind", doc.Kind, "subject", current.Session.Subject, "bytes", len(data))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+webconsole.ExportFilename(doc.Kind, deviceID, s.now())+`"`)
	_, _ = w.Write(data)
}

func (s *Service) exportDeviceLifecycle(w http.ResponseWriter, r *http.Request) {
	window, qerr := webconsole.ParseDeviceExportQuery(r.URL.RawQuery)
	if qerr != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, qerr.Error(), http.StatusBadRequest)
		return
	}
	deviceID := r.PathValue("device")
	doc, status, err := webconsole.BuildDeviceLifecycleExport(r.Context(), s.lifecycle, deviceID, window, true, s.now())
	s.writeExport(w, r, doc, status, err, deviceID)
}

func (s *Service) exportAuditManifests(w http.ResponseWriter, r *http.Request) {
	deviceIDs, limit, qerr := webconsole.ParseFleetExportQuery(r.URL.RawQuery)
	if qerr != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, qerr.Error(), http.StatusBadRequest)
		return
	}
	doc, status, err := webconsole.BuildAuditManifestsExport(r.Context(), s.lifecycle, deviceIDs, limit, true, s.now())
	s.writeExport(w, r, doc, status, err, "")
}

func (s *Service) saveDeviceLifecycle(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device")
	if r.URL.RawQuery != "" || !webconsole.IsDeviceLifecyclePath(r.URL.Path) {
		http.Error(w, "invalid lifecycle request", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid lifecycle form", http.StatusBadRequest)
		return
	}
	current, ok := sessionFrom(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	page := webconsole.Page{
		Title:     "Device lifecycle",
		Section:   "devices",
		Subject:   current.Session.Subject,
		Role:      string(current.Role),
		CSRFToken: current.Session.CSRFToken,
		ExpiresAt: minTime(current.Session.IdleExpiresAt, current.Session.AbsoluteExpiresAt).Format(time.RFC3339Nano),
	}
	update, rawForm, errs := webconsole.ParseLifecycleInputForm(r.PostForm)
	if len(errs) > 0 {
		view, status, loadErr := webconsole.BuildLifecycleValidationErrorView(r.Context(), s.lifecycle, deviceID, true, page.CSRFToken, rawForm, errs, s.now())
		if loadErr != nil {
			s.logger.Error("console lifecycle validation fallback failed", "device_id", deviceID, "error", loadErr)
		}
		page.Lifecycle = view
		s.writePage(w, status, page)
		return
	}
	if s.lifecycle == nil {
		view, status, _ := webconsole.BuildDeviceLifecycleView(r.Context(), nil, deviceID, r.URL.Query(), true, page.CSRFToken, s.now())
		page.Lifecycle = view
		s.writePage(w, status, page)
		return
	}
	actor := webconsoleActor{Issuer: current.Session.Issuer, Subject: current.Session.Subject}
	if _, err := s.lifecycle.SaveDeviceLifecycleInputs(r.Context(), deviceID, actor, update, s.now()); err != nil {
		s.logger.Info("console lifecycle update refused", "device_id", deviceID, "subject", current.Session.Subject, "error", err)
		view, status, loadErr := webconsole.BuildLifecycleActionFailureView(r.Context(), s.lifecycle, deviceID, page.CSRFToken, rawForm, err, s.now())
		if loadErr != nil {
			s.logger.Error("console lifecycle error reload failed", "device_id", deviceID, "error", loadErr)
		}
		page.Lifecycle = view
		s.writePage(w, status, page)
		return
	}
	consoleActionSuccess(w, r, "/console/devices/"+url.PathEscape(deviceID)+"/lifecycle?saved=1")
}

// requestDiagnostic accepts the console form, which the route middleware has
// already checked for a fresh administrator session, Origin and CSRF.
func (s *Service) requestDiagnostic(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device")
	if r.URL.RawQuery != "" || !webconsole.IsDeviceDiagnosticsPath(r.URL.Path) {
		http.Error(w, "invalid diagnostic request", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid diagnostic request", http.StatusBadRequest)
		return
	}
	s.diagnosticAction(w, r, deviceID, func(actor webconsoleActor) (string, error) {
		request, err := webconsole.ParseDiagnosticForm(r.PostForm, deviceID)
		if err != nil {
			return "", err
		}
		record, created, err := s.diagnostics.RequestDiagnostic(r.Context(), request, actor)
		return webconsole.DiagnosticNotice(record, created, false), err
	})
}

func (s *Service) cancelDiagnostic(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device")
	if r.URL.RawQuery != "" || !webconsole.IsDeviceDetailPath("/console/devices/"+deviceID) {
		http.Error(w, "invalid diagnostic request", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.PostForm) > 1 || (len(r.PostForm) == 1 && !r.PostForm.Has("_csrf")) {
		http.Error(w, "invalid diagnostic request", http.StatusBadRequest)
		return
	}
	s.diagnosticAction(w, r, deviceID, func(actor webconsoleActor) (string, error) {
		record, err := s.diagnostics.CancelDiagnostic(r.Context(), deviceID, r.PathValue("assignment"), actor)
		return webconsole.DiagnosticNotice(record, false, true), err
	})
}

type webconsoleActor = contracts.ModelActorV1

// diagnosticAction runs one action and answers with a See Other redirect to
// the diagnostics page, so a reload never repeats it, or with the page and an
// error notice when the store refuses it.
func (s *Service) diagnosticAction(w http.ResponseWriter, r *http.Request, deviceID string, action func(webconsoleActor) (string, error)) {
	current, ok := sessionFrom(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	page := webconsole.Page{Title: "Device diagnostics", Section: "devices", Subject: current.Session.Subject,
		Role: string(current.Role), CSRFToken: current.Session.CSRFToken,
		ExpiresAt: minTime(current.Session.IdleExpiresAt, current.Session.AbsoluteExpiresAt).Format(time.RFC3339Nano)}
	if s.diagnostics == nil {
		page.Diagnostics, _, _ = webconsole.DeviceDiagnostics(r.Context(), nil, nil, deviceID, false, "")
		s.writePage(w, http.StatusServiceUnavailable, page)
		return
	}
	notice, err := action(webconsoleActor{Issuer: current.Session.Issuer, Subject: current.Session.Subject})
	if err != nil {
		view, status, loadErr := webconsole.DiagnosticActionFailure(r.Context(), s.diagnostics, deviceID, true, page.CSRFToken, err)
		if loadErr != nil {
			s.logger.Error("console diagnostic action failed", "error", loadErr)
		}
		s.logger.Info("console diagnostic action refused", "resource", r.URL.Path, "subject", current.Session.Subject, "error", err)
		page.Diagnostics = view
		s.writePage(w, status, page)
		return
	}
	s.logger.Info("console diagnostic action", "resource", r.URL.Path, "subject", current.Session.Subject, "notice", notice)
	consoleActionSuccess(w, r, "/console/devices/"+url.PathEscape(deviceID)+"/diagnostics?notice="+notice)
}

func consoleActionSuccess(w http.ResponseWriter, r *http.Request, location string) {
	if r.Header.Get("Accept") == "application/json" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Location string `json:"location"`
		}{Location: location})
		return
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (s *Service) writePage(w http.ResponseWriter, status int, page webconsole.Page) {
	if err := webconsole.WritePage(w, status, page); err != nil {
		s.logger.Error("console JSON response failed", "error", err)
	}
}

func (s *Service) listBindings(w http.ResponseWriter, r *http.Request) {
	bindings, err := s.store.Bindings(r.Context(), s.issuer)
	if err != nil {
		s.logger.Error("console role list failed", "error", err)
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	noStore(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"issuer": s.issuer, "bindings": bindings})
}

type sessionKey struct{}

type sessionContext struct {
	Session Session
	Role    Role
}

func sessionFrom(ctx context.Context) (sessionContext, bool) {
	current, ok := ctx.Value(sessionKey{}).(sessionContext)
	return current, ok
}

// RequireSession authenticates a session and permits any bound role.
func (s *Service) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.protect(w, r, "", next)
	})
}

// RequireRole authenticates a session and enforces the required role. It also
// validates CSRF and Origin for state-changing methods.
func (s *Service) RequireRole(required Role, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.protect(w, r, required, next)
	})
}

// RequireFreshAdmin protects sensitive administrator mutations with the same
// session, role, Origin and CSRF checks as other protected routes.
func (s *Service) RequireFreshAdmin(next http.Handler) http.Handler {
	return s.RequireRole(RoleAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current, _ := sessionFrom(r.Context())
		now := s.now().UTC()
		if current.Session.AuthenticatedAt.IsZero() || current.Session.AuthenticatedAt.After(now) || now.Sub(current.Session.AuthenticatedAt) > 5*time.Minute {
			s.deny(w, r, RoleAdmin, "fresh_authentication_required", current.Session.Subject)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// SessionIdentity returns the authenticated issuer/subject for off-chain action
// provenance. It does not authorize an action; use the route middleware first.
func SessionIdentity(ctx context.Context) (issuer, subject string, ok bool) {
	current, ok := sessionFrom(ctx)
	if !ok {
		return "", "", false
	}
	return current.Session.Issuer, current.Session.Subject, true
}

// SessionRole returns the authenticated role bound to the request context.
// It does not authorize an action; use the route middleware first.
func SessionRole(ctx context.Context) (Role, bool) {
	current, ok := sessionFrom(ctx)
	if !ok {
		return "", false
	}
	return current.Role, true
}

func (s *Service) protect(w http.ResponseWriter, r *http.Request, required Role, next http.Handler) {
	noStore(w)
	cookie, err := r.Cookie(s.sessionCookie)
	if err != nil {
		s.deny(w, r, required, "no_session", "")
		return
	}
	if cookie.Value == "" {
		s.deny(w, r, required, "empty_session", "")
		return
	}
	session, err := s.store.Session(r.Context(), digest(cookie.Value))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.deny(w, r, required, "unknown_session", "")
			return
		}
		s.unavailable(w, r)
		return
	}
	now := s.now().UTC()
	if session.Issuer != s.issuer {
		if err := s.store.RevokeSession(r.Context(), session.IDDigest, now); err != nil {
			s.unavailable(w, r)
			return
		}
		s.deny(w, r, required, "issuer_changed", session.Subject)
		return
	}
	if !now.Before(session.IdleExpiresAt) || !now.Before(session.AbsoluteExpiresAt) || session.RevokedAt != nil {
		if err := s.store.RevokeSession(r.Context(), session.IDDigest, now); err != nil {
			s.unavailable(w, r)
			return
		}
		s.deny(w, r, required, "expired_session", session.Issuer)
		return
	}
	binding, err := s.store.Binding(r.Context(), session.Issuer, session.Subject)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			if err := s.store.RevokeSession(r.Context(), session.IDDigest, now); err != nil {
				s.unavailable(w, r)
				return
			}
			s.deny(w, r, required, "role_revoked", session.Subject)
			return
		}
		s.unavailable(w, r)
		return
	}
	if binding.Role != session.Role {
		if err := s.store.RevokeSession(r.Context(), session.IDDigest, now); err != nil {
			s.unavailable(w, r)
			return
		}
		s.deny(w, r, required, "role_changed", session.Subject)
		return
	}
	if required != "" && !binding.Role.Allows(required) {
		s.deny(w, r, required, "wrong_role", session.Subject)
		return
	}
	if isUnsafeMethod(r.Method) && !s.validCSRF(r, session.CSRFToken) {
		s.deny(w, r, required, "csrf_or_origin_rejected", session.Subject)
		return
	}
	idleExpires := minTime(now.Add(s.sessionIdle), session.AbsoluteExpiresAt)
	if err := s.store.TouchSession(r.Context(), session.IDDigest, now, idleExpires); err != nil {
		if errors.Is(err, ErrNotFound) {
			s.deny(w, r, required, "expired_session", session.Subject)
			return
		}
		s.unavailable(w, r)
		return
	}
	session.LastSeenAt, session.IdleExpiresAt = now, idleExpires
	current := sessionContext{Session: session, Role: binding.Role}
	s.logger.Info("console request", "method", r.Method, "resource", r.URL.Path, "outcome", "allowed", "issuer", session.Issuer, "subject", session.Subject, "role", binding.Role, "required_role", required)
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, current)))
}

func (s *Service) deny(w http.ResponseWriter, r *http.Request, required Role, reason, subject string) {
	s.logger.Info("console request denied", "method", r.Method, "resource", r.URL.Path, "reason", reason, "required_role", required, "subject", subject)
	switch reason {
	case "fresh_authentication_required", "wrong_role", "role_revoked", "role_changed", "csrf_or_origin_rejected":
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		http.Error(w, "authentication required", http.StatusUnauthorized)
	}
}

func (s *Service) unavailable(w http.ResponseWriter, r *http.Request) {
	s.logger.Error("console auth store unavailable", "method", r.Method, "resource", r.URL.Path)
	if wantsAuthPage(r) {
		http.Redirect(w, r, "/console/sign-in?state=unavailable", http.StatusSeeOther)
		return
	}
	http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
}

func (s *Service) validCSRF(r *http.Request, expected string) bool {
	if r.Header.Get("Origin") != s.publicOrigin {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err == nil {
			token = r.PostForm.Get("_csrf")
		}
	}
	if token == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

func (s *Service) cookie(name, value string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires.UTC(),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func allowedReturnTo(target string) bool {
	return isConsolePage(target) || target == "/admin/role-bindings"
}

func isConsolePage(target string) bool {
	switch target {
	case "/console/dashboard", "/console/dashboard/", "/console", "/console/alerts", "/console/devices", "/console/assistant", "/console/components", "/console/part-prices", "/console/replacement-budget", "/console/peripheral-surveys", "/console/feedback", "/console/agent-updates", "/console/workflows", "/console/access", "/console/onboarding", "/console/fleet", "/console/insights", "/console/recommendations":
		return true
	}
	return webconsole.IsDeviceDetailPath(target) || webconsole.IsDeviceHistoryPath(target) || webconsole.IsDevicePredictionsPath(target) || webconsole.IsDeviceDiagnosticsPath(target) || webconsole.IsDeviceLifecyclePath(target) || webconsole.IsAuditManifestsPath(target) || webconsole.IsFederatedPath(target) || webconsole.IsFleetPath(target)
}

func wantsAuthPage(r *http.Request) bool {
	return (r.URL.Path == "/auth/login" || r.URL.Path == "/auth/callback") &&
		strings.Contains(r.Header.Get("Accept"), "text/html")
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func randomToken(bytes int) (string, error) {
	buffer := make([]byte, bytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
}

// PostgresStore stores opaque identifiers as digests and keeps authorization
// bindings outside the identity provider.
type PostgresStore struct {
	db          *sql.DB
	roleJournal RoleJournal
}

// RoleJournal records a console role change outside the database (SEC12 #311).
// It is called inside the role-change transaction, before commit, with the
// GitHub team whose membership granted the role as the actor. An error rolls the
// change back, so a role change is never committed without its journal entry.
type RoleJournal func(ctx context.Context, binding Binding, actorIssuer, actorSubject string) error

// UseRoleJournal makes every later role change append to journal first.
func (s *PostgresStore) UseRoleJournal(journal RoleJournal) { s.roleJournal = journal }

func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

func (s *PostgresStore) PutLogin(ctx context.Context, transaction LoginTransaction) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO console_login_transactions
		(state_digest, nonce, code_verifier, return_to, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		transaction.StateDigest, transaction.Nonce, transaction.CodeVerifier, transaction.ReturnTo, transaction.CreatedAt, transaction.ExpiresAt)
	return err
}

func (s *PostgresStore) ConsumeLogin(ctx context.Context, stateDigest []byte, now time.Time) (LoginTransaction, error) {
	var transaction LoginTransaction
	transaction.StateDigest = stateDigest
	err := s.db.QueryRowContext(ctx, `UPDATE console_login_transactions
		SET consumed_at = $2
		WHERE state_digest = $1 AND consumed_at IS NULL AND expires_at > $2
		RETURNING nonce, code_verifier, return_to, created_at, expires_at`,
		stateDigest, now).Scan(&transaction.Nonce, &transaction.CodeVerifier, &transaction.ReturnTo, &transaction.CreatedAt, &transaction.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginTransaction{}, ErrNotFound
	}
	return transaction, err
}

func (s *PostgresStore) CreateSession(ctx context.Context, session Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO console_sessions
		(id_digest, csrf_token, issuer, subject, role, created_at, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		session.IDDigest, session.CSRFToken, session.Issuer, session.Subject, session.Role,
		session.CreatedAt, session.AuthenticatedAt, session.LastSeenAt, session.IdleExpiresAt, session.AbsoluteExpiresAt)
	return err
}

func (s *PostgresStore) Session(ctx context.Context, idDigest []byte) (Session, error) {
	var session Session
	session.IDDigest = idDigest
	err := s.db.QueryRowContext(ctx, `SELECT csrf_token, issuer, subject, role, created_at, authenticated_at, last_seen_at,
		idle_expires_at, absolute_expires_at, revoked_at
		FROM console_sessions WHERE id_digest = $1`, idDigest).Scan(
		&session.CSRFToken, &session.Issuer, &session.Subject, &session.Role, &session.CreatedAt, &session.AuthenticatedAt,
		&session.LastSeenAt, &session.IdleExpiresAt, &session.AbsoluteExpiresAt, &session.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	return session, err
}

func (s *PostgresStore) TouchSession(ctx context.Context, idDigest []byte, now, idleExpires time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE console_sessions
		SET last_seen_at = $2, idle_expires_at = $3
		WHERE id_digest = $1 AND revoked_at IS NULL AND absolute_expires_at > $2 AND idle_expires_at > $2`,
		idDigest, now, idleExpires)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) RevokeSession(ctx context.Context, idDigest []byte, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET revoked_at = $2 WHERE id_digest = $1 AND revoked_at IS NULL`, idDigest, now)
	return err
}

func (s *PostgresStore) Binding(ctx context.Context, issuer, subject string) (Binding, error) {
	var binding Binding
	err := s.db.QueryRowContext(ctx, `SELECT issuer, subject, role, created_at, updated_at
		FROM console_role_bindings WHERE issuer = $1 AND subject = $2`, issuer, subject).Scan(
		&binding.Issuer, &binding.Subject, &binding.Role, &binding.CreatedAt, &binding.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Binding{}, ErrNotFound
	}
	binding.CreatedAt, binding.UpdatedAt = binding.CreatedAt.UTC(), binding.UpdatedAt.UTC()
	return binding, err
}

func (s *PostgresStore) UpsertBinding(ctx context.Context, binding Binding) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existing Role
	err = tx.QueryRowContext(ctx, `SELECT role FROM console_role_bindings
		WHERE issuer = $1 AND subject = $2 FOR UPDATE`, binding.Issuer, binding.Subject).Scan(&existing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO console_role_bindings
		(issuer, subject, role, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (issuer, subject) DO UPDATE SET role = EXCLUDED.role, updated_at = EXCLUDED.updated_at`,
		binding.Issuer, binding.Subject, binding.Role, binding.CreatedAt, binding.UpdatedAt); err != nil {
		return err
	}
	if existing != binding.Role {
		if _, err := tx.ExecContext(ctx, `UPDATE console_sessions SET revoked_at = $3
			WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`, binding.Issuer, binding.Subject, binding.UpdatedAt); err != nil {
			return err
		}
		if s.roleJournal != nil {
			actor, ok := ctx.Value(roleActorKey{}).(roleActor)
			if !ok {
				return errors.New("a console role change needs an actor for the revocation journal")
			}
			if err := s.roleJournal(ctx, binding, actor.Issuer, actor.Subject); err != nil {
				return fmt.Errorf("revocation journal: %w", err)
			}
		}
	}
	return tx.Commit()
}

func (s *PostgresStore) RevokeSubjectSessions(ctx context.Context, issuer, subject string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET revoked_at = $3
		WHERE issuer = $1 AND subject = $2 AND revoked_at IS NULL`, issuer, subject, now)
	return err
}

func (s *PostgresStore) Bindings(ctx context.Context, issuer string) ([]Binding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT issuer, subject, role, created_at, updated_at
		FROM console_role_bindings WHERE issuer = $1 ORDER BY subject`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bindings := make([]Binding, 0)
	for rows.Next() {
		var binding Binding
		if err := rows.Scan(&binding.Issuer, &binding.Subject, &binding.Role, &binding.CreatedAt, &binding.UpdatedAt); err != nil {
			return nil, err
		}
		binding.CreatedAt, binding.UpdatedAt = binding.CreatedAt.UTC(), binding.UpdatedAt.UTC()
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}
