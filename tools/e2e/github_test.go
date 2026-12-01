//go:build linux

package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub serves the GitHub OAuth web flow and the API reads the controller
// makes at sign-in: the user and one team membership. It enforces the client
// secret, PKCE S256, one-time codes and the exact redirect URI.
type fakeGitHub struct {
	server       *httptest.Server
	clientID     string
	clientSecret string

	mu     sync.Mutex
	users  map[string]fakeGitHubUser
	login  string // account that signs in at the next authorization
	codes  map[string]fakeGitHubCode
	tokens map[string]string // access token -> login
}

type fakeGitHubUser struct {
	ID        int64
	TwoFactor bool
	Member    bool
}

type fakeGitHubCode struct {
	login, challenge, redirectURI string
	used                          bool
}

func newFakeGitHub(t testing.TB, clientID, clientSecret string, users map[string]fakeGitHubUser) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{clientID: clientID, clientSecret: clientSecret, users: users,
		codes: map[string]fakeGitHubCode{}, tokens: map[string]string{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHub) URL() string { return f.server.URL }

func (f *fakeGitHub) SetLogin(login string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.login = login
}

func (f *fakeGitHub) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/login/oauth/authorize":
		f.authorize(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
		f.token(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		login, user, ok := f.bearer(r)
		if !ok {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": user.ID, "login": login, "two_factor_authentication": user.TwoFactor})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/orgs/"):
		login, user, ok := f.bearer(r)
		if !ok {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/orgs/"+githubOrg+"/teams/"+githubAdminTeam+"/memberships/"+login || !user.Member {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"state": "active", "role": "member"})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeGitHub) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if query.Get("client_id") != f.clientID || query.Get("code_challenge_method") != "S256" ||
		query.Get("code_challenge") == "" || query.Get("state") == "" || query.Get("redirect_uri") == "" ||
		!strings.Contains(query.Get("scope"), "read:org") {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	code, err := randomToken(24)
	if err != nil {
		http.Error(w, "generate code", http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.codes[code] = fakeGitHubCode{login: f.login, challenge: query.Get("code_challenge"), redirectURI: query.Get("redirect_uri")}
	f.mu.Unlock()
	redirect, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}
	values := redirect.Query()
	values.Set("code", code)
	values.Set("state", query.Get("state"))
	redirect.RawQuery = values.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (f *fakeGitHub) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid token form", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("client_id") != f.clientID || r.PostForm.Get("client_secret") != f.clientSecret {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code := r.PostForm.Get("code")
	entry, found := f.codes[code]
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || entry.used || entry.redirectURI != r.PostForm.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != entry.challenge {
		writeJSON(w, http.StatusOK, map[string]any{"error": "bad_verification_code"})
		return
	}
	entry.used = true
	f.codes[code] = entry
	token, err := randomToken(24)
	if err != nil {
		http.Error(w, "generate token", http.StatusInternalServerError)
		return
	}
	f.tokens[token] = entry.login
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "bearer", "scope": "read:org,read:user"})
}

func (f *fakeGitHub) bearer(r *http.Request) (string, fakeGitHubUser, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", fakeGitHubUser{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	login, ok := f.tokens[token]
	if !ok {
		return "", fakeGitHubUser{}, false
	}
	user, ok := f.users[login]
	return login, user, ok
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
