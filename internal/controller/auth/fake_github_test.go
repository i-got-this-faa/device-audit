package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub serves the GitHub OAuth web flow and the two API reads the
// provider makes. It enforces client credentials, PKCE S256, one-time codes
// and the exact redirect URI.
type fakeGitHub struct {
	server       *httptest.Server
	clientID     string
	clientSecret string
	org, team    string

	mu        sync.Mutex
	user      fakeGitHubUser
	codes     map[string]fakeGitHubCode
	tokens    map[string]fakeGitHubUser
	lastCode  string
	lastToken string
	// onToken runs during each token exchange, for clock tests.
	onToken func()
}

type fakeGitHubUser struct {
	ID        int64
	Login     string
	TwoFactor bool
	Member    bool
}

type fakeGitHubCode struct {
	user        fakeGitHubUser
	challenge   string
	redirectURI string
	used        bool
}

func newFakeGitHub(t *testing.T, clientID, clientSecret, org, team string) *fakeGitHub {
	t.Helper()
	fake := &fakeGitHub{
		clientID: clientID, clientSecret: clientSecret, org: org, team: team,
		user:   fakeGitHubUser{ID: 1001, Login: "octo-admin", TwoFactor: true, Member: true},
		codes:  make(map[string]fakeGitHubCode),
		tokens: make(map[string]fakeGitHubUser),
	}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.handle))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeGitHub) URL() string { return f.server.URL }

// SetUser chooses the account that signs in at the next authorization.
func (f *fakeGitHub) SetUser(user fakeGitHubUser) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.user = user
}

func (f *fakeGitHub) LastCode() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastCode
}

func (f *fakeGitHub) LastToken() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastToken
}

func (f *fakeGitHub) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/login/oauth/authorize":
		f.authorize(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
		f.token(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		user, ok := f.bearer(r)
		if !ok {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": user.ID, "login": user.Login, "two_factor_authentication": user.TwoFactor})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/orgs/"):
		user, ok := f.bearer(r)
		if !ok {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		want := "/orgs/" + f.org + "/teams/" + f.team + "/memberships/" + user.Login
		if r.URL.Path != want || !user.Member {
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
	f.codes[code] = fakeGitHubCode{user: f.user, challenge: query.Get("code_challenge"), redirectURI: query.Get("redirect_uri")}
	f.lastCode = code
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
	if f.onToken != nil {
		f.onToken()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code := r.PostForm.Get("code")
	entry, found := f.codes[code]
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || entry.used || entry.redirectURI != r.PostForm.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != entry.challenge {
		// GitHub reports a bad code as a 200 with an error body.
		writeJSON(w, http.StatusOK, map[string]any{"error": "bad_verification_code"})
		return
	}
	entry.used = true
	f.codes[code] = entry
	token := "gho_fake_" + strconv.Itoa(len(f.tokens)) + "_" + code[:8]
	f.tokens[token] = entry.user
	f.lastToken = token
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "bearer", "scope": "read:org,read:user"})
}

func (f *fakeGitHub) bearer(r *http.Request) (fakeGitHubUser, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return fakeGitHubUser{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.tokens[token]
	return user, ok
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
