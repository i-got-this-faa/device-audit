package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// GitHubIssuer is the session issuer for GitHub sign-in. Sessions and role
// bindings are keyed by it and the numeric GitHub user ID.
const GitHubIssuer = "https://github.com"

// Identity is the verified subset of a GitHub sign-in used for local
// authorization.
type Identity struct {
	Issuer  string
	Subject string
	Nonce   string
	// AuthenticatedAt is when the provider completed this authorization.
	AuthenticatedAt time.Time
	AMR             []string
	// Role is the console role this sign-in grants. Empty denies the sign-in.
	Role Role
	// GrantedBy names what granted Role, such as "github-team:org/team". It is
	// the actor the revocation journal records for the role change.
	GrantedBy string
}

type IdentityProvider interface {
	AuthCodeURL(ctx context.Context, state, nonce, codeVerifier string) (string, error)
	Exchange(ctx context.Context, code, codeVerifier, nonce string) (Identity, error)
}

// GitHubConfig configures the GitHub OAuth app sign-in. WebURL and APIURL
// default to github.com and exist so tests can point at a fake GitHub.
type GitHubConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Org          string
	AdminTeam    string
	WebURL       string
	APIURL       string
	HTTPClient   *http.Client
	Now          func() time.Time
}

// GitHubProvider signs operators in with the GitHub OAuth web flow and reads
// their admin-team membership on every sign-in.
type GitHubProvider struct {
	oauth      oauth2.Config
	apiURL     string
	org        string
	team       string
	httpClient *http.Client
	now        func() time.Time
}

func NewGitHubProvider(cfg GitHubConfig) *GitHubProvider {
	if cfg.WebURL == "" {
		cfg.WebURL = "https://github.com"
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "https://api.github.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	webURL := strings.TrimRight(cfg.WebURL, "/")
	return &GitHubProvider{
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint: oauth2.Endpoint{
				AuthURL:   webURL + "/login/oauth/authorize",
				TokenURL:  webURL + "/login/oauth/access_token",
				AuthStyle: oauth2.AuthStyleInParams,
			},
			// read:user exposes two_factor_authentication on /user; read:org
			// exposes private team membership.
			Scopes: []string{"read:user", "read:org"},
		},
		apiURL:     strings.TrimRight(cfg.APIURL, "/"),
		org:        cfg.Org,
		team:       cfg.AdminTeam,
		httpClient: cfg.HTTPClient,
		now:        cfg.Now,
	}
}

func (p *GitHubProvider) AuthCodeURL(_ context.Context, state, _, codeVerifier string) (string, error) {
	return p.oauth.AuthCodeURL(state,
		oauth2.S256ChallengeOption(codeVerifier),
		oauth2.SetAuthURLParam("allow_signup", "false"),
	), nil
}

// Exchange redeems the code and reads the account and its team membership.
// GitHub OAuth has no ID token, so it has no nonce: the state cookie and PKCE
// verifier already bind this callback to the login transaction, and the
// transaction's nonce is echoed back so the service check stays uniform.
func (p *GitHubProvider) Exchange(ctx context.Context, code, codeVerifier, nonce string) (Identity, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient)
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return Identity{}, fmt.Errorf("exchange authorization code: %w", err)
	}
	authenticatedAt := p.now().UTC()
	var user struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		TwoFactor bool   `json:"two_factor_authentication"`
	}
	if status, err := p.get(ctx, token.AccessToken, "/user", &user); err != nil {
		return Identity{}, err
	} else if status != http.StatusOK {
		return Identity{}, fmt.Errorf("read GitHub user: status %d", status)
	}
	if user.ID <= 0 || user.Login == "" {
		return Identity{}, errors.New("GitHub user response has no id or login")
	}
	identity := Identity{
		Issuer:          GitHubIssuer,
		Subject:         strconv.FormatInt(user.ID, 10),
		Nonce:           nonce,
		AuthenticatedAt: authenticatedAt,
	}
	if user.TwoFactor {
		identity.AMR = []string{"mfa"}
	}
	var membership struct {
		State string `json:"state"`
	}
	path := "/orgs/" + url.PathEscape(p.org) + "/teams/" + url.PathEscape(p.team) + "/memberships/" + url.PathEscape(user.Login)
	status, err := p.get(ctx, token.AccessToken, path, &membership)
	switch {
	case err != nil:
		return Identity{}, err
	case status == http.StatusOK && membership.State == "active":
		identity.Role = RoleAdmin
		identity.GrantedBy = "github-team:" + p.org + "/" + p.team
	case status == http.StatusOK || status == http.StatusNotFound:
		// Pending invitations and non-members are not admins.
	default:
		return Identity{}, fmt.Errorf("read GitHub team membership: status %d", status)
	}
	return identity, nil
}

// get reads one GitHub API resource. It decodes the body only on 200.
func (p *GitHubProvider) get(ctx context.Context, accessToken, path string, into any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.apiURL+path, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	response, err := p.httpClient.Do(request)
	if err != nil {
		return 0, fmt.Errorf("GitHub API request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return response.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(into); err != nil {
		return 0, fmt.Errorf("decode GitHub API response: %w", err)
	}
	return response.StatusCode, nil
}
