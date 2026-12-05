package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

// Provider is an identity provider that users sign in with. Create one with
// [NewOIDC] or [NewGitHub]. A Provider is safe for concurrent use.
type Provider interface {
	// Name identifies the provider in the application, for example
	// "google". It appears in URLs and in the audit log.
	Name() string
	// Issuer identifies the provider in stored identities, for example
	// "https://accounts.google.com".
	Issuer() string

	// authCodeURL returns the URL that starts a sign-in at the provider.
	authCodeURL(state, nonce, verifier string) string
	// exchange redeems an authorization code and returns the verified
	// account.
	exchange(ctx context.Context, code, verifier, nonce string) (External, error)
}

// GoogleIssuer is Google's OpenID Connect issuer. Pass it to [NewOIDC] to
// sign users in with Google.
const GoogleIssuer = "https://accounts.google.com"

// OIDCConfig configures an OpenID Connect provider for [NewOIDC].
type OIDCConfig struct {
	// Name identifies the provider, for example "google": 1 to 32
	// lowercase letters, digits, and hyphens.
	Name string
	// Issuer is the provider's issuer URL, for example [GoogleIssuer]. Its
	// discovery document must name the same issuer.
	Issuer string
	// ClientID and ClientSecret are the application's credentials at the
	// provider.
	ClientID, ClientSecret string
	// RedirectURL is the application's callback URL, registered at the
	// provider.
	RedirectURL string
	// Scopes to ask for. The default is openid, email, and profile; openid
	// is always added.
	Scopes []string
	// HTTPClient makes discovery, key, and token requests. The default has
	// a 30-second timeout.
	HTTPClient *http.Client
}

type oidcProvider struct {
	name, issuer string
	rp           rp.RelyingParty
}

// nonceKey carries the expected nonce to the ID token verifier.
type nonceKey struct{}

func nonceFrom(ctx context.Context) string {
	n, ok := ctx.Value(nonceKey{}).(string)
	if !ok {
		// An empty expected nonce matches only a token without one, and
		// every sign-in sends one, so verification fails.
		return ""
	}
	return n
}

// NewOIDC returns an OpenID Connect provider, such as Google. It fetches
// the issuer's discovery document, so it makes a network request.
//
// Every sign-in uses the authorization code flow with PKCE (S256) and a
// nonce. The ID token must be signed with an algorithm the discovery
// document lists, by a key from the issuer's key set, for this client, by
// this issuer, and unexpired.
func NewOIDC(ctx context.Context, cfg OIDCConfig) (Provider, error) {
	if err := checkName(cfg.Name); err != nil {
		return nil, err
	}
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, fmt.Errorf("%w: Issuer, ClientID, and RedirectURL are required", ErrConfig)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeEmail, oidc.ScopeProfile}
	}
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	r, err := rp.NewRelyingPartyOIDC(ctx, cfg.Issuer, cfg.ClientID, cfg.ClientSecret, cfg.RedirectURL, scopes,
		rp.WithHTTPClient(httpClient(cfg.HTTPClient)),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithVerifierOpts(rp.WithNonce(nonceFrom)))
	if err != nil {
		return nil, fmt.Errorf("federation: setting up %s: %w", cfg.Name, err)
	}
	return &oidcProvider{name: cfg.Name, issuer: cfg.Issuer, rp: r}, nil
}

func (p *oidcProvider) Name() string   { return p.name }
func (p *oidcProvider) Issuer() string { return p.issuer }

func (p *oidcProvider) authCodeURL(state, nonce, verifier string) string {
	return rp.AuthURL(state, p.rp,
		rp.WithCodeChallenge(oidc.NewSHACodeChallenge(verifier)),
		rp.AuthURLOpt(rp.WithURLParam("nonce", nonce)))
}

func (p *oidcProvider) exchange(ctx context.Context, code, verifier, nonce string) (External, error) {
	ctx = context.WithValue(ctx, nonceKey{}, nonce)
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, code, p.rp, rp.WithCodeVerifier(verifier))
	if err != nil {
		return External{}, err
	}
	c := tokens.IDTokenClaims
	if c == nil {
		return External{}, rp.ErrMissingIDToken
	}
	return External{
		Provider: p.name, Issuer: p.issuer, Subject: c.Subject,
		Email: c.Email, EmailVerified: bool(c.EmailVerified), Name: c.Name,
	}, nil
}

// GitHubConfig configures GitHub, or GitHub Enterprise Server, for
// [NewGitHub].
type GitHubConfig struct {
	// Name identifies the provider. The default is "github".
	Name string
	// ClientID and ClientSecret are the OAuth app's or GitHub App's
	// credentials.
	ClientID, ClientSecret string
	// RedirectURL is the application's callback URL, registered with the
	// app.
	RedirectURL string
	// BaseURL is the web address, and the issuer of stored identities. The
	// default is "https://github.com".
	BaseURL string
	// APIURL is the REST API address. The default is
	// "https://api.github.com", or BaseURL followed by "/api/v3" when
	// BaseURL is set.
	APIURL string
	// HTTPClient makes token and API requests. The default has a 30-second
	// timeout.
	HTTPClient *http.Client
}

const (
	githubBaseURL = "https://github.com"
	githubAPIURL  = "https://api.github.com"
	// maxAPIBody bounds what the library reads from GitHub's API.
	maxAPIBody = 1 << 20
)

type githubProvider struct {
	name, issuer, api string
	oauth             *oauth2.Config
	client            *http.Client
}

// NewGitHub returns GitHub as a provider. GitHub isn't an OpenID Connect
// provider, so the library signs in with OAuth 2 and PKCE (S256), and
// reads the account from GitHub's REST API with the access token: the
// subject is the numeric account ID, which never changes, not the login,
// which can. The access token isn't kept.
func NewGitHub(cfg GitHubConfig) (Provider, error) {
	if cfg.Name == "" {
		cfg.Name = "github"
	}
	if err := checkName(cfg.Name); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, fmt.Errorf("%w: ClientID and RedirectURL are required", ErrConfig)
	}
	base, api := strings.TrimSuffix(cfg.BaseURL, "/"), strings.TrimSuffix(cfg.APIURL, "/")
	switch {
	case base == "" && api == "":
		base, api = githubBaseURL, githubAPIURL
	case base == "":
		return nil, fmt.Errorf("%w: APIURL needs BaseURL", ErrConfig)
	case api == "":
		api = base + "/api/v3"
	}
	for _, u := range []string{base, api} {
		if parsed, err := url.Parse(u); err != nil || parsed.Host == "" ||
			(parsed.Scheme != "https" && parsed.Scheme != "http") {
			return nil, fmt.Errorf("%w: %q is not an absolute URL", ErrConfig, u)
		}
	}
	return &githubProvider{
		name: cfg.Name, issuer: base, api: api, client: httpClient(cfg.HTTPClient),
		oauth: &oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Scopes: []string{"read:user", "user:email"},
			Endpoint: oauth2.Endpoint{
				AuthURL: base + "/login/oauth/authorize", TokenURL: base + "/login/oauth/access_token",
				AuthStyle: oauth2.AuthStyleInParams,
			},
		},
	}, nil
}

func (p *githubProvider) Name() string   { return p.name }
func (p *githubProvider) Issuer() string { return p.issuer }

func (p *githubProvider) authCodeURL(state, _, verifier string) string {
	return p.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
}

func (p *githubProvider) exchange(ctx context.Context, code, verifier, _ string) (External, error) {
	tok, err := p.oauth.Exchange(context.WithValue(ctx, oauth2.HTTPClient, p.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return External{}, err
	}
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := p.get(ctx, tok.AccessToken, "/user", &user); err != nil {
		return External{}, err
	}
	if user.ID <= 0 {
		return External{}, errors.New("federation: GitHub returned no account ID")
	}
	ext := External{
		Provider: p.name, Issuer: p.issuer, Subject: strconv.FormatInt(user.ID, 10),
		Name: user.Name, Login: user.Login,
	}
	ext.Email = p.verifiedEmail(ctx, tok.AccessToken)
	ext.EmailVerified = ext.Email != ""
	return ext, nil
}

// verifiedEmail returns the account's primary email address if GitHub
// says it's verified, or "" when it isn't or can't be read, for example
// because the user didn't grant the user:email scope.
func (p *githubProvider) verifiedEmail(ctx context.Context, accessToken string) string {
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := p.get(ctx, accessToken, "/user/emails", &emails); err != nil {
		return ""
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email
		}
	}
	return ""
}

func (p *githubProvider) get(ctx context.Context, accessToken, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.api+path, http.NoBody)
	if err != nil {
		return fmt.Errorf("federation: GitHub request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-Github-Api-Version", "2022-11-28")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("federation: GitHub %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("federation: GitHub %s: status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIBody)).Decode(into); err != nil {
		return fmt.Errorf("federation: GitHub %s: %w", path, err)
	}
	return nil
}

func httpClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: defaultHTTPTimeout}
}

func checkName(name string) error {
	if name == "" || len(name) > maxNameLen {
		return fmt.Errorf("%w: provider name must be 1 to %d characters", ErrConfig, maxNameLen)
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("%w: provider name %q must be lowercase letters, digits, and hyphens", ErrConfig, name)
		}
	}
	return nil
}
