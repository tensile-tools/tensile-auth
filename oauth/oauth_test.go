package oauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/oauth"
)

var (
	keyOnce sync.Once
	key     *rsa.PrivateKey
)

func signingKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return key
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

const (
	appSecret   = "app-secret-0123456789abcdefghijklmnop"
	appRedirect = "https://app.example/callback"
)

type env struct {
	t      *testing.T
	svc    *auth.Service
	store  *memstore.Store
	p      *oauth.Provider
	srv    *httptest.Server
	clock  *clock
	human  auth.Token
	who    auth.Principal
	signed bool   // whether requests carry the human session
	proof  string // a DPoP proof that call sends, when set
}

func newEnv(t *testing.T, configure ...func(*env, *oauth.Config)) *env {
	t.Helper()
	return newEnvWith(t, nil, configure...)
}

// newEnvWith is newEnv with extra service options.
func newEnvWith(t *testing.T, opts []auth.Option, configure ...func(*env, *oauth.Config)) *env {
	t.Helper()
	e := &env{t: t, store: memstore.New(), clock: &clock{now: time.Now().UTC().Truncate(time.Second)}}
	svc, err := auth.New(e.store, append([]auth.Option{auth.WithClock(e.clock.Now)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	e.srv = httptest.NewUnstartedServer(nil)
	issuer := "http://" + e.srv.Listener.Addr().String()
	cfg := oauth.Config{
		Issuer:      issuer,
		SigningKey:  signingKey(t),
		KeyID:       "k1",
		Interaction: issuer + "/consent",
		Claims: func(_ context.Context, u auth.UserID, scopes []string) (map[string]any, error) {
			if slices.Contains(scopes, oauth.ScopeEmail) {
				return map[string]any{"email": string(u) + "@example.com", "sub": "spoofed"}, nil
			}
			return map[string]any{}, nil
		},
		Clients: []oauth.Client{
			oauth.GitHubCLI(),
			{
				ID: "app", Name: "Example app", SecretHashes: [][32]byte{oauth.HashSecret(appSecret)},
				RedirectURIs: []string{appRedirect}, Refresh: true,
				Grants: []oauth.GrantType{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken},
			},
			{
				ID: "first", Name: "First party", RedirectURIs: []string{appRedirect}, FirstParty: true,
				Grants: []oauth.GrantType{oauth.GrantAuthorizationCode},
			},
			{ID: "agentctl", Name: "Agent CLI", Grants: []oauth.GrantType{oauth.GrantTokenExchange}},
		},
	}
	for _, c := range configure {
		c(e, &cfg)
	}
	e.p, err = oauth.New(svc, e.store, e.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.p.Register(mux, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if e.signed {
				if p, authErr := svc.Authenticate(r.Context(), e.human.Reveal()); authErr == nil {
					r = r.WithContext(auth.WithPrincipal(r.Context(), p))
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	e.srv.Config.Handler = mux
	e.srv.Start()
	t.Cleanup(e.srv.Close)
	e.human, e.who, err = svc.StartSession(t.Context(), "alice", auth.StartOptions{
		Scopes: []string{"gist", "read:org", "repo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// call sends a form to path and decodes the JSON response.
func (e *env) call(path string, form url.Values, basic ...string) (status int, body map[string]any) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if len(basic) == 2 {
		req.SetBasicAuth(basic[0], basic[1])
	}
	if e.proof != "" {
		req.Header.Set("DPoP", e.proof)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(raw) > 0 {
		if err = json.Unmarshal(raw, &body); err != nil {
			e.t.Fatalf("decoding %s: %v: %s", path, err, raw)
		}
	}
	return resp.StatusCode, body
}

func str(m map[string]any, k string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

// authorize starts an authorization request and returns where the
// provider redirected.
func (e *env) authorize(params url.Values) *url.URL {
	e.t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, e.srv.URL+oauth.PathAuthorize+"?"+params.Encode(), http.NoBody)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, readErr := io.ReadAll(resp.Body)
		e.t.Fatalf("authorize: status %d: %s %v", resp.StatusCode, body, readErr)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

const verifier = "a-code-verifier-of-at-least-43-characters-0123456789"

func codeParams(client string) url.Values {
	return url.Values{
		"client_id": {client}, "redirect_uri": {appRedirect}, "response_type": {"code"},
		"scope": {"openid email repo admin"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {oidc.NewSHACodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
}

// code runs the code flow through the interaction page and returns the
// code.
func (e *env) code() string {
	e.t.Helper()
	e.signed = true
	to := e.authorize(codeParams("app"))
	id := to.Query().Get("request")
	if id == "" {
		e.t.Fatalf("authorize redirected to %s, want the interaction page", to)
	}
	req, err := e.p.Authorization(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	if req.ClientName == "" || !slices.Contains(req.Scopes, "repo") {
		e.t.Fatalf("Authorization = %+v", req)
	}
	back, err := e.p.Approve(e.t.Context(), e.who, id)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := url.Parse(back)
	if err != nil {
		e.t.Fatal(err)
	}
	if got := u.Query().Get("state"); got != "st-1" || u.Query().Get("iss") != e.srv.URL {
		e.t.Fatalf("redirect %s lacks state or iss", back)
	}
	return u.Query().Get("code")
}

func exchange(code, redirect, codeVerifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {codeVerifier},
	}
}

func (e *env) verifyIDToken(raw string) map[string]any {
	e.t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		e.t.Fatal(err)
	}
	_, keys := e.call(oauth.PathKeys, nil)
	set, err := json.Marshal(keys)
	if err != nil {
		e.t.Fatal(err)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(set, &jwks); err != nil {
		e.t.Fatal(err)
	}
	var claims map[string]any
	if err := tok.Claims(jwks.Key("k1")[0].Key, &claims); err != nil {
		e.t.Fatalf("ID token doesn't verify with the published key: %v", err)
	}
	return claims
}

func TestDeviceFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	gh := url.Values{"client_id": {oauth.GitHubCLIClientID}, "client_secret": {"34ddeff2b558a23d38fba8a6de74f086ede1cc0b"}}
	form := url.Values{"scope": {"repo read:org gist workflow"}}
	for k, v := range gh {
		form[k] = v
	}
	status, dev := e.call(oauth.PathDeviceCode, form)
	if status != http.StatusOK || !strings.HasPrefix(str(dev, "device_code"), "tsd_") ||
		str(dev, "verification_uri") != e.srv.URL+oauth.DefaultDevicePage || dev["interval"] != 5.0 {
		t.Fatalf("device code response %d: %v", status, dev)
	}
	poll := url.Values{"grant_type": {string(oauth.GrantDeviceCode)}, "device_code": {str(dev, "device_code")}}
	for k, v := range gh {
		poll[k] = v
	}
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "authorization_pending" {
		t.Fatalf("first poll: %v, want authorization_pending", r)
	}
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "slow_down" {
		t.Fatalf("immediate second poll: %v, want slow_down", r)
	}
	e.clock.Advance(5 * time.Second)
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "authorization_pending" {
		t.Fatalf("poll after the interval: %v, want authorization_pending", r)
	}

	userCode := strings.ToLower(str(dev, "user_code"))
	req, err := e.p.DeviceRequest(t.Context(), e.who, userCode)
	if err != nil {
		t.Fatal(err)
	}
	if req.ClientName != "GitHub CLI" || !slices.Equal(req.Scopes, []string{"gist", "read:org", "repo", "workflow"}) {
		t.Fatalf("DeviceRequest = %+v", req)
	}
	if err = e.p.ApproveDevice(t.Context(), e.who, userCode); err != nil {
		t.Fatal(err)
	}
	if err = e.p.ApproveDevice(t.Context(), e.who, userCode); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("approving twice: err = %v, want ErrFactorRejected", err)
	}
	e.clock.Advance(5 * time.Second)
	status, tok := e.call(oauth.PathToken, poll)
	if status != http.StatusOK || !strings.HasPrefix(str(tok, "access_token"), "tso_") || str(tok, "refresh_token") != "" {
		t.Fatalf("token response %d: %v", status, tok)
	}
	p, err := e.svc.Authenticate(t.Context(), str(tok, "access_token"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Client != oauth.GitHubCLIClientID || !slices.Equal(p.Scopes, []string{"gist", "read:org", "repo"}) ||
		p.ExpiresAt.Sub(e.clock.Now()) < 300*24*time.Hour {
		t.Fatalf("gh token principal = %+v; want gh's client, the session's scopes, and a long life", p)
	}
	e.clock.Advance(5 * time.Second)
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "expired_token" {
		t.Fatalf("poll after the token was issued: %v, want expired_token", r)
	}
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventDeviceApproved, auth.EventOAuthGranted}})
	if err != nil || len(evs) != 2 || evs[0].Factor != oauth.GitHubCLIClientID {
		t.Fatalf("audit events = %+v, %v", evs, err)
	}
}

func TestDeviceFlowDeniedAndExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	start := func() (url.Values, string) {
		_, dev := e.call(oauth.PathDeviceCode, url.Values{"client_id": {oauth.GitHubCLIClientID}, "scope": {"repo"}})
		return url.Values{
			"client_id": {oauth.GitHubCLIClientID}, "grant_type": {string(oauth.GrantDeviceCode)},
			"device_code": {str(dev, "device_code")},
		}, str(dev, "user_code")
	}
	poll, code := start()
	if err := e.p.DenyDevice(t.Context(), e.who, code); err != nil {
		t.Fatal(err)
	}
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "access_denied" {
		t.Fatalf("poll after denial: %v, want access_denied", r)
	}
	poll, code = start()
	if err := e.p.ApproveDevice(t.Context(), e.who, code); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Revoke(t.Context(), e.who.Session); err != nil {
		t.Fatal(err)
	}
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "invalid_grant" {
		t.Fatalf("poll after the approving session was revoked: %v, want invalid_grant", r)
	}
	var err error
	if _, e.who, err = e.svc.StartSession(t.Context(), "alice", auth.StartOptions{Scopes: []string{"repo"}}); err != nil {
		t.Fatal(err)
	}
	poll, code = start()
	e.clock.Advance(oauth.DeviceCodeTTL)
	if err := e.p.ApproveDevice(t.Context(), e.who, code); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("approving with a stale session: err = %v, want ErrStepUpRequired", err)
	}
	if _, r := e.call(oauth.PathToken, poll); str(r, "error") != "expired_token" {
		t.Fatalf("poll after expiry: %v, want expired_token", r)
	}
	if err := e.p.ApproveDevice(t.Context(), e.who, "NOT-A-CODE"); err == nil {
		t.Fatal("approving a malformed code succeeded")
	}
	_, other := e.call(oauth.PathDeviceCode, url.Values{"client_id": {"app"}, "client_secret": {appSecret}})
	if str(other, "error") != "unauthorized_client" {
		t.Fatalf("device flow for a client without it: %v, want unauthorized_client", other)
	}
}

func TestCodeIsSingleUseAndBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	code := e.code()
	if !strings.HasPrefix(code, "tsc_") {
		t.Fatalf("code = %q, want a tsc_ code", code)
	}
	status, tok := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret)
	if status != http.StatusOK || !strings.HasPrefix(str(tok, "refresh_token"), "tsr_") {
		t.Fatalf("exchange %d: %v", status, tok)
	}
	if got := str(tok, "scope"); got != "email openid repo" {
		t.Fatalf("scope = %q; want the requested scopes the session holds and the OpenID scopes", got)
	}
	claims := e.verifyIDToken(str(tok, "id_token"))
	if claims["sub"] != "alice" || claims["nonce"] != "n-1" || claims["iss"] != e.srv.URL ||
		claims["email"] != nil || claims["at_hash"] == nil || claims["auth_time"] == nil {
		t.Fatalf("ID token claims = %v", claims)
	}
	if _, again := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret); str(again, "error") != "invalid_grant" {
		t.Fatalf("second exchange: %v, want invalid_grant", again)
	}
	for name, form := range map[string]url.Values{
		"wrong redirect": exchange(e.code(), "https://app.example/other", verifier),
		"wrong verifier": exchange(e.code(), appRedirect, verifier+"x"),
		"no verifier":    exchange(e.code(), appRedirect, ""),
	} {
		if _, r := e.call(oauth.PathToken, form, "app", appSecret); str(r, "error") != "invalid_grant" && str(r, "error") != "invalid_request" {
			t.Errorf("%s: %v, want invalid_grant", name, r)
		}
	}
	stolen := e.code()
	if _, r := e.call(oauth.PathToken, exchange(stolen, appRedirect, verifier), "app", "wrong-secret"); str(r, "error") != "invalid_client" {
		t.Fatalf("wrong secret: %v, want invalid_client", r)
	}
	e.clock.Advance(oauth.CodeTTL)
	if _, r := e.call(oauth.PathToken, exchange(stolen, appRedirect, verifier), "app", appSecret); str(r, "error") != "invalid_grant" {
		t.Fatalf("expired code: %v, want invalid_grant", r)
	}
}

func TestPromptAndMaxAge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	params := func(client string, extra ...string) url.Values {
		v := codeParams(client)
		for i := 0; i+1 < len(extra); i += 2 {
			v.Set(extra[i], extra[i+1])
		}
		return v
	}
	if u := e.authorize(params("first", "prompt", "none")); u.Query().Get("error") != "login_required" {
		t.Fatalf("prompt=none signed out: %s, want login_required", u)
	}
	e.signed = true
	if u := e.authorize(params("app", "prompt", "none")); u.Query().Get("error") != "consent_required" {
		t.Fatalf("prompt=none for a third-party client: %s, want consent_required", u)
	}
	if u := e.authorize(params("first", "prompt", "none")); u.Query().Get("code") == "" {
		t.Fatalf("prompt=none for a first-party client: %s, want a code", u)
	}
	if u := e.authorize(params("first")); u.Query().Get("code") == "" {
		t.Fatalf("first-party client: %s, want a code without consent", u)
	}
	e.clock.Advance(time.Second)
	u := e.authorize(params("first", "prompt", "login"))
	id := u.Query().Get("request")
	if id == "" {
		t.Fatalf("prompt=login: %s, want the interaction page", u)
	}
	if _, err := e.p.Approve(t.Context(), e.who, id); !errors.Is(err, oauth.ErrLoginRequired) {
		t.Fatalf("approving prompt=login with the old session: err = %v, want ErrLoginRequired", err)
	}
	_, fresh, err := e.svc.StartSession(t.Context(), "alice", auth.StartOptions{Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.Approve(t.Context(), fresh, id); err != nil {
		t.Fatalf("approving prompt=login after signing in again: %v", err)
	}
	e.clock.Advance(oauth.ApproveFreshFor + time.Second)
	if u := e.authorize(params("first")); u.Query().Get("request") == "" {
		t.Fatalf("first-party client with a stale session: %s, want the interaction page", u)
	}
	if u := e.authorize(params("app", "response_mode", "fragment")); !strings.Contains(u.Fragment, "error=invalid_request") {
		t.Fatalf("response_mode=fragment: %s, want invalid_request", u)
	}
	noPKCE := params("first")
	noPKCE.Del("code_challenge")
	if u := e.authorize(noPKCE); u.Query().Get("error") != "invalid_request" {
		t.Fatalf("public client without PKCE: %s, want invalid_request", u)
	}
	if u, err := url.Parse(mustDeny(t, e)); err != nil || u.Query().Get("error") != "access_denied" {
		t.Fatalf("Deny redirect = %v, %v", u, err)
	}
}

func TestUnredirectableErrorsShowAPage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := codeParams("app")
	v.Set("redirect_uri", "https://evil.example/callback")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+oauth.PathAuthorize+"?"+v.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(string(body), "invalid_request") || strings.Contains(string(body), "evil.example") {
		t.Fatalf("unregistered redirect URI: %d %s: %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
}

func mustDeny(t *testing.T, e *env) string {
	t.Helper()
	u := e.authorize(codeParams("app"))
	to, err := e.p.Deny(t.Context(), u.Query().Get("request"))
	if err != nil {
		t.Fatal(err)
	}
	return to
}

func TestRefreshOverHTTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.call(oauth.PathToken, exchange(e.code(), appRedirect, verifier), "app", appSecret)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(tok, "refresh_token")}}
	status, next := e.call(oauth.PathToken, refresh, "app", appSecret)
	if status != http.StatusOK || str(next, "refresh_token") == str(tok, "refresh_token") || str(next, "id_token") == "" {
		t.Fatalf("refresh %d: %v", status, next)
	}
	e.clock.Advance(time.Minute)
	if _, r := e.call(oauth.PathToken, refresh, "app", appSecret); str(r, "error") != "invalid_grant" {
		t.Fatalf("reused refresh token: %v, want invalid_grant", r)
	}
	if _, err := e.svc.Authenticate(t.Context(), str(next, "access_token")); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("access token after refresh reuse: err = %v, want revoked", err)
	}
}

func TestTokenExchange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	agent, err := e.svc.CreateAgent(t.Context(), e.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo", "read:org"}})
	if err != nil {
		t.Fatal(err)
	}
	form := func(subject, scope string) url.Values {
		return url.Values{
			"client_id": {"agentctl"}, "grant_type": {string(oauth.GrantTokenExchange)},
			"subject_token": {subject}, "subject_token_type": {string(oidc.AccessTokenType)},
			"audience": {string(agent.ID)}, "scope": {scope},
		}
	}
	status, r := e.call(oauth.PathToken, form(e.human.Reveal(), "repo"))
	if status != http.StatusOK || !strings.HasPrefix(str(r, "access_token"), "tsa_") ||
		str(r, "issued_token_type") != string(oidc.AccessTokenType) || str(r, "scope") != "repo" {
		t.Fatalf("exchange %d: %v", status, r)
	}
	p, err := e.svc.Authenticate(t.Context(), str(r, "access_token"))
	if err != nil || p.Agent != agent.ID || p.Parent != e.who.Session {
		t.Fatalf("exchanged principal = %+v, %v", p, err)
	}
	if _, bad := e.call(oauth.PathToken, form(e.human.Reveal(), "gist")); str(bad, "error") != "invalid_scope" {
		t.Fatalf("exchange for a scope the agent lacks: %v, want invalid_scope", bad)
	}
	if _, bad := e.call(oauth.PathToken, form(str(r, "access_token")+"x", "repo")); str(bad, "error") != "invalid_grant" {
		t.Fatalf("exchange of a bad token: %v, want invalid_grant", bad)
	}
	g, err := e.svc.Grant(t.Context(), e.who, auth.GrantSpec{Client: "app", Scopes: []string{"repo"}, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, bad := e.call(oauth.PathToken, form(g.Refresh.Reveal(), "repo")); str(bad, "error") != "invalid_grant" {
		t.Fatalf("exchange of a refresh token: %v, want invalid_grant", bad)
	}
	if _, ok := e.call(oauth.PathToken, form(g.Access.Reveal(), "repo")); str(ok, "access_token") == "" {
		t.Fatalf("exchange of an OAuth access token: %v, want a token", ok)
	}
	// An agent token exchanges for a sub-session of its own agent only.
	sub := form(str(r, "access_token"), "repo")
	sub.Del("audience")
	if _, again := e.call(oauth.PathToken, sub); !strings.HasPrefix(str(again, "access_token"), "tsa_") {
		t.Fatalf("exchange of an agent token for itself: %v, want a token", again)
	}
	other, err := e.svc.CreateAgent(t.Context(), e.who, auth.AgentSpec{Name: "other", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	sub.Set("audience", string(other.ID))
	if _, again := e.call(oauth.PathToken, sub); str(again, "error") != "invalid_target" {
		t.Fatalf("exchange of an agent token for another agent: %v, want invalid_target", again)
	}
}

// failingQuota is a quota that can't decide on delegations.
type failingQuota struct{}

func (failingQuota) Check(_ context.Context, r auth.QuotaRequest) error {
	if r.Action == auth.ActionDelegate {
		return errors.New("quota backend down")
	}
	return nil
}

func TestTokenExchangeHonorsTheQuota(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, []auth.Option{auth.WithQuota(auth.Caps{SessionsPerAgent: 1})})
	agent, err := e.svc.CreateAgent(t.Context(), e.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"client_id": {"agentctl"}, "grant_type": {string(oauth.GrantTokenExchange)},
		"subject_token": {e.human.Reveal()}, "subject_token_type": {string(oidc.AccessTokenType)},
		"audience": {string(agent.ID)}, "scope": {"repo"},
	}
	if status, r := e.call(oauth.PathToken, form); status != http.StatusOK {
		t.Fatalf("first exchange %d: %v", status, r)
	}
	if status, r := e.call(oauth.PathToken, form); status != http.StatusBadRequest || str(r, "error") != "invalid_request" {
		t.Fatalf("exchange over the quota %d: %v, want 400 invalid_request", status, r)
	}
	// A quota that fails refuses the exchange with a server error.
	down := newEnvWith(t, []auth.Option{auth.WithQuota(failingQuota{})})
	agent, err = down.svc.CreateAgent(t.Context(), down.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	form.Set("subject_token", down.human.Reveal())
	form.Set("audience", string(agent.ID))
	if status, r := down.call(oauth.PathToken, form); status != http.StatusServiceUnavailable || str(r, "access_token") != "" {
		t.Fatalf("exchange with a failing quota %d: %v, want 503", status, r)
	}
}

func TestUserinfoIntrospectionAndRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.call(oauth.PathToken, exchange(e.code(), appRedirect, verifier), "app", appSecret)
	access := str(tok, "access_token")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+oauth.PathUserinfo, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if info["sub"] != "alice" || info["email"] != "alice@example.com" {
		t.Fatalf("userinfo = %v", info)
	}
	if status, _ := e.call(oauth.PathUserinfo, url.Values{"access_token": {e.human.Reveal()}}); status != http.StatusUnauthorized {
		t.Fatalf("userinfo with a session token: %d, want 401", status)
	}
	if _, r := e.call(oauth.PathIntrospect, url.Values{"token": {access}}, "app", appSecret); r["active"] != true || str(r, "sub") != "alice" {
		t.Fatalf("introspection = %v", r)
	}
	if status, _ := e.call(oauth.PathIntrospect, url.Values{"token": {access}, "client_id": {oauth.GitHubCLIClientID}}); status == http.StatusOK {
		t.Fatal("a public client may introspect")
	}
	if status, _ := e.call(oauth.PathRevoke, url.Values{"token": {access}, "client_id": {"agentctl"}}); status != http.StatusOK {
		t.Fatalf("revocation by another client: %d, want 200", status)
	}
	if _, err := e.svc.Authenticate(t.Context(), access); err != nil {
		t.Fatalf("another client revoked the token: %v", err)
	}
	if status, _ := e.call(oauth.PathRevoke, url.Values{"token": {str(tok, "refresh_token")}}, "app", appSecret); status != http.StatusOK {
		t.Fatalf("revocation: %d, want 200", status)
	}
	if _, err := e.svc.Authenticate(t.Context(), access); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("revoking the refresh token left its access token: %v", err)
	}
	if _, r := e.call(oauth.PathIntrospect, url.Values{"token": {access}}, "app", appSecret); r["active"] != false {
		t.Fatalf("introspection after revocation = %v", r)
	}
	if status, _ := e.call(oauth.PathRevoke, url.Values{"token": {"garbage"}}, "app", appSecret); status != http.StatusOK {
		t.Fatalf("revoking garbage: %d, want 200", status)
	}
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+oauth.PathDiscovery, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"issuer": e.srv.URL, "token_endpoint": e.srv.URL + oauth.PathToken,
		"device_authorization_endpoint": e.srv.URL + oauth.PathDeviceCode, "jwks_uri": e.srv.URL + oauth.PathKeys,
	} {
		if d[k] != want {
			t.Errorf("%s = %v, want %s", k, d[k], want)
		}
	}
}

func TestOAuthFailuresLookTheSameAndAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	failures := map[string]url.Values{
		"malformed code": exchange("tsc_nope", appRedirect, verifier),
		"unknown code":   exchange(strings.Replace(e.code(), "tsc_", "tss_", 1), appRedirect, verifier),
		"bad verifier":   exchange(e.code(), appRedirect, "x"+verifier),
	}
	var first map[string]any
	for name, form := range failures {
		status, r := e.call(oauth.PathToken, form, "app", appSecret)
		if status != http.StatusBadRequest || str(r, "error") != "invalid_grant" {
			t.Fatalf("%s: %d %v, want 400 invalid_grant", name, status, r)
		}
		if first == nil {
			first = r
		} else if str(r, "error_description") != str(first, "error_description") {
			t.Errorf("%s: description %q differs from %q", name, r["error_description"], first["error_description"])
		}
	}
	for _, creds := range [][]string{{"app", "wrong"}, {"nobody", "x"}} {
		if status, r := e.call(oauth.PathToken, exchange("tsc_x", appRedirect, verifier), creds...); status != http.StatusUnauthorized || str(r, "error") != "invalid_client" {
			t.Fatalf("client %v: %d %v, want 401 invalid_client", creds, status, r)
		}
	}
	e.svc.FlushFailures(t.Context())
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventFactorRejected}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != len(failures)+2 {
		t.Fatalf("recorded %d factor_rejected events, want %d: %+v", len(evs), len(failures)+2, evs)
	}
	for _, ev := range evs {
		if ev.Action != oauth.ActionToken || ev.Reason == "" {
			t.Errorf("event %+v lacks the action or reason", ev)
		}
	}
}
