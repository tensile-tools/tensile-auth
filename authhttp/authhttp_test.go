package authhttp_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

type env struct {
	svc      *auth.Service
	human    auth.Token
	agent    auth.Token
	handler  http.Handler
	revoked  auth.Token
	humanPri auth.Principal
}

func setup(t *testing.T, opts ...authhttp.Option) *env {
	t.Helper()
	ctx := t.Context()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	human, hp, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, hp, auth.AgentSpec{Name: "bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := svc.Delegate(ctx, hp, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	revoked, rp, err := svc.StartSession(ctx, "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, rp.Session); err != nil {
		t.Fatal(err)
	}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		body := "anonymous"
		if ok {
			body = string(p.User) + "/" + string(p.Agent)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("writing response: %v", err)
		}
	})
	return &env{
		svc: svc, human: human, agent: agent, revoked: revoked, humanPri: hp,
		handler: authhttp.Middleware(svc, opts...)(echo),
	}
}

func (e *env) do(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	return w
}

func get(header, value string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://tensile.example/x", http.NoBody)
	if header != "" {
		r.Header.Set(header, value)
	}
	return r
}

func TestCredentialSources(t *testing.T) {
	t.Parallel()
	e := setup(t, authhttp.WithBasicPassword())
	basic := get("", "")
	basic.SetBasicAuth("x-access-token", e.human.Reveal())
	cookie := get("", "")
	cookie.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.human.Reveal()})

	cases := map[string]*http.Request{
		"bearer":    get("Authorization", "Bearer "+e.human.Reveal()),
		"gh token":  get("Authorization", "token "+e.human.Reveal()),
		"lowercase": get("Authorization", "bearer "+e.human.Reveal()),
		"basic":     basic,
		"cookie":    cookie,
	}
	for name, r := range cases {
		w := e.do(t, r)
		if w.Code != http.StatusOK || w.Body.String() != "alice/" {
			t.Errorf("%s: %d %q, want 200 alice/", name, w.Code, w.Body.String())
		}
	}
	if w := e.do(t, get("Authorization", "Bearer "+e.agent.Reveal())); !strings.HasPrefix(w.Body.String(), "alice/agt_") {
		t.Fatalf("agent bearer: %d %q", w.Code, w.Body.String())
	}
	if w := e.do(t, get("", "")); w.Code != http.StatusOK || w.Body.String() != "anonymous" {
		t.Fatalf("no credential: %d %q, want anonymous pass-through", w.Code, w.Body.String())
	}
}

func TestBasicAuthIsOptIn(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := get("", "")
	r.SetBasicAuth("x", e.human.Reveal())
	if w := e.do(t, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("basic without WithBasicPassword: %d, want 401", w.Code)
	}
}

func TestEveryFailureLooksTheSame(t *testing.T) {
	t.Parallel()
	e := setup(t)
	cases := map[string]*http.Request{
		"revoked":        get("Authorization", "Bearer "+e.revoked.Reveal()),
		"garbage":        get("Authorization", "Bearer nonsense"),
		"empty bearer":   get("Authorization", "Bearer"),
		"unknown scheme": get("Authorization", "Digest abc"),
		"truncated":      get("Authorization", "Bearer "+e.human.Reveal()[:20]),
	}
	var first *httptest.ResponseRecorder
	for name, r := range cases {
		w := e.do(t, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", name, w.Code)
		}
		if first == nil {
			first = w
			continue
		}
		if w.Body.String() != first.Body.String() ||
			w.Header().Get("WWW-Authenticate") != first.Header().Get("WWW-Authenticate") {
			t.Fatalf("%s: response differs from other failures", name)
		}
	}
}

func TestStaleCookiesAreClearedAndPassAnonymously(t *testing.T) {
	t.Parallel()
	e := setup(t)
	for name, value := range map[string]string{
		"revoked": e.revoked.Reveal(), "garbage": "nonsense", "truncated": e.human.Reveal()[:20],
	} {
		r := get("", "")
		r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: value})
		w := e.do(t, r)
		if w.Code != http.StatusOK || w.Body.String() != "anonymous" {
			t.Fatalf("%s cookie: %d %q, want anonymous pass-through", name, w.Code, w.Body.String())
		}
		cleared := false
		for _, c := range w.Result().Cookies() {
			cleared = cleared || c.Name == authhttp.CookieName && c.MaxAge < 0
		}
		if !cleared {
			t.Fatalf("%s cookie wasn't cleared: %v", name, w.Header().Values("Set-Cookie"))
		}
	}
	// Require still refuses the anonymous request.
	r := get("", "")
	r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.revoked.Reveal()})
	w := httptest.NewRecorder()
	authhttp.Middleware(e.svc)(authhttp.Require(http.NotFoundHandler())).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Require behind a stale cookie: %d, want 401", w.Code)
	}
}

func TestAgentTokensAreNeverAcceptedFromCookies(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := get("", "")
	r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.agent.Reveal()})
	if w := e.do(t, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("agent token in cookie: %d, want 401", w.Code)
	}
}

func TestCrossOriginCookieRequestsAreRejected(t *testing.T) {
	t.Parallel()
	e := setup(t)
	post := func(withCookie bool, auth string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tensile.example/x", http.NoBody)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Origin", "https://evil.example")
		if withCookie {
			r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.human.Reveal()})
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return r
	}
	if w := e.do(t, post(true, "")); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site cookie POST: %d, want 403", w.Code)
	}
	if w := e.do(t, post(false, "Bearer "+e.human.Reveal())); w.Code != http.StatusOK {
		t.Fatalf("cross-site bearer POST: %d, want 200 (bearer is not a CSRF risk)", w.Code)
	}
	same := post(true, "")
	same.Header.Set("Sec-Fetch-Site", "same-origin")
	same.Header.Set("Origin", "https://tensile.example")
	if w := e.do(t, same); w.Code != http.StatusOK {
		t.Fatalf("same-origin cookie POST: %d, want 200", w.Code)
	}
}

type brokenStore struct{ *memstore.Store }

func (brokenStore) SessionByHash(context.Context, [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	return auth.SessionRecord{}, 0, errors.New("database unreachable")
}

func TestStoreOutageIs503Not401(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(brokenStore{memstore.New()})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.Middleware(svc)(http.NotFoundHandler())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, get("Authorization", "Bearer "+tok.Reveal()))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503 so clients do not discard a valid token", w.Code)
	}
}

func TestRequireAndRequireScope(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mw := authhttp.Middleware(e.svc)
	cases := []struct {
		name string
		h    http.Handler
		r    *http.Request
		want int
	}{
		{"require anon", mw(authhttp.Require(ok)), get("", ""), http.StatusUnauthorized},
		{"require ok", mw(authhttp.Require(ok)), get("Authorization", "Bearer "+e.human.Reveal()), http.StatusNoContent},
		{"scope anon", mw(authhttp.RequireScope("repo:read")(ok)), get("", ""), http.StatusUnauthorized},
		{"scope ok", mw(authhttp.RequireScope("repo:read")(ok)), get("Authorization", "Bearer "+e.human.Reveal()), http.StatusNoContent},
		{"scope missing", mw(authhttp.RequireScope("admin")(ok)), get("Authorization", "Bearer "+e.human.Reveal()), http.StatusForbidden},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, c.r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if c.want == http.StatusUnauthorized && !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: missing WWW-Authenticate challenge", c.name)
		}
	}
}

func TestCookieAttributes(t *testing.T) {
	t.Parallel()
	e := setup(t)
	w := httptest.NewRecorder()
	authhttp.SetCookie(w, e.human, time.Now().Add(time.Hour))
	authhttp.ClearCookie(w)
	cookies := w.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("got %d cookies, want 2", len(cookies))
	}
	for _, c := range cookies {
		if c.Name != authhttp.CookieName || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
			c.Path != "/" || c.Domain != "" {
			t.Fatalf("cookie attributes wrong: %+v", c)
		}
	}
	if cookies[0].Value != e.human.Reveal() || cookies[1].MaxAge >= 0 {
		t.Fatalf("set or clear wrong: %+v", cookies)
	}
}

func FuzzExtract(f *testing.F) {
	svc, err := auth.New(memstore.New())
	if err != nil {
		f.Fatal(err)
	}
	h := authhttp.Middleware(svc, authhttp.WithBasicPassword())(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if _, ok := auth.FromContext(r.Context()); ok {
				w.WriteHeader(http.StatusTeapot)
			}
		},
	))
	f.Add("Bearer abc", "")
	f.Add("DPoP abc", "")
	f.Add("Basic eDp5", "abc")
	f.Add("", "tss_x")
	f.Fuzz(func(t *testing.T, authz, cookie string) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/", http.NoBody)
		if authz != "" {
			r.Header["Authorization"] = []string{authz}
		}
		if cookie != "" {
			r.Header["Cookie"] = []string{authhttp.CookieName + "=" + cookie}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTeapot {
			t.Fatalf("a principal appeared from an empty store: authz %q cookie %q", authz, cookie)
		}
	})
}

func TestRequireFresh(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := authhttp.Middleware(e.svc)(authhttp.RequireFresh(time.Hour)(ok))
	strict := authhttp.Middleware(e.svc)(authhttp.RequireFresh(time.Nanosecond)(ok))
	cases := []struct {
		name string
		h    http.Handler
		r    *http.Request
		want int
	}{
		{"anonymous", h, get("", ""), http.StatusUnauthorized},
		{"fresh human", h, get("Authorization", "Bearer "+e.human.Reveal()), http.StatusNoContent},
		{"stale human", strict, get("Authorization", "Bearer "+e.human.Reveal()), http.StatusForbidden},
		{"agent", h, get("Authorization", "Bearer "+e.agent.Reveal()), http.StatusForbidden},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, c.r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
}

func TestRejectedRequestsAreAudited(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	scoped := authhttp.Middleware(e.svc)(authhttp.RequireScope("repo:write")(ok))
	fresh := authhttp.Middleware(e.svc)(authhttp.RequireFresh(time.Nanosecond)(ok))

	scoped.ServeHTTP(httptest.NewRecorder(), get("Authorization", "Bearer "+e.human.Reveal()))
	fresh.ServeHTTP(httptest.NewRecorder(), get("Authorization", "Bearer "+e.agent.Reveal()))
	cookie := get("", "")
	cookie.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.agent.Reveal()})
	e.do(t, cookie)
	cross := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tensile.example/x", http.NoBody)
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	cross.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: e.human.Reveal()})
	e.do(t, cross)
	e.do(t, get("Authorization", "Bearer "+e.revoked.Reveal()))

	denied, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		reason auth.Reason
		action string
		user   auth.UserID
		agent  bool
	}{
		{auth.ReasonScopeMissing, "GET /x", "alice", false},
		{auth.ReasonNotHuman, authhttp.UnnamedAction, "alice", true},
		{authhttp.ReasonAgentCookie, "GET /x", "alice", true},
		{auth.ReasonCrossOrigin, "POST /x", "", false},
	}
	if len(denied) != len(want) {
		t.Fatalf("access_denied events = %+v, want %d", denied, len(want))
	}
	for i, w := range want {
		if d := denied[i]; d.Reason != w.reason || d.Action != w.action || d.User != w.user || (d.Agent != "") != w.agent {
			t.Errorf("event %d = %+v, want %+v", i, d, w)
		}
	}
	rejected, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventTokenRejected}, Limit: 10})
	if err != nil || len(rejected) != 1 || rejected[0].Reason != auth.ReasonRevoked || rejected[0].User != "bob" {
		t.Fatalf("token_rejected events = %+v, %v", rejected, err)
	}
}

func TestDeniedActionsUseTheRoutePattern(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux := http.NewServeMux()
	mux.Handle("GET /repos/{id}", authhttp.RequireScope("repo:write")(ok))
	routed := authhttp.Middleware(e.svc)(mux)
	bare := authhttp.Middleware(e.svc)(authhttp.RequireScope("repo:write")(ok))

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/repos/123456", http.NoBody)
	r.Header.Set("Authorization", "Bearer "+e.human.Reveal())
	routed.ServeHTTP(httptest.NewRecorder(), r)
	r = httptest.NewRequestWithContext(t.Context(), "PROPFIND", "https://tensile.example/x", http.NoBody)
	r.Header.Set("Authorization", "Bearer "+e.human.Reveal())
	bare.ServeHTTP(httptest.NewRecorder(), r)

	evs, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}, Limit: 10})
	if err != nil || len(evs) != 2 || evs[0].Action != "GET /repos/{id}" || evs[1].Action != "OTHER /x" {
		t.Fatalf("access_denied events = %+v, %v", evs, err)
	}
}

func TestOnlyHumanTokensFromCookies(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := t.Context()
	pat, _, err := e.svc.CreatePAT(ctx, e.humanPri, auth.PATSpec{Name: "ci", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.Grant(ctx, e.humanPri, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]auth.Token{"PAT": pat, "OAuth access": g.Access} {
		r := get("", "")
		r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: tok.Reveal()})
		if w := e.do(t, r); w.Code != http.StatusUnauthorized {
			t.Errorf("%s token in cookie: %d, want 401", name, w.Code)
		}
	}
	// A refresh token authenticates nothing, so in a cookie it's a stale
	// cookie: cleared, and the request is anonymous.
	r := get("", "")
	r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: g.Refresh.Reveal()})
	if w := e.do(t, r); w.Code != http.StatusOK || w.Body.String() != "anonymous" {
		t.Errorf("refresh token in cookie: %d %q, want anonymous", w.Code, w.Body.String())
	}
	for name, tok := range map[string]auth.Token{"PAT": pat, "OAuth access": g.Access} {
		if w := e.do(t, get("Authorization", "token "+tok.Reveal())); w.Code != http.StatusOK {
			t.Errorf("%s token in the Authorization header: %d, want 200", name, w.Code)
		}
	}
	if w := e.do(t, get("Authorization", "Bearer "+g.Refresh.Reveal())); w.Code != http.StatusUnauthorized {
		t.Errorf("refresh token in the Authorization header: %d, want 401", w.Code)
	}
}

func TestScopesHeader(t *testing.T) {
	t.Parallel()
	e := setup(t, authhttp.WithScopesHeader())
	if w := e.do(t, get("Authorization", "token "+e.human.Reveal())); w.Header().Get(authhttp.ScopesHeader) != "repo:read" {
		t.Fatalf("X-OAuth-Scopes = %q, want repo:read", w.Header().Get(authhttp.ScopesHeader))
	}
	if w := e.do(t, get("", "")); w.Header().Get(authhttp.ScopesHeader) != "" {
		t.Fatal("an anonymous response carries X-OAuth-Scopes")
	}
	plain := setup(t)
	if w := plain.do(t, get("Authorization", "token "+plain.human.Reveal())); w.Header().Get(authhttp.ScopesHeader) != "" {
		t.Fatal("X-OAuth-Scopes is set without WithScopesHeader")
	}
}

// TestResourceTokensStayAtTheirResource checks that a token issued for a
// resource, such as an MCP server, is refused by the middleware unless it
// is configured for that resource, while tokens without a resource still
// work (invariant 158).
func TestResourceTokensStayAtTheirResource(t *testing.T) {
	t.Parallel()
	const mcp = "https://mcp.example.com/mcp"
	for _, tc := range []struct {
		name string
		opts []authhttp.Option
		want int
	}{
		{"no resource option", nil, http.StatusUnauthorized},
		{"another resource", []authhttp.Option{authhttp.WithResource("https://other.example.com/mcp")}, http.StatusUnauthorized},
		{"its resource", []authhttp.Option{authhttp.WithResource(mcp)}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := setup(t, tc.opts...)
			fresh := e.humanPri
			bound, err := e.svc.Grant(t.Context(), fresh, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}, Resource: mcp})
			if err != nil {
				t.Fatal(err)
			}
			plain, err := e.svc.Grant(t.Context(), fresh, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}})
			if err != nil {
				t.Fatal(err)
			}
			if w := e.do(t, get("Authorization", "Bearer "+bound.Access.Reveal())); w.Code != tc.want {
				t.Fatalf("token bound to %s: %d, want %d", mcp, w.Code, tc.want)
			}
			if w := e.do(t, get("Authorization", "Bearer "+plain.Access.Reveal())); w.Code != http.StatusOK {
				t.Fatalf("token without a resource: %d, want 200", w.Code)
			}
		})
	}
}

// TestResourceRefusalExplainsItself checks that the 401 for a token bound
// to another resource says why, and how the server accepts it, without
// naming the resource, and that the server log names the resource and
// authhttp.WithResource.
func TestResourceRefusalExplainsItself(t *testing.T) {
	t.Parallel()
	const mcp = "https://mcp.example.com/mcp"
	var logs strings.Builder
	e := setup(t, authhttp.WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	bound, err := e.svc.Grant(t.Context(), e.humanPri, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}, Resource: mcp})
	if err != nil {
		t.Fatal(err)
	}
	w := e.do(t, get("Authorization", "Bearer "+bound.Access.Reveal()))
	p := decodeProblem(t, w)
	if w.Code != http.StatusUnauthorized || p.Code != auth.CodeUnauthenticated ||
		!strings.Contains(p.Detail, "different resource") || !strings.Contains(p.Detail, "authhttp.WithResource") {
		t.Fatalf("token bound to another resource: %d %+v", w.Code, p)
	}
	if strings.Contains(w.Body.String(), mcp) {
		t.Fatalf("the refusal names the token's resource: %s", w.Body)
	}
	if !strings.Contains(logs.String(), mcp) || !strings.Contains(logs.String(), "authhttp.WithResource") {
		t.Fatalf("server log = %q, want the resource and authhttp.WithResource", logs.String())
	}
}
