package mcpauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	auth "tensile.tools/auth"
	"tensile.tools/auth/mcpauth"
	"tensile.tools/auth/memstore"
)

const (
	resource = "https://notes.example.com/mcp"
	issuer   = "https://auth.example.com"
)

type env struct {
	t     *testing.T
	svc   *auth.Service
	human auth.Principal
	srv   *httptest.Server
	p     *mcpauth.Protector

	mu    sync.Mutex
	calls []mcpauth.ToolCall
	seen  []http.Header // headers the tool handler saw
	ran   []string      // tools the handler ran, in order
}

func newEnv(t *testing.T, configure ...func(*mcpauth.Options)) *env {
	t.Helper()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	_, human, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{
		Scopes: []string{"notes", "notes:read", "notes:write", "repo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, svc: svc, human: human}
	opts := mcpauth.Options{
		Resource: resource, AuthorizationServers: []string{issuer}, Verifier: mcpauth.Local(svc),
		Scopes:     []string{"notes:read"},
		ToolScopes: map[string][]string{"notes_list": nil, "notes_add": {"notes:write"}},
		OnToolCall: func(_ context.Context, c mcpauth.ToolCall) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.calls = append(e.calls, c)
		},
	}
	for _, c := range configure {
		c(&opts)
	}
	e.p, err = mcpauth.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1"}, nil)
	handler := func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		e.mu.Lock()
		e.seen = append(e.seen, req.Extra.Header.Clone())
		e.ran = append(e.ran, req.Params.Name)
		e.mu.Unlock()
		tok, ok := mcpauth.TokenFrom(ctx)
		if !ok {
			return nil, nil, errors.New("no token in the handler's context")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(tok.User)}}}, nil, nil
	}
	for _, name := range []string{"notes_list", "notes_add", "unlisted"} {
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: name}, handler)
	}
	mux := http.NewServeMux()
	e.p.Register(mux, "/mcp", server, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

// grant issues an OAuth access token for res with the given scopes.
func (e *env) grant(res string, scopes ...string) string {
	e.t.Helper()
	g, err := e.svc.Grant(e.t.Context(), e.human, auth.GrantSpec{Client: "claude", Scopes: scopes, Resource: res, Refresh: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return g.Access.Reveal()
}

// post sends a JSON-RPC body to the MCP endpoint with the given
// Authorization header.
// result is the status and headers of a response whose body was drained.
type result struct {
	StatusCode int
	Header     http.Header
}

func (e *env) post(authz, body string) result {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.srv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body) //nolint:errcheck // draining
	resp.Body.Close()
	return result{StatusCode: resp.StatusCode, Header: resp.Header}
}

func callBody(tool string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"text":"hi"}}}`
}

// bearer adds a bearer token to every request of an SDK client.
type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// connect opens an SDK client session with token.
func (e *env) connect(token string) *mcp.ClientSession {
	e.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	s, err := c.Connect(e.t.Context(), &mcp.StreamableClientTransport{
		Endpoint: e.srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{token}},
	}, nil)
	if err != nil {
		e.t.Fatalf("connect: %v", err)
	}
	e.t.Cleanup(func() { _ = s.Close() })
	return s
}

// challenge parses the WWW-Authenticate header into its parameters.
func challenge(t *testing.T, resp result) map[string]string {
	t.Helper()
	h := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(h, "Bearer ") {
		t.Fatalf("WWW-Authenticate = %q, want a Bearer challenge", h)
	}
	out := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(h, "Bearer "), `", `) {
		k, v, _ := strings.Cut(part, "=")
		out[strings.TrimSpace(k)] = strings.Trim(v, `"`)
	}
	return out
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if want := "https://notes.example.com/.well-known/oauth-protected-resource/mcp"; e.p.MetadataURL() != want {
		t.Fatalf("MetadataURL = %q, want %q", e.p.MetadataURL(), want)
	}
	resp, err := http.Get(e.srv.URL + "/.well-known/oauth-protected-resource/mcp") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&md); err != nil {
		t.Fatal(err)
	}
	if md.Resource != resource || !slices.Equal(md.AuthorizationServers, []string{issuer}) ||
		!slices.Equal(md.ScopesSupported, []string{"notes:read"}) {
		t.Fatalf("metadata = %+v", md)
	}
}

// TestChallengesFollowTheSpec checks the 401 challenges: resource_metadata
// and scope always, no error code without credentials, and invalid_token
// for a bad token (invariant 164).
func TestChallengesFollowTheSpec(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	resp := e.post("", callBody("notes_list"))
	c := challenge(t, resp)
	if resp.StatusCode != http.StatusUnauthorized || c["resource_metadata"] != e.p.MetadataURL() ||
		c["scope"] != "notes:read" || c["error"] != "" {
		t.Fatalf("no token: %d %v", resp.StatusCode, c)
	}
	resp = e.post("Bearer tso_notatoken", callBody("notes_list"))
	if c = challenge(t, resp); resp.StatusCode != http.StatusUnauthorized || c["error"] != "invalid_token" ||
		c["resource_metadata"] != e.p.MetadataURL() {
		t.Fatalf("bad token: %d %v", resp.StatusCode, c)
	}
	tok := e.grant(resource, "notes:read")
	if err := e.svc.RevokeUser(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	if resp = e.post("Bearer "+tok, callBody("notes_list")); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d, want 401", resp.StatusCode)
	}
}

// TestOnlyBearerHeaders checks that a token is read only from one
// Authorization header with the Bearer scheme: never from a cookie, the
// query string, or Basic authentication (invariant 164).
func TestOnlyBearerHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	for name, build := range map[string]func(r *http.Request){
		"cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-session", Value: tok}) },
		"query": func(r *http.Request) {
			r.URL.RawQuery = "access_token=" + tok
		},
		"basic":       func(r *http.Request) { r.SetBasicAuth("x", tok) },
		"token":       func(r *http.Request) { r.Header.Set("Authorization", "token "+tok) },
		"two headers": func(r *http.Request) { r.Header["Authorization"] = []string{"Bearer " + tok, "Bearer " + tok} },
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/mcp", strings.NewReader(callBody("notes_list")))
		if err != nil {
			t.Fatal(err)
		}
		build(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, resp.StatusCode)
		}
	}
}

// TestWrongAudienceIsRejected checks that a token issued for another
// resource, or for none, gets 401 (invariant 158).
func TestWrongAudienceIsRejected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, tok := range map[string]string{
		"another resource":     e.grant("https://other.example.com/mcp", "notes:read"),
		"a prefix of ours":     e.grant("https://notes.example.com", "notes:read"),
		"an extension of ours": e.grant("https://notes.example.com/mcp/admin", "notes:read"),
		"no resource":          e.grant("", "notes:read"),
	} {
		resp := e.post("Bearer "+tok, callBody("notes_list"))
		if c := challenge(t, resp); resp.StatusCode != http.StatusUnauthorized || c["error"] != "invalid_token" {
			t.Errorf("%s: %d %v, want 401 invalid_token", name, resp.StatusCode, c)
		}
	}
	// The same token with a trailing slash or upper-case host is ours.
	for _, res := range []string{resource + "/", "https://NOTES.example.com/mcp"} {
		if resp := e.post("Bearer "+e.grant(res, "notes:read"), callBody("notes_list")); resp.StatusCode != http.StatusOK {
			t.Errorf("token for %s: %d, want 200", res, resp.StatusCode)
		}
	}
}

// TestOtherTokenKindsAreRejected checks that only OAuth access tokens pass:
// a personal access token, a gh-style token without a resource, an agent
// token, a refresh token, and a human session token all get 401
// (invariant 158).
func TestOtherTokenKindsAreRejected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	human, _, err := e.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"notes:read"}})
	if err != nil {
		t.Fatal(err)
	}
	pat, _, err := e.svc.CreatePAT(ctx, e.human, auth.PATSpec{Name: "ci", Scopes: []string{"notes:read"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := e.svc.CreateAgent(ctx, e.human, auth.AgentSpec{Name: "bot", Scopes: []string{"notes:read"}})
	if err != nil {
		t.Fatal(err)
	}
	agentTok, _, err := e.svc.Delegate(ctx, e.human, auth.DelegateSpec{Agent: agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.Grant(ctx, e.human, auth.GrantSpec{Client: "claude", Scopes: []string{"notes:read"}, Resource: resource, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	gh, err := e.svc.Grant(ctx, e.human, auth.GrantSpec{Client: "178c6fc778ccc68e1d6a", Scopes: []string{"notes:read"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"human session": human.Reveal(), "PAT": pat.Reveal(), "agent": agentTok.Reveal(),
		"refresh token": g.Refresh.Reveal(), "gh token": gh.Access.Reveal(),
	} {
		if resp := e.post("Bearer "+tok, callBody("notes_list")); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, resp.StatusCode)
		}
	}
	if resp := e.post("Bearer "+g.Access.Reveal(), callBody("notes_list")); resp.StatusCode != http.StatusOK {
		t.Fatalf("the grant's access token: %d, want 200", resp.StatusCode)
	}
}

// TestTheRawTokenStaysInTheMiddleware checks that the tool handler sees
// the verified token but never the Authorization header (invariant 158).
func TestTheRawTokenStaysInTheMiddleware(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	res, err := e.connect(tok).CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_list", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("CallTool = %+v, %v", res, err)
	}
	if text, ok := res.Content[0].(*mcp.TextContent); !ok || text.Text != "alice" {
		t.Fatalf("content = %+v, want the token's user", res.Content)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, h := range e.seen {
		if h.Get("Authorization") != "" || strings.Contains(strings.Join(h.Values("Authorization"), ""), tok) {
			t.Fatalf("the handler saw Authorization %q", h.Get("Authorization"))
		}
	}
}

// TestInsufficientScopeNamesEveryScope checks that a refused call gets one
// 403 naming every scope the request needs, a batch included (invariant
// 164).
func TestInsufficientScopeNamesEveryScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *mcpauth.Options) { o.ToolScopes["notes_admin"] = []string{"notes:admin", "repo"} })
	tok := e.grant(resource, "notes:read")
	resp := e.post("Bearer "+tok, callBody("notes_add"))
	c := challenge(t, resp)
	if resp.StatusCode != http.StatusForbidden || c["error"] != "insufficient_scope" ||
		c["scope"] != "notes:read notes:write" || c["resource_metadata"] != e.p.MetadataURL() {
		t.Fatalf("notes_add: %d %v", resp.StatusCode, c)
	}
	batch := "[" + callBody("notes_add") + "," + callBody("notes_admin") + "]"
	resp = e.post("Bearer "+tok, batch)
	if c = challenge(t, resp); resp.StatusCode != http.StatusForbidden || c["scope"] != "notes:read notes:write notes:admin repo" {
		t.Fatalf("batch: %d %v", resp.StatusCode, c)
	}
	// A token without the base scope is refused even for tools/list.
	resp = e.post("Bearer "+e.grant(resource, "repo"), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if c = challenge(t, resp); resp.StatusCode != http.StatusForbidden || c["scope"] != "notes:read" {
		t.Fatalf("tools/list without the base scope: %d %v", resp.StatusCode, c)
	}
}

// TestScopeHierarchy checks that a broader scope satisfies narrower ones
// (invariant 164).
func TestScopeHierarchy(t *testing.T) {
	t.Parallel()
	for held, req := range map[string]string{"notes": "notes:write", "notes:write": "notes:write:all"} {
		if !mcpauth.DefaultImplies(held, req) {
			t.Errorf("DefaultImplies(%q, %q) = false", held, req)
		}
	}
	for held, req := range map[string]string{"notes:write": "notes", "note": "notes:write", "notes:read": "notes:write"} {
		if mcpauth.DefaultImplies(held, req) {
			t.Errorf("DefaultImplies(%q, %q) = true", held, req)
		}
	}
	e := newEnv(t)
	res, err := e.connect(e.grant(resource, "notes")).CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_add", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("notes_add with notes: %+v, %v", res, err)
	}
}

// TestToolScopesAreEnforcedTwice checks that the SDK middleware refuses a
// tool call the HTTP layer didn't see: from a handler mounted without the
// Protector, and with a token that lacks the tool's scope (invariant
// 164).
func TestToolScopesAreEnforcedTwice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mw := e.p.MiddlewareForTest()
	next := func(context.Context, string, mcp.Request) (mcp.Result, error) { return &mcp.CallToolResult{}, nil }
	call := func(extra *mcp.RequestExtra, tool string) error {
		_, err := mw(next)(t.Context(), "tools/call", &mcp.CallToolRequest{
			Params: &mcp.CallToolParamsRaw{Name: tool, Arguments: json.RawMessage(`{}`)}, Extra: extra,
		})
		return err
	}
	if err := call(nil, "notes_list"); err == nil {
		t.Fatal("a call without a token passed the middleware")
	}
	// An unprotected handler with the middleware refuses every call.
	server := mcp.NewServer(&mcp.Implementation{Name: "bare", Version: "1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "notes_list"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	server.AddReceivingMiddleware(mw)
	bare := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	t.Cleanup(bare.Close)
	s, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: bare.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_list", Arguments: map[string]any{}}); err == nil && !res.IsError {
		t.Fatal("an unprotected handler ran a tool")
	}
	// Through the Protector, a token without the scope never reaches the
	// tool, and one with it does.
	tok := e.grant(resource, "notes:read")
	if res, err := e.connect(tok).CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_add", Arguments: map[string]any{}}); err == nil && !res.IsError {
		t.Fatal("notes_add ran without notes:write")
	}
}

// TestUnlistedToolsAreRefused checks that a tool missing from ToolScopes is
// refused unless AllowUnlistedTools is set (invariant 164).
func TestUnlistedToolsAreRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read", "notes:write")
	resp := e.post("Bearer "+tok, callBody("unlisted"))
	if c := challenge(t, resp); resp.StatusCode != http.StatusForbidden || c["error"] != "insufficient_scope" || c["scope"] != "" {
		t.Fatalf("unlisted tool: %d %v, want 403 without a scope", resp.StatusCode, c)
	}
	open := newEnv(t, func(o *mcpauth.Options) { o.AllowUnlistedTools = true })
	res, err := open.connect(open.grant(resource, "notes:read")).CallTool(t.Context(),
		&mcp.CallToolParams{Name: "unlisted", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("unlisted tool with AllowUnlistedTools: %+v, %v", res, err)
	}
}

type failingVerifier struct{}

func (failingVerifier) Verify(context.Context, string) (mcpauth.Token, error) {
	return mcpauth.Token{}, errors.New("the store is down")
}

// TestVerifierFailureIsUnavailable checks that a verifier that can't decide
// gives 503 without a challenge, so the client doesn't sign in again
// (invariant 164).
func TestVerifierFailureIsUnavailable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *mcpauth.Options) { o.Verifier = failingVerifier{} })
	resp := e.post("Bearer tso_x", callBody("notes_list"))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("verifier failure: %d %q, want 503 without a challenge", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// TestToolCallsAreAudited checks that every tools/call decision reaches
// OnToolCall with its token, tool, decision, and argument hash (invariant
// 165).
func TestToolCallsAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.grant(resource, "notes:read")
	if _, err := e.connect(tok).CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_list", Arguments: map[string]any{"q": 1}}); err != nil {
		t.Fatal(err)
	}
	e.post("Bearer "+tok, callBody("notes_add"))
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) != 2 {
		t.Fatalf("calls = %+v, want 2", e.calls)
	}
	ok, denied := e.calls[0], e.calls[1]
	if ok.Tool != "notes_list" || !ok.Allowed || ok.Token.User != "alice" || ok.Token.Grant == "" || len(ok.ArgsSHA256) != 64 {
		t.Errorf("allowed call = %+v", ok)
	}
	if denied.Tool != "notes_add" || denied.Allowed || denied.ArgsSHA256 == ok.ArgsSHA256 {
		t.Errorf("denied call = %+v", denied)
	}
}

func TestNewRefusesBadOptions(t *testing.T) {
	t.Parallel()
	good := func() mcpauth.Options {
		return mcpauth.Options{Resource: resource, AuthorizationServers: []string{issuer}, Verifier: failingVerifier{}}
	}
	for name, change := range map[string]func(*mcpauth.Options){
		"no resource":     func(o *mcpauth.Options) { o.Resource = "" },
		"http resource":   func(o *mcpauth.Options) { o.Resource = "http://notes.example.com/mcp" },
		"query resource":  func(o *mcpauth.Options) { o.Resource = resource + "?x=1" },
		"no verifier":     func(o *mcpauth.Options) { o.Verifier = nil },
		"no issuer":       func(o *mcpauth.Options) { o.AuthorizationServers = nil },
		"http issuer":     func(o *mcpauth.Options) { o.AuthorizationServers = []string{"http://auth.example.com"} },
		"offline_access":  func(o *mcpauth.Options) { o.Scopes = []string{"offline_access"} },
		"tool offline":    func(o *mcpauth.Options) { o.ToolScopes = map[string][]string{"t": {"offline_access"}} },
		"scope with a \"": func(o *mcpauth.Options) { o.Scopes = []string{`a"b`} },
	} {
		o := good()
		change(&o)
		if _, err := mcpauth.New(o); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
	if _, err := mcpauth.New(good()); err != nil {
		t.Fatal(err)
	}
}

// TestAuditToRecordsToolCalls checks that AuditTo writes each decision to
// the audit log with the grant (invariant 165).
func TestAuditToRecordsToolCalls(t *testing.T) {
	t.Parallel()
	var e *env
	e = newEnv(t, func(o *mcpauth.Options) {
		o.OnToolCall = func(ctx context.Context, c mcpauth.ToolCall) { mcpauth.AuditTo(e.svc)(ctx, c) }
	})
	tok := e.grant(resource, "notes:read")
	if _, err := e.connect(tok).CallTool(t.Context(), &mcp.CallToolParams{Name: "notes_list", Arguments: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	e.post("Bearer "+tok, callBody("notes_add"))
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventToolCalled}})
	if err != nil || len(evs) != 2 {
		t.Fatalf("events = %+v, %v", evs, err)
	}
	if evs[0].Action != "notes_list" || evs[0].Reason != "" || evs[0].Parent == "" ||
		evs[1].Action != "notes_add" || evs[1].Reason != auth.ReasonScopeMissing {
		t.Fatalf("events = %+v", evs)
	}
}
