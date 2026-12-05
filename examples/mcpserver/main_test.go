package main

import (
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/oauth"
)

const (
	cliID    = "notes-cli"
	verifier = "a-code-verifier-of-at-least-43-characters-0123456789"
)

// bearer adds a token to every request of the SDK client.
type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// TestConnectCallAuditRevoke runs the demo a person runs in the README:
// sign in, approve a client on the consent page, call tools, see the calls
// in the audit log, revoke the connection, and see the next call fail.
func TestConnectCallAuditRevoke(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	a, err := New(Config{Issuer: srv.URL, Clients: []oauth.Client{{
		ID: cliID, Name: "Notes CLI", Native: true, RedirectURIs: []string{"http://127.0.0.1/callback"},
		Grants: []oauth.GrantType{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken}, Refresh: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = a
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := srv.Client()
	browser.Jar = jar
	browser.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != strings.TrimPrefix(srv.URL, "https://") {
			return http.ErrUseLastResponse // the client's loopback callback
		}
		return nil
	}
	ctx := t.Context()
	form := func(path string, v url.Values) *http.Response {
		t.Helper()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, strings.NewReader(v.Encode()))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", srv.URL)
		resp, doErr := browser.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		return resp
	}
	get := func(path string) string {
		t.Helper()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, http.NoBody)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, doErr := browser.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(body)
	}
	resp := form("/login", url.Values{"user": {"alice"}, "next": {"/"}})
	resp.Body.Close()

	// The client starts an authorization request for the MCP server.
	redirect := "http://127.0.0.1:51234/callback"
	authz := url.Values{
		"client_id": {cliID}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"s1"},
		"scope": {"notes:read notes:write"}, "resource": {a.Resource},
		"code_challenge": {oidc.NewSHACodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	page := get(oauth.PathAuthorize + "?" + authz.Encode())
	for _, want := range []string{"Connect Notes CLI?", oauth.WarningLoopback[:20], "127.0.0.1", a.Resource, "notes:write"} {
		if !strings.Contains(page, want) {
			t.Fatalf("consent page lacks %q:\n%s", want, page)
		}
	}
	_, id, found := strings.Cut(page, `name="request" value="`)
	id, _, closed := strings.Cut(id, `"`)
	if !found || !closed {
		t.Fatalf("consent page has no request ID:\n%s", page)
	}
	resp = form("/consent", url.Values{"request": {id}, "decision": {"approve"}})
	resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || back.Query().Get("code") == "" || back.Query().Get("iss") != srv.URL {
		t.Fatalf("consent redirected to %q", resp.Header.Get("Location"))
	}
	resp = form(oauth.PathToken, url.Values{ //nolint:bodyclose // decodeJSON closes it
		"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {cliID}, "resource": {a.Resource},
	})
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	decodeJSON(t, resp, &tok)

	// The MCP client calls tools with the token.
	connect := func() *mcp.ClientSession {
		s, connErr := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx,
			&mcp.StreamableClientTransport{Endpoint: a.Resource, HTTPClient: &http.Client{
				Transport: bearer{token: tok.AccessToken, base: srv.Client().Transport},
			}}, nil)
		if connErr != nil {
			t.Fatal(connErr)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	s := connect()
	if res, callErr := s.CallTool(ctx, &mcp.CallToolParams{Name: "notes_add", Arguments: map[string]any{"text": "buy milk"}}); callErr != nil || res.IsError {
		t.Fatalf("notes_add = %+v, %v", res, callErr)
	}
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "notes_list", Arguments: map[string]any{}})
	if text, ok := res.Content[0].(*mcp.TextContent); err != nil || res.IsError || !ok || !strings.Contains(text.Text, "buy milk") {
		t.Fatalf("notes_list = %+v, %v", res, err)
	}
	if audit := get("/audit"); !strings.Contains(audit, "notes_add") || !strings.Contains(audit, "tool_called") ||
		!strings.Contains(audit, "oauth_consented") {
		t.Fatalf("audit page lacks the calls:\n%s", audit)
	}

	// Revoking the connection ends the token at once.
	conns, err := a.Service.Connections(ctx, "alice")
	if err != nil || len(conns) != 1 {
		t.Fatalf("connections = %+v, %v", conns, err)
	}
	if page := get("/connections"); !strings.Contains(page, cliID) {
		t.Fatalf("connections page lacks the client:\n%s", page)
	}
	resp = form("/connections/revoke", url.Values{"id": {string(conns[0].ID)}})
	resp.Body.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Resource,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	after, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	after.Body.Close()
	if after.StatusCode != http.StatusUnauthorized || !strings.Contains(after.Header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("a call after revoking the connection: %d %q, want 401 invalid_token",
			after.StatusCode, after.Header.Get("WWW-Authenticate"))
	}
}

func decodeJSON(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatal(err)
	}
}

// TestOwnLoginBridgesTheConsent runs the demo with -own-login: the
// application's own login and session cookie gate the consent page
// through authhttp.Bridge. A person who signs in to the application
// approves a client and calls tools; when someone else signs in on the
// same browser, the first person's bridged session ends and the approval
// is the second person's; signing out ends the bridged session.
func TestOwnLoginBridgesTheConsent(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	a, err := New(Config{Issuer: srv.URL, OwnLogin: true, Clients: []oauth.Client{{
		ID: cliID, Name: "Notes CLI", Native: true, RedirectURIs: []string{"http://127.0.0.1/callback"},
		Grants: []oauth.GrantType{oauth.GrantAuthorizationCode},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = a
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := srv.Client()
	browser.Jar = jar
	browser.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != strings.TrimPrefix(srv.URL, "https://") {
			return http.ErrUseLastResponse
		}
		return nil
	}
	ctx := t.Context()
	// do sends a form and returns the status, the redirect, and the body.
	do := func(method, path string, v url.Values) (status int, location, body string) {
		t.Helper()
		req, reqErr := http.NewRequestWithContext(ctx, method, srv.URL+path, strings.NewReader(v.Encode()))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", srv.URL)
		resp, doErr := browser.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		defer resp.Body.Close()
		raw, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return resp.StatusCode, resp.Header.Get("Location"), string(raw)
	}
	cookie := func(name string) string {
		u, _ := url.Parse(srv.URL) //nolint:errcheck // the test server's URL
		for _, c := range jar.Cookies(u) {
			if c.Name == name {
				return c.Value
			}
		}
		return ""
	}
	redirect := "http://127.0.0.1:51234/callback"
	authz := url.Values{
		"client_id": {cliID}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"s1"},
		"scope": {"notes:read notes:write"}, "resource": {a.Resource},
		"code_challenge": {oidc.NewSHACodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	// approve starts an authorization request, signs in on the way when
	// the consent page asks, approves, and returns the code.
	approve := func(user string) string {
		t.Helper()
		_, _, page := do(http.MethodGet, oauth.PathAuthorize+"?"+authz.Encode(), nil)
		if strings.Contains(page, "<h1>Sign in</h1>") {
			_, next, _ := strings.Cut(page, `name="next" value="`)
			next, _, _ = strings.Cut(next, `"`)
			_, _, page = do(http.MethodPost, "/login", url.Values{"user": {user}, "next": {html.UnescapeString(next)}})
		}
		_, id, found := strings.Cut(page, `name="request" value="`)
		id, _, closed := strings.Cut(id, `"`)
		if !found || !closed || !strings.Contains(page, "Connect Notes CLI?") {
			t.Fatalf("no consent page:\n%s", page)
		}
		_, location, _ := do(http.MethodPost, "/consent", url.Values{"request": {id}, "decision": {"approve"}})
		back, perr := url.Parse(location)
		if perr != nil || back.Query().Get("code") == "" {
			t.Fatalf("consent redirected to %q", location)
		}
		return back.Query().Get("code")
	}

	// Alice signs in with the application's own login on the way to the
	// consent page, and approves.
	code := approve("alice")
	if cookie(appCookieName) == "" || cookie(authhttp.BridgeCookieName) == "" || cookie(authhttp.CookieName) != "" {
		t.Fatalf("cookies: app %q, bridge %q, session %q", cookie(appCookieName), cookie(authhttp.BridgeCookieName), cookie(authhttp.CookieName))
	}
	aliceBridge := cookie(authhttp.BridgeCookieName)
	status, _, body := do(http.MethodPost, oauth.PathToken, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {cliID}, "resource": {a.Resource},
	})
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &tok) != nil {
		t.Fatalf("token: %d %s", status, body)
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: a.Resource, HTTPClient: &http.Client{
			Transport: bearer{token: tok.AccessToken, base: srv.Client().Transport},
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if res, callErr := s.CallTool(ctx, &mcp.CallToolParams{Name: "notes_add", Arguments: map[string]any{"text": "from alice"}}); callErr != nil || res.IsError {
		t.Fatalf("notes_add = %+v, %v", res, callErr)
	}
	if _, _, audit := do(http.MethodGet, "/audit", nil); !strings.Contains(audit, "oauth_consented") || !strings.Contains(audit, "notes_add") {
		t.Fatalf("audit page lacks the consent and the call:\n%s", audit)
	}

	// Bob signs in on the same browser: Alice's bridged session ends, and
	// the next approval is Bob's.
	if _, _, page := do(http.MethodPost, "/login", url.Values{"user": {"bob"}, "next": {"/"}}); !strings.Contains(page, "Signed in as <b>bob</b>") {
		t.Fatalf("home after bob signed in:\n%s", page)
	}
	if _, err := a.Service.Authenticate(ctx, aliceBridge); err == nil {
		t.Fatal("alice's bridged session survived bob's sign-in")
	}
	approve("bob")
	for user, want := range map[auth.UserID]int{"alice": 1, "bob": 1} {
		evs, everr := a.Service.Events(ctx, auth.EventFilter{User: user, Kinds: []auth.EventKind{auth.EventOAuthConsented}})
		if everr != nil || len(evs) != want {
			t.Fatalf("%s's consents = %+v, %v; want %d", user, evs, everr, want)
		}
	}

	// Signing out ends the bridged session.
	bobBridge := cookie(authhttp.BridgeCookieName)
	do(http.MethodPost, "/logout", nil)
	if _, err := a.Service.Authenticate(ctx, bobBridge); err == nil {
		t.Fatal("bob's bridged session survived signing out")
	}
	if _, _, page := do(http.MethodGet, "/connections", nil); !strings.Contains(page, "<h1>Sign in</h1>") {
		t.Fatalf("connections after signing out:\n%s", page)
	}
}

// TestWebClientOnLocalhost checks that the browser client's authorization
// request reaches the consent page on an http localhost issuer, which
// allows http redirects only for a native client.
func TestWebClientOnLocalhost(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://localhost:" + strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port) //nolint:errcheck // a TCP listener
	a, err := New(Config{Issuer: issuer, WebClient: true})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = a
	srv.Start()
	t.Cleanup(srv.Close)
	q := url.Values{
		"client_id": {WebClientID}, "redirect_uri": {issuer + "/client"}, "response_type": {"code"},
		"scope": {"notes:read"}, "resource": {a.Resource}, "state": {"s"},
		"code_challenge": {oidc.NewSHACodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, issuer+oauth.PathAuthorize+"?"+q.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Location"), issuer+"/consent?request=") {
		t.Fatalf("authorize: %d, Location %q; want the consent page", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLocalPathRefusesOtherHosts(t *testing.T) {
	for _, next := range []string{
		"", "x", "//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example",
		"https://evil.example/", "/%09/evil.example\t",
	} {
		if got := localPath(next); got != "/" {
			t.Errorf("localPath(%q) = %q, want /", next, got)
		}
	}
	if got := localPath("/device?user_code=ABCD-EFGH"); got != "/device?user_code=ABCD-EFGH" {
		t.Errorf("localPath kept a local path as %q", got)
	}
}
