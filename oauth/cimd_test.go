package oauth_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

// docServer serves client ID metadata documents over TLS on a loopback
// address and counts fetches.
type docServer struct {
	srv     *httptest.Server
	fetches atomic.Int32
	mu      sync.Mutex
	docs    map[string]func(w http.ResponseWriter, r *http.Request)
}

func newDocServer(t *testing.T) *docServer {
	t.Helper()
	d := &docServer{docs: map[string]func(http.ResponseWriter, *http.Request){}}
	d.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.fetches.Add(1)
		d.mu.Lock()
		h := d.docs[r.URL.Path]
		d.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(d.srv.Close)
	return d
}

// url returns the client ID of the document at path.
func (d *docServer) url(path string) string { return d.srv.URL + path }

// serve sets the response for path.
func (d *docServer) serve(path string, h func(w http.ResponseWriter, r *http.Request)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.docs[path] = h
}

// doc serves a JSON document at path with the given Cache-Control.
func (d *docServer) doc(path, body, cacheControl string) {
	d.serve(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		_, _ = io.WriteString(w, body) //nolint:errcheck // a test server
	})
}

// claudeLike is a document shaped like Claude Code's: loopback redirects
// without a port, refresh tokens, and token_endpoint_auth_method none.
func claudeLike(id string) string {
	return `{"client_id":"` + id + `","client_name":"Claude Code","client_uri":"https://claude.ai",` +
		`"redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],` +
		`"grant_types":["authorization_code","refresh_token"],"response_types":["code"],` +
		`"token_endpoint_auth_method":"none"}`
}

// withCIMD configures CIMD to fetch from d, in open mode unless set.
func withCIMD(d *docServer, mode oauth.CIMDMode, hosts ...string) func(*env, *oauth.Config) {
	return func(_ *env, c *oauth.Config) {
		c.CIMD = oauth.CIMDForTest(mode, hosts, d.srv, 2*time.Second)
	}
}

// docParams is an authorization request from a document client.
func docParams(id, redirect string) url.Values {
	return url.Values{
		"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"repo"}, "state": {"st-1"}, "resource": {mcpResource},
		"code_challenge": {oidc.NewSHACodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
}

// authorizeRaw sends an authorization request and returns the status and
// the Location header, without failing on an error page.
func (e *env) authorizeRaw(params url.Values) (status int, location string) {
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
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

// TestCIMDClientSignsIn runs the whole code flow for a client identified
// by its metadata document, as Claude Code connects to an MCP server: a
// loopback redirect on a port the document doesn't name, PKCE, a public
// token request, the resource, and a refresh (invariants 157 and 161).
func TestCIMDClientSignsIn(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/oauth/claude-code-client-metadata")
	d.doc("/oauth/claude-code-client-metadata", claudeLike(id), "public, max-age=300")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	redirect := "http://localhost:53682/callback"
	e.signed = true
	to := e.authorize(docParams(id, redirect))
	req, err := e.p.Authorization(t.Context(), to.Query().Get("request"))
	if err != nil {
		t.Fatal(err)
	}
	if req.ClientName != "Claude Code" || req.ClientKind != oauth.ClientMetadataDocument {
		t.Fatalf("Authorization = %+v", req)
	}
	back, err := e.p.Approve(t.Context(), e.who, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(back)
	if err != nil || !strings.HasPrefix(back, redirect+"?") || u.Query().Get("iss") != e.srv.URL {
		t.Fatalf("redirect = %s, %v", back, err)
	}
	form := exchange(u.Query().Get("code"), redirect, verifier)
	form.Set("client_id", id)
	form.Set("resource", mcpResource)
	status, tok := e.call(oauth.PathToken, form)
	if status != http.StatusOK || str(tok, "refresh_token") == "" {
		t.Fatalf("token: %d %v", status, tok)
	}
	p, err := e.svc.Authenticate(t.Context(), str(tok, "access_token"))
	if err != nil || p.Client != id || p.Resource != mcpResource {
		t.Fatalf("principal = %+v, %v", p, err)
	}
	status, next := e.call(oauth.PathToken, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {str(tok, "refresh_token")}, "client_id": {id},
	})
	if status != http.StatusOK || str(next, "access_token") == "" {
		t.Fatalf("refresh: %d %v", status, next)
	}
	if n := d.fetches.Load(); n != 1 {
		t.Fatalf("the document was fetched %d times, want 1 (cached for its max-age)", n)
	}
	_, doc := e.get(oauth.PathMetadata)
	if doc["client_id_metadata_document_supported"] != true {
		t.Fatalf("metadata = %v, want client_id_metadata_document_supported", doc)
	}
}

// TestCIMDModes checks the three modes: off treats a URL client ID as
// unknown, the allowlist accepts only listed hosts, and open accepts any
// public host (invariant 161).
func TestCIMDModes(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", claudeLike(id), "")
	for name, tc := range map[string]struct {
		mode  oauth.CIMDMode
		hosts []string
		ok    bool
	}{
		"off":              {oauth.CIMDOff, nil, false},
		"allowlist, other": {oauth.CIMDAllowlist, []string{"claude.ai"}, false},
		"allowlist, empty": {oauth.CIMDAllowlist, []string{}, false},
		"allowlist, host":  {oauth.CIMDAllowlist, []string{"127.0.0.1"}, true},
		"open":             {oauth.CIMDOpen, nil, true},
	} {
		e := newEnv(t, withMCP, withCIMD(d, tc.mode, tc.hosts...))
		e.signed = true
		status, loc := e.authorizeRaw(docParams(id, "http://127.0.0.1:4000/callback"))
		if got := status == http.StatusFound && strings.Contains(loc, "request="); got != tc.ok {
			t.Errorf("%s: authorize = %d %q, want accepted %v", name, status, loc, tc.ok)
		}
		_, doc := e.get(oauth.PathMetadata)
		if got := doc["client_id_metadata_document_supported"] == true; got != (tc.mode != oauth.CIMDOff) {
			t.Errorf("%s: client_id_metadata_document_supported = %v", name, doc["client_id_metadata_document_supported"])
		}
	}
	if oauth.DefaultCIMDHosts[0] != "claude.ai" || oauth.DefaultCIMDHosts[1] != "chatgpt.com" {
		t.Fatalf("DefaultCIMDHosts = %v", oauth.DefaultCIMDHosts)
	}
}

// TestCIMDFetchRefusesPrivateAddresses checks that without the test-only
// loopback exception, a document on a loopback address is never fetched,
// whether the URL names the address or a host that resolves to it
// (invariant 160).
func TestCIMDFetchRefusesPrivateAddresses(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	port := d.srv.URL[strings.LastIndex(d.srv.URL, ":"):]
	for _, id := range []string{
		d.url("/client.json"),                  // 127.0.0.1 on a high port
		"https://localhost/client.json",        // a name that resolves to loopback, on 443
		"https://127.0.0.1/client.json",        // loopback on 443
		"https://localhost" + port + "/c.json", // a name, on the server's port
		"https://[::1]/client.json",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/client.json",
	} {
		d.doc(strings.TrimPrefix(id, d.srv.URL), claudeLike(id), "")
		e := newEnv(t, withMCP, func(_ *env, c *oauth.Config) {
			c.CIMD = oauth.CIMDNoLoopbackForTest(oauth.CIMDOpen, nil, d.srv)
		})
		e.signed = true
		if status, loc := e.authorizeRaw(docParams(id, "http://127.0.0.1:4000/callback")); status != http.StatusBadRequest {
			t.Errorf("%s: authorize = %d %q, want 400", id, status, loc)
		}
	}
	if n := d.fetches.Load(); n != 0 {
		t.Fatalf("the server saw %d fetches, want 0", n)
	}
}

// TestCIMDFetchFollowsNoRedirects checks that a document behind a
// redirect, even to the same origin, isn't accepted (invariant 160).
func TestCIMDFetchFollowsNoRedirects(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/moved.json")
	d.doc("/client.json", claudeLike(id), "")
	d.serve("/moved.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/client.json", http.StatusFound)
	})
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	if status, loc := e.authorizeRaw(docParams(id, "http://127.0.0.1:4000/callback")); status != http.StatusBadRequest {
		t.Fatalf("authorize = %d %q, want 400", status, loc)
	}
	if n := d.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1: the redirect isn't followed", n)
	}
}

// TestCIMDFetchIsBounded checks that an oversized document, a slow server,
// a body that isn't JSON, and an error status are refused (invariant 160).
func TestCIMDFetchIsBounded(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	big := d.url("/big.json")
	d.doc("/big.json", strings.Replace(claudeLike(big), `"client_uri"`, `"pad":"`+strings.Repeat("a", 5<<10)+`","client_uri"`, 1), "")
	slow := d.url("/slow.json")
	d.serve("/slow.json", func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	})
	html := d.url("/html.json")
	d.serve("/html.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, claudeLike(html)) //nolint:errcheck // a test server
	})
	e := newEnv(t, withMCP, func(_ *env, c *oauth.Config) {
		c.CIMD = oauth.CIMDForTest(oauth.CIMDOpen, nil, d.srv, 300*time.Millisecond)
	})
	e.signed = true
	for id, want := range map[string]int{
		big:                    http.StatusBadRequest,
		html:                   http.StatusBadRequest,
		d.url("/missing.json"): http.StatusBadRequest,
		slow:                   http.StatusServiceUnavailable,
	} {
		if status, loc := e.authorizeRaw(docParams(id, "http://127.0.0.1:4000/callback")); status != want {
			t.Errorf("%s: authorize = %d %q, want %d", id, status, loc, want)
		}
	}
}

// TestCIMDCacheFollowsHeaders checks that a document is kept for its
// max-age, refetched after it, never cached when invalid, and served
// stale only after a transient failure (invariant 160).
func TestCIMDCacheFollowsHeaders(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", claudeLike(id), "max-age=120")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	try := func() int {
		status, _ := e.authorizeRaw(docParams(id, "http://127.0.0.1:4000/callback"))
		return status
	}
	first, second := try(), try()
	if first != http.StatusFound || second != http.StatusFound || d.fetches.Load() != 1 {
		t.Fatalf("within max-age: fetches = %d, want 1", d.fetches.Load())
	}
	e.clock.Advance(121 * time.Second)
	if try() != http.StatusFound || d.fetches.Load() != 2 {
		t.Fatalf("after max-age: fetches = %d, want 2", d.fetches.Load())
	}
	// A transient failure serves the last valid document.
	d.serve("/client.json", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusBadGateway) })
	e.clock.Advance(121 * time.Second)
	if status := try(); status != http.StatusFound {
		t.Fatalf("after a 502 with a recent document: %d, want the stale document", status)
	}
	// A terminal failure evicts it, and errors aren't cached.
	d.serve("/client.json", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if status := try(); status != http.StatusBadRequest {
		t.Fatalf("after a 404: %d, want 400", status)
	}
	d.doc("/client.json", claudeLike(id), "no-store")
	before := d.fetches.Load()
	if try() != http.StatusFound || d.fetches.Load() != before+1 {
		t.Fatalf("after the document returns: fetches %d, want %d (the 404 wasn't cached)", d.fetches.Load(), before+1)
	}
	if try() != http.StatusFound || d.fetches.Load() != before+1 {
		t.Fatalf("no-store keeps the document for the minimum: fetches %d", d.fetches.Load())
	}
	e.clock.Advance(61 * time.Second)
	if try() != http.StatusFound || d.fetches.Load() != before+2 {
		t.Fatalf("no-store after a minute: fetches %d, want %d", d.fetches.Load(), before+2)
	}
}

// TestCIMDRedirectsMatchExactly checks that a document client's redirect
// URI must match one in its document exactly, except that a loopback
// entry matches any port on the same host, and that a mismatch is shown,
// never redirected (invariant 161).
func TestCIMDRedirectsMatchExactly(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", `{"client_id":"`+id+`","client_name":"Mixed",`+
		`"redirect_uris":["http://127.0.0.1/callback","https://app.example/cb"]}`, "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	for redirect, ok := range map[string]bool{
		"http://127.0.0.1/callback":         true,
		"http://127.0.0.1:61234/callback":   true,
		"https://app.example/cb":            true,
		"http://localhost:61234/callback":   false, // another loopback host
		"http://127.0.0.1:61234/callback/x": false,
		"http://127.0.0.1:61234/callback?a": false,
		"https://127.0.0.1:61234/callback":  false,
		"https://app.example/cb/":           false,
		"https://app.example:8443/cb":       false,
		"https://evil.example/cb":           false,
		"javascript:alert(1)":               false,
	} {
		status, loc := e.authorizeRaw(docParams(id, redirect))
		if got := status == http.StatusFound && strings.Contains(loc, "request="); got != ok {
			t.Errorf("redirect %s: authorize = %d %q, want accepted %v", redirect, status, loc, ok)
		}
		if !ok && status != http.StatusBadRequest {
			t.Errorf("redirect %s: status %d, want an error page, not a redirect", redirect, status)
		}
	}
}

// TestDynamicClientsNeedAResource checks that a document client that names
// no resource is refused, so it can't get a token for the application
// itself (invariant 162).
func TestDynamicClientsNeedAResource(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", claudeLike(id), "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	params := docParams(id, "http://127.0.0.1:4000/callback")
	params.Del("resource")
	status, loc := e.authorizeRaw(params)
	if u, err := url.Parse(loc); status != http.StatusFound || err != nil || u.Query().Get("error") != "invalid_target" {
		t.Fatalf("authorize without a resource = %d %q, want invalid_target", status, loc)
	}
}

// TestDynamicClientsAlwaysSeeConsent checks that a document client never
// gets a code without the consent page, even with prompt=none from a
// signed-in user (invariant 162).
func TestDynamicClientsAlwaysSeeConsent(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", `{"client_id":"`+id+`","client_name":"Web","redirect_uris":["https://client.example/cb"]}`, "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	params := docParams(id, "https://client.example/cb")
	if to := e.authorize(params); !strings.Contains(to.String(), "request=") {
		t.Fatalf("authorize redirected to %s, want the consent page", to)
	}
	params.Set("prompt", "none")
	if to := e.authorize(params); to.Query().Get("error") != "consent_required" {
		t.Fatalf("prompt=none redirected to %s, want consent_required", to)
	}
}

// TestLoopbackNeverSkipsConsent checks that even a configured first-party
// client sees the consent page when it redirects to a loopback address,
// which any program on the device can receive (invariant 162).
func TestLoopbackNeverSkipsConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(_ *env, c *oauth.Config) {
		c.Clients = append(c.Clients, oauth.Client{
			ID: "first-cli", Name: "First-party CLI", FirstParty: true, Native: true,
			RedirectURIs: []string{"http://127.0.0.1/callback", appRedirect},
			Grants:       []oauth.GrantType{oauth.GrantAuthorizationCode},
		})
	})
	e.signed = true
	params := codeParams("first-cli")
	if to := e.authorize(params); to.Query().Get("code") == "" {
		t.Fatalf("first party with an https redirect went to %s, want a code at once", to)
	}
	params.Set("redirect_uri", "http://127.0.0.1:43210/callback")
	if to := e.authorize(params); !strings.Contains(to.String(), "request=") {
		t.Fatalf("first party with a loopback redirect went to %s, want the consent page", to)
	}
	params.Set("prompt", "none")
	if to := e.authorize(params); to.Query().Get("error") != "consent_required" {
		t.Fatalf("prompt=none with a loopback redirect went to %s, want consent_required", to)
	}
}

// TestConsentRequestNamesEverything checks that the request a consent page
// renders names the client ID, its verified host, its claimed name, where
// it came from, the redirect host, the resource, and the scopes,
// and warns when the approval goes to a loopback address (invariant 162).
func TestConsentRequestNamesEverything(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/oauth/claude-code-client-metadata")
	d.doc("/oauth/claude-code-client-metadata", claudeLike(id), "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	to := e.authorize(docParams(id, "http://localhost:53682/callback"))
	req, err := e.p.Authorization(t.Context(), to.Query().Get("request"))
	if err != nil {
		t.Fatal(err)
	}
	want := oauth.AuthorizationRequest{
		ID: req.ID, Client: id, ClientName: "Claude Code", ClientKind: oauth.ClientMetadataDocument, ClientHost: "127.0.0.1",
		RedirectURI: "http://localhost:53682/callback", RedirectHost: "localhost",
		Resource: mcpResource, ResourceName: "Notes", Scopes: []string{"repo"}, Warnings: []string{oauth.WarningLoopback},
	}
	if !slices.Equal(req.Warnings, want.Warnings) {
		t.Fatalf("Warnings = %q, want %q", req.Warnings, want.Warnings)
	}
	if req.Client != want.Client || req.ClientName != want.ClientName || req.ClientKind != want.ClientKind ||
		req.ClientHost != want.ClientHost || req.RedirectURI != want.RedirectURI || req.RedirectHost != want.RedirectHost ||
		req.Resource != want.Resource || req.ResourceName != want.ResourceName || !slices.Equal(req.Scopes, want.Scopes) {
		t.Fatalf("Authorization =\n%+v\nwant\n%+v", req, want)
	}
	// A configured client has no verified host to show, and no resource.
	plain := e.authorize(codeParams("app"))
	if req, err = e.p.Authorization(t.Context(), plain.Query().Get("request")); err != nil ||
		req.ClientKind != oauth.ClientConfigured || req.ClientHost != "" || req.RedirectHost != "app.example" || req.Resource != "" ||
		len(req.Warnings) != 0 {
		t.Fatalf("configured client: %+v, %v", req, err)
	}
}

// TestApprovalsAreRecorded checks that every approval on the consent page
// writes an oauth_consented event before the code exists, naming the
// client, its kind, the redirect URI, the resource, and the granted scopes
// (invariant 162).
func TestApprovalsAreRecorded(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", claudeLike(id), "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	u := e.approveRequest(docParams(id, "http://127.0.0.1:4000/callback"))
	if u.Query().Get("code") == "" {
		t.Fatalf("no code in %s", u)
	}
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventOAuthConsented}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("consent events = %+v, %v; want 1", evs, err)
	}
	ev := evs[0]
	var detail struct {
		ClientKind  string   `json:"client_kind"`
		RedirectURI string   `json:"redirect_uri"`
		Resource    string   `json:"resource"`
		Scopes      []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(ev.Detail), &detail); err != nil {
		t.Fatal(err)
	}
	if ev.Factor != id || ev.Session != e.who.Session || detail.ClientKind != "metadata_document" ||
		detail.RedirectURI != "http://127.0.0.1:4000/callback" || detail.Resource != mcpResource ||
		!slices.Equal(detail.Scopes, []string{"repo"}) {
		t.Fatalf("event = %+v, detail %+v", ev, detail)
	}
}
