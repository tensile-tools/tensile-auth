package oauth_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"tensile.tools/auth/oauth"
)

const mcpResource = "https://mcp.example.com/mcp"

// withMCP registers an MCP server as a resource.
func withMCP(_ *env, c *oauth.Config) {
	c.Resources = append(c.Resources, oauth.Resource{URI: mcpResource, Name: "Notes", Scopes: []string{"repo", "gist"}})
}

// approveRequest runs an authorization request through the interaction
// page and returns the redirect back to the client.
func (e *env) approveRequest(params url.Values) *url.URL {
	e.t.Helper()
	e.signed = true
	to := e.authorize(params)
	id := to.Query().Get("request")
	if id == "" {
		e.t.Fatalf("authorize redirected to %s, want the interaction page", to)
	}
	back, err := e.p.Approve(e.t.Context(), e.who, id)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := url.Parse(back)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func withResource(params url.Values, resources ...string) url.Values {
	params["resource"] = resources
	return params
}

// TestResourceIsBoundToTheGrant checks that a resource named on the
// authorization request becomes the audience of every token of the grant,
// narrows its scopes, and survives a refresh (invariant 157).
func TestResourceIsBoundToTheGrant(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	// The request names the resource in another case and with a trailing
	// slash; the provider matches the canonical form.
	code := e.approveRequest(withResource(codeParams("app"), "https://MCP.example.com/mcp/")).Query().Get("code")
	form := exchange(code, appRedirect, verifier)
	form.Set("resource", mcpResource)
	status, tok := e.call(oauth.PathToken, form, "app", appSecret)
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}
	p, err := e.svc.Authenticate(t.Context(), str(tok, "access_token"))
	if err != nil || p.Resource != mcpResource {
		t.Fatalf("access token Resource = %q, %v; want %q", p.Resource, err, mcpResource)
	}
	// "admin" isn't the user's, and "read:org" isn't the resource's.
	if slices.Contains(p.Scopes, "admin") || !slices.Contains(p.Scopes, "repo") {
		t.Fatalf("scopes = %v", p.Scopes)
	}
	status, next := e.call(oauth.PathToken, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {str(tok, "refresh_token")},
	}, "app", appSecret)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, next)
	}
	if p, err = e.svc.Authenticate(t.Context(), str(next, "access_token")); err != nil || p.Resource != mcpResource {
		t.Fatalf("refreshed access token Resource = %q, %v", p.Resource, err)
	}
	status, bad := e.call(oauth.PathToken, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {str(next, "refresh_token")},
		"resource": {"https://other.example.com/mcp"},
	}, "app", appSecret)
	if status != http.StatusBadRequest || str(bad, "error") != "invalid_target" {
		t.Fatalf("refresh for an unregistered resource: %d %v, want invalid_target", status, bad)
	}
}

// TestUnknownResourceIsInvalidTarget checks that a request naming a
// resource the provider doesn't serve, or two resources, is refused with
// invalid_target, redirected to the client with iss (invariant 157).
func TestUnknownResourceIsInvalidTarget(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	e.signed = true
	for name, res := range map[string][]string{
		"unregistered": {"https://other.example.com/mcp"},
		"two":          {mcpResource, mcpResource},
		"not a URI":    {"mcp"},
		"query":        {mcpResource + "?x=1"},
	} {
		to := e.authorize(withResource(codeParams("app"), res...))
		if q := to.Query(); q.Get("error") != "invalid_target" || q.Get("iss") != e.srv.URL || q.Get("state") != "st-1" {
			t.Errorf("%s: redirected to %s, want invalid_target with iss and state", name, to)
		}
	}
	status, body := e.call(oauth.PathDeviceCode, url.Values{
		"client_id": {oauth.GitHubCLIClientID}, "scope": {"repo"}, "resource": {mcpResource},
	})
	if status != http.StatusBadRequest || str(body, "error") != "invalid_target" {
		t.Fatalf("device flow with a resource: %d %v, want invalid_target", status, body)
	}
}

// TestCodeRedeemsOnlyForItsResource checks that the token request can
// repeat a code's resource but can't change it or add one (invariant 157).
func TestCodeRedeemsOnlyForItsResource(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP, func(_ *env, c *oauth.Config) {
		c.Resources = append(c.Resources, oauth.Resource{URI: "https://other.example.com/mcp", Name: "Other", Scopes: []string{"repo"}})
	})
	for name, tc := range map[string]struct {
		authorize, token []string
	}{
		"changed": {[]string{mcpResource}, []string{"https://other.example.com/mcp"}},
		"added":   {nil, []string{mcpResource}},
	} {
		params := codeParams("app")
		if tc.authorize != nil {
			params = withResource(params, tc.authorize...)
		}
		code := e.approveRequest(params).Query().Get("code")
		form := exchange(code, appRedirect, verifier)
		form["resource"] = tc.token
		if status, body := e.call(oauth.PathToken, form, "app", appSecret); status != http.StatusBadRequest ||
			str(body, "error") != "invalid_target" {
			t.Errorf("%s: %d %v, want invalid_target", name, status, body)
		}
	}
	// Without a resource on the token request, the code's applies.
	code := e.approveRequest(withResource(codeParams("app"), mcpResource)).Query().Get("code")
	status, tok := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret)
	if status != http.StatusOK {
		t.Fatalf("token without resource: %d %v", status, tok)
	}
	if p, err := e.svc.Authenticate(t.Context(), str(tok, "access_token")); err != nil || p.Resource != mcpResource {
		t.Fatalf("Resource = %q, %v", p.Resource, err)
	}
}

// TestIntrospectionReportsTheAudience checks that introspection returns a
// token's resource as aud, and no aud for a token without one (invariant
// 157).
func TestIntrospectionReportsTheAudience(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	code := e.approveRequest(withResource(codeParams("app"), mcpResource)).Query().Get("code")
	_, tok := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret)
	_, info := e.call(oauth.PathIntrospect, url.Values{"token": {str(tok, "access_token")}}, "app", appSecret)
	if info["active"] != true || str(info, "aud") != mcpResource {
		t.Fatalf("introspection = %v, want aud %q", info, mcpResource)
	}
	plain := e.approveRequest(codeParams("app")).Query().Get("code")
	_, tok = e.call(oauth.PathToken, exchange(plain, appRedirect, verifier), "app", appSecret)
	_, info = e.call(oauth.PathIntrospect, url.Values{"token": {str(tok, "access_token")}}, "app", appSecret)
	if info["active"] != true || info["aud"] != nil {
		t.Fatalf("introspection of a token without a resource = %v, want no aud", info)
	}
}

// TestResourceTokensCantReachUserinfoOrExchange checks that a token bound
// to a resource is refused by userinfo and can't be exchanged for an agent
// token (invariant 158).
func TestResourceTokensCantReachUserinfoOrExchange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	code := e.approveRequest(withResource(codeParams("app"), mcpResource)).Query().Get("code")
	_, tok := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret)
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
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo with a resource token: %d, want 401", resp.StatusCode)
	}
	status, body := e.call(oauth.PathToken, url.Values{
		"grant_type": {string(oauth.GrantTokenExchange)}, "client_id": {"agentctl"},
		"subject_token": {access}, "subject_token_type": {string(oidc.AccessTokenType)},
	})
	if status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Fatalf("exchanging a resource token: %d %v, want invalid_grant", status, body)
	}
}

// TestEveryAuthorizationResponseCarriesIss checks that every redirect from
// the authorization endpoint that carries a code or an error carries iss
// (RFC 9207), whether the provider or zitadel/oidc raised the error, in
// the query or the fragment (invariant 159).
func TestEveryAuthorizationResponseCarriesIss(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	with := func(k, v string) url.Values {
		p := codeParams("app")
		p.Set(k, v)
		return p
	}
	cases := map[string]struct {
		params url.Values
		signed bool
		want   string
	}{
		"unsupported response type":  {with("response_type", "token"), false, "unauthorized_client"},
		"plain PKCE":                 {with("code_challenge_method", "plain"), false, "invalid_request"},
		"request object":             {with("request", "eyJ.e30."), false, "request_not_supported"},
		"unknown resource":           {with("resource", "https://other.example.com/mcp"), false, "invalid_target"},
		"prompt=none, signed out":    {with("prompt", "none"), false, "login_required"},
		"prompt=none, needs consent": {with("prompt", "none"), true, "consent_required"},
		"fragment response mode":     {with("response_mode", "fragment"), false, "invalid_request"},
	}
	for name, tc := range cases {
		e.signed = tc.signed
		to := e.authorize(tc.params)
		q := to.Query()
		if to.Fragment != "" {
			var err error
			if q, err = url.ParseQuery(to.Fragment); err != nil {
				t.Fatalf("%s: fragment %q: %v", name, to.Fragment, err)
			}
		}
		if q.Get("error") == "" || q.Get("iss") != e.srv.URL {
			t.Errorf("%s: redirected to %s, want an error with iss %s", name, to, e.srv.URL)
		}
		if tc.want != "" && q.Get("error") != tc.want {
			t.Errorf("%s: error = %q, want %q", name, q.Get("error"), tc.want)
		}
	}
	e.signed = true
	to := e.authorize(codeParams("app"))
	back, err := e.p.Deny(t.Context(), to.Query().Get("request"))
	if err != nil {
		t.Fatal(err)
	}
	if u, err := url.Parse(back); err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("iss") != e.srv.URL {
		t.Fatalf("denied: %s, want access_denied with iss", back)
	}
	if u := e.approveRequest(codeParams("app")); u.Query().Get("code") == "" || u.Query().Get("iss") != e.srv.URL {
		t.Fatalf("approved: %s, want a code with iss", u)
	}
	// A redirect to the interaction page is not an authorization response.
	if to := e.authorize(codeParams("app")); to.Query().Has("iss") {
		t.Fatalf("interaction redirect %s carries iss", to)
	}
	_, doc := e.call(oauth.PathDiscovery, nil)
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("discovery = %v, want authorization_response_iss_parameter_supported true", doc)
	}
}

// get fetches path and decodes its JSON body.
func (e *env) get(path string) (status int, body map[string]any) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, e.srv.URL+path, http.NoBody)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		e.t.Fatalf("decoding %s: %v", path, err)
	}
	return resp.StatusCode, body
}

// TestMetadataForMCP checks the metadata MCP clients rely on: the RFC 8414
// URI serves the same document as OpenID Connect discovery, with S256
// PKCE, public clients, and iss on authorization responses (invariant
// 159).
func TestMetadataForMCP(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	status, oidcDoc := e.get(oauth.PathDiscovery)
	if status != http.StatusOK {
		t.Fatalf("discovery: %d", status)
	}
	status, asDoc := e.get(oauth.PathMetadata)
	if status != http.StatusOK {
		t.Fatalf("RFC 8414 metadata: %d", status)
	}
	if !reflect.DeepEqual(oidcDoc, asDoc) {
		t.Fatalf("the two documents differ:\n%v\n%v", oidcDoc, asDoc)
	}
	if asDoc["issuer"] != e.srv.URL || asDoc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("metadata = %v", asDoc)
	}
	for key, want := range map[string]string{
		"code_challenge_methods_supported":      "S256",
		"token_endpoint_auth_methods_supported": "none",
		"response_types_supported":              "code",
		"grant_types_supported":                 "refresh_token",
	} {
		if list, ok := asDoc[key].([]any); !ok || !slices.Contains(list, any(want)) {
			t.Errorf("%s = %v, want it to hold %q", key, asDoc[key], want)
		}
	}
	if methods, ok := asDoc["code_challenge_methods_supported"].([]any); !ok || len(methods) != 1 {
		t.Errorf("code_challenge_methods_supported = %v, want only S256", methods)
	}
}
