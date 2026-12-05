package main

// routes_test.go: checks over every route at once.

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"tensile.tools/auth/authtest"
)

// TestAuthtestRoutes calls every route as each kind of principal its need
// excludes, and fails if one gets through. It's the check to keep in CI
// when routes change.
func TestAuthtestRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	if _, err := ta.db.ExecContext(t.Context(), `INSERT INTO persons (auth_id, name) VALUES (?, ?)`,
		string(authtest.User), "Authtest user"); err != nil {
		t.Fatalf("seed the authtest user: %v", err)
	}
	authtest.Routes(t, ta.mux)
}

// TestPublicRoutes fails when a Public route appears that isn't on the
// allowlist. Each entry says why it's public.
func TestPublicRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	allowed := []string{
		// The OAuth provider's endpoints check their own credentials.
		"/login/oauth/authorize",
		"/login/oauth/access_token",
		"/login/device/code",
		"/login/oauth/userinfo",
		"/login/oauth/revoke",
		"/login/oauth/introspect",
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/login/oauth/keys",
		// The MCP protector checks each token's audience and scopes.
		"/mcp",
		"/.well-known/oauth-protected-resource/mcp",
		// The sign-in and sign-up pages.
		"GET /signin",
		"GET /signup",
		// The device page's form changes nothing; signed out, it asks the
		// person to sign in first. POST needs a person.
		"GET /login/device",
		"GET /elements",
		// Invite metadata: the link itself is the secret.
		"GET /api/v1/invites/{token}",
		// authhttp.Approvable enforces riskyNeed(task.paid) itself.
		"POST /api/v1/tasks/{id}/paid",
	}
	var unexpected []string
	for _, p := range authtest.PublicRoutes(ta.mux) {
		path := p
		if _, after, ok := strings.Cut(p, " "); ok {
			path = after
		}
		// authroutes mounts the sign-in ceremonies and the browser client
		// under /auth/; the library vouches for those.
		if !strings.HasPrefix(path, "/auth/") && !slices.Contains(allowed, p) {
			unexpected = append(unexpected, p)
		}
	}
	if len(unexpected) > 0 {
		t.Errorf("Public routes that aren't on the allowlist: %v", unexpected)
	}
}

// TestMCPChallenge checks that /mcp refuses a request without a token
// and points the client at the protected resource metadata.
func TestMCPChallenge(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ta.srv.URL+"/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ta.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /mcp without a token = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); !strings.Contains(got, "/.well-known/oauth-protected-resource/mcp") {
		t.Errorf("the challenge doesn't name the resource metadata: %q", got)
	}
	var meta struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	ta.mustCall(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", "", nil, http.StatusOK, &meta)
	if meta.Resource != testOrigin+"/mcp" || len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != testOrigin {
		t.Errorf("the resource metadata = %+v", meta)
	}
}
