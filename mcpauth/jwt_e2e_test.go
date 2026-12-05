package mcpauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"tensile.tools/auth/mcpauth"
)

// thirdPartyStorage is zitadel/oidc's example storage, changed only so
// its service user gets JWT access tokens for a chosen audience, with the
// scope claim of RFC 9068, which op leaves to the storage's private
// claims. Every token is issued and signed by zitadel/oidc's own op
// package.
type thirdPartyStorage struct {
	*storage.Storage
	mu       sync.Mutex
	audience string
}

// jwtClient makes a client's access tokens JWTs.
type jwtClient struct{ op.Client }

func (jwtClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }

func (s *thirdPartyStorage) ClientCredentials(ctx context.Context, id, secret string) (op.Client, error) {
	c, err := s.Storage.ClientCredentials(ctx, id, secret)
	if err != nil {
		return nil, err
	}
	return jwtClient{c}, nil
}

func (s *thirdPartyStorage) ClientCredentialsTokenRequest(_ context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &oidc.JWTTokenRequest{Subject: clientID, Audience: []string{s.audience}, Scopes: scopes}, nil
}

func (*thirdPartyStorage) GetPrivateClaimsFromScopes(_ context.Context, _, _ string, scopes []string) (map[string]any, error) {
	return map[string]any{"scope": strings.Join(scopes, " ")}, nil
}

// TestJWTFromAThirdPartyServer gets a JWT access token from a real
// authorization server that isn't this library, zitadel/oidc v3's op
// provider in process, and calls an MCP server protected by mcpauth.JWT
// with it. A token for another audience gets 401 (invariant 174).
func TestJWTFromAThirdPartyServer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	asrv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + asrv.Listener.Addr().String()
	store := &thirdPartyStorage{Storage: storage.NewStorage(storage.NewUserStore(issuer)), audience: resource}
	provider, err := op.NewProvider(&op.Config{CryptoKey: [32]byte{1}, CodeMethodS256: true},
		store, op.StaticIssuer(issuer), op.WithAllowInsecure())
	if err != nil {
		t.Fatal(err)
	}
	asrv.Config.Handler = provider
	asrv.Start()
	t.Cleanup(asrv.Close)

	// The MCP server knows only the issuer and its own resource URI.
	v, err := mcpauth.JWT(mcpauth.JWTConfig{Issuer: issuer, Audience: resource})
	if err != nil {
		t.Fatal(err)
	}
	p, err := mcpauth.New(mcpauth.Options{
		Resource: resource, AuthorizationServers: []string{issuer}, Verifier: v,
		Scopes: []string{"notes:read"}, ToolScopes: map[string][]string{"whoami": nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Who called."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			tok, _ := mcpauth.TokenFrom(ctx) // the Protector always sets it
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(tok.User) + " via " + tok.Client}}}, nil, nil
		})
	mux := http.NewServeMux()
	p.Register(mux, "/mcp", server, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	msrv := httptest.NewServer(mux)
	t.Cleanup(msrv.Close)

	// The client asks the third-party server for a token.
	var disc struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	getJSON(t, http.MethodGet, issuer+"/.well-known/openid-configuration", nil, &disc)
	token := func() string {
		var tok struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
		}
		getJSON(t, http.MethodPost, disc.TokenEndpoint, url.Values{
			"grant_type": {"client_credentials"}, "scope": {"notes:read"},
		}, &tok)
		if strings.Count(tok.AccessToken, ".") != 2 {
			t.Fatalf("the third-party server issued %q, not a JWT", tok.AccessToken)
		}
		return tok.AccessToken
	}
	raw := token()
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: msrv.URL + "/mcp", HTTPClient: &http.Client{
			Transport: bearer{token: raw},
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "whoami", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("whoami = %+v, %v", res, err)
	}
	if text, ok := res.Content[0].(*mcp.TextContent); !ok || text.Text != "sid1 via sid1" {
		t.Fatalf("whoami = %+v", res.Content[0])
	}

	// A token the same server issued for another audience gets 401.
	store.mu.Lock()
	store.audience = "https://other.example.com/mcp"
	store.mu.Unlock()
	other := token()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, msrv.URL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+other)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("a token for another audience: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// getJSON sends a request, with form as the body of a POST authenticated
// as zitadel/oidc's example service user, and decodes the JSON answer.
func getJSON(t *testing.T, method, u string, form url.Values, out any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, u, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("sid1", "verysecret")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: status %d", method, u, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}
