package mcpauth_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tensile.tools/auth/mcpauth"
)

// An anonymous client that hangs up during the key fetch doesn't
// make the verifier refuse everyone else for MinRefetch.
func TestHangUpDoesntBlockJWTVerification(t *testing.T) {
	t.Parallel()
	is := newTestIssuer(t)
	// The issuer takes 200 ms, as one across the internet might.
	inner := is.srv.Config.Handler
	is.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
			inner.ServeHTTP(w, r)
		case <-r.Context().Done():
		}
	})
	now := time.Now().Truncate(time.Second)
	clock := &testClock{now: now}
	v := newJWT(t, mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource}, clock)
	good := sign(t, "rsa", jose.RS256, "", map[string]any{"iss": is.srv.URL, "sub": "alice", "aud": resource, "exp": now.Add(48 * time.Hour).Unix()})
	p, err := mcpauth.New(mcpauth.Options{Resource: resource, AuthorizationServers: []string{is.srv.URL}, Verifier: v, AllowUnlistedTools: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler(mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1"}, nil), nil))
	defer srv.Close()
	junk := rawJWT(t, map[string]any{"alg": "RS256", "kid": "x"}, map[string]any{}, "AAAA")

	for round := range 3 {
		// The attacker, with no credential, sends one GET and hangs up.
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "+junk+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		_ = c.Close()
		time.Sleep(100 * time.Millisecond)
		// A real client, 30 seconds later by the verifier's clock.
		clock.Advance(30 * time.Second)
		if _, err := v.Verify(t.Context(), good); err != nil {
			t.Errorf("round %d: a valid token is refused after an anonymous hang-up: %v", round, err)
		}
		clock.Advance(31 * time.Second)
	}
}
