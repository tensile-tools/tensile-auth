package mcpauth_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tensile.tools/auth/mcpauth"
)

// TestIntrospectionFailsClosed checks the remote verifier: any answer it
// can't trust is ErrUnavailable, an inactive or audience-less token is
// ErrInvalidToken, and the cache never outlives its bound (invariant 164).
func TestIntrospectionFailsClosed(t *testing.T) {
	t.Parallel()
	var answer atomic.Value
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if id, secret, ok := r.BasicAuth(); !ok || id != "rs" || secret != "s3cret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		a, _ := answer.Load().(string) //nolint:errcheck // always a string
		switch a {
		case "500":
			http.Error(w, "down", http.StatusInternalServerError)
		case "slow":
			time.Sleep(300 * time.Millisecond)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, a) //nolint:errcheck // a test server
		}
	}))
	t.Cleanup(srv.Close)
	exp := time.Now().Add(time.Hour).Unix()
	active := `{"active":true,"token_type":"Bearer","sub":"alice","client_id":"c","scope":"notes:read","aud":"` + resource + `","exp":` + itoa(exp) + `}`
	v, err := mcpauth.Introspection(mcpauth.IntrospectionConfig{
		Endpoint: srv.URL, ClientID: "rs", ClientSecret: "s3cret", HTTPClient: &http.Client{Timeout: 100 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]error{
		"500":              mcpauth.ErrUnavailable,
		"slow":             mcpauth.ErrUnavailable,
		"not json":         mcpauth.ErrUnavailable,
		`{"active":false}`: mcpauth.ErrInvalidToken,
		strings.Replace(active, `"aud":"`+resource+`",`, "", 1):   mcpauth.ErrInvalidToken,
		strings.Replace(active, `"Bearer"`, `"refresh_token"`, 1): mcpauth.ErrInvalidToken,
		strings.Replace(active, `"exp":`+itoa(exp), `"exp":0`, 1): mcpauth.ErrInvalidToken,
	} {
		answer.Store(body)
		if _, verr := v.Verify(t.Context(), "tso_x"); !errors.Is(verr, want) {
			t.Errorf("answer %q: err = %v, want %v", body, verr, want)
		}
	}
	answer.Store(active)
	tok, err := v.Verify(t.Context(), "tso_x")
	if err != nil || tok.User != "alice" || tok.Resource != resource || tok.Scopes[0] != "notes:read" {
		t.Fatalf("active token = %+v, %v", tok, err)
	}
	bad, err := mcpauth.Introspection(mcpauth.IntrospectionConfig{Endpoint: srv.URL, ClientID: "rs", ClientSecret: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bad.Verify(t.Context(), "tso_x"); !errors.Is(err, mcpauth.ErrUnavailable) {
		t.Fatalf("a 401 from the endpoint: err = %v, want ErrUnavailable", err)
	}
	// The cache answers within its TTL only.
	cachedV, err := mcpauth.Introspection(mcpauth.IntrospectionConfig{
		Endpoint: srv.URL, ClientID: "rs", ClientSecret: "s3cret", CacheTTL: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := hits.Load()
	for range 3 {
		if _, err := cachedV.Verify(t.Context(), "tso_y"); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != before+1 {
		t.Fatalf("cached verifier hit the endpoint %d times, want 1", hits.Load()-before)
	}
	time.Sleep(250 * time.Millisecond)
	answer.Store(`{"active":false}`)
	if _, err := cachedV.Verify(t.Context(), "tso_y"); !errors.Is(err, mcpauth.ErrInvalidToken) {
		t.Fatalf("after the TTL, a revoked token: err = %v", err)
	}
	for _, cfg := range []mcpauth.IntrospectionConfig{
		{Endpoint: "http://auth.example.com/i", ClientID: "a", ClientSecret: "b"},
		{Endpoint: srv.URL, ClientID: "a"},
		{Endpoint: srv.URL, ClientID: "a", ClientSecret: "b", CacheTTL: time.Minute},
	} {
		if _, err := mcpauth.Introspection(cfg); err == nil {
			t.Errorf("Introspection(%+v) accepted it", cfg)
		}
	}
}

func itoa(n int64) string {
	b := []byte{}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if len(b) == 0 {
		return "0"
	}
	return string(b)
}
