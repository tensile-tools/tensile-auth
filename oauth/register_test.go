package oauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

// countingLimiter allows the first max attempts of one action and
// throttles the rest.
type countingLimiter struct {
	mu     sync.Mutex
	action string
	max    int
	seen   []string
}

func (l *countingLimiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, a.Action)
	if a.Action != l.action {
		return 0, nil
	}
	l.max--
	if l.max < 0 {
		return time.Minute, nil
	}
	return 0, nil
}

func (*countingLimiter) Report(context.Context, auth.Attempt, bool) {}

func withRegistration(ttl time.Duration) func(*env, *oauth.Config) {
	return func(_ *env, c *oauth.Config) { c.Registration = &oauth.RegistrationConfig{TTL: ttl} }
}

// register posts a registration and decodes the response.
func (e *env) register(body string) (status int, resp map[string]any) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.srv.URL+oauth.PathRegister, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		e.t.Fatal(err)
	}
	if buf.Len() > 0 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(buf.Bytes(), &resp); err != nil {
			e.t.Fatalf("decoding %q: %v", buf.String(), err)
		}
	}
	return r.StatusCode, resp
}

const nativeRegistration = `{"client_name":"Cursor","application_type":"native",` +
	`"redirect_uris":["http://localhost:8787/callback"],"grant_types":["authorization_code","refresh_token"],` +
	`"token_endpoint_auth_method":"none"}`

// TestRegistrationIsOffByDefault checks that without Config.Registration
// the endpoint doesn't exist and the metadata names none (invariant 163).
func TestRegistrationIsOffByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	if status, _ := e.register(nativeRegistration); status != http.StatusNotFound {
		t.Fatalf("registration with it off: %d, want 404", status)
	}
	if _, doc := e.get(oauth.PathMetadata); doc["registration_endpoint"] != nil {
		t.Fatalf("metadata names registration_endpoint %v", doc["registration_endpoint"])
	}
	// A client ID shaped like a registered one is unknown.
	e.signed = true
	if status, _ := e.authorizeRaw(docParams("dcr_0123456789abcdefghijABCDEFGHIJ", "http://localhost:8787/callback")); status != http.StatusBadRequest {
		t.Fatalf("authorize with an unknown registered ID: %d, want 400", status)
	}
}

// TestRegistrationRules checks that registration admits only public
// clients that state an application_type their redirect URIs fit, and
// that a registered client signs in like any dynamic client (invariant
// 163).
func TestRegistrationRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP, withRegistration(0))
	if _, doc := e.get(oauth.PathMetadata); doc["registration_endpoint"] != e.srv.URL+oauth.PathRegister {
		t.Fatalf("registration_endpoint = %v", doc["registration_endpoint"])
	}
	for name, body := range map[string]string{
		"no application_type":  `{"client_name":"X","redirect_uris":["http://localhost/cb"]}`,
		"bad application_type": `{"client_name":"X","application_type":"service","redirect_uris":["http://localhost/cb"]}`,
		"secret method":        `{"client_name":"X","application_type":"native","redirect_uris":["http://localhost/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
		"keys":                 `{"client_name":"X","application_type":"web","redirect_uris":["https://c.example/cb"],"jwks_uri":"https://c.example/jwks"}`,
		"native with https":    `{"client_name":"X","application_type":"native","redirect_uris":["https://c.example/cb"]}`,
		"web with loopback":    `{"client_name":"X","application_type":"web","redirect_uris":["http://localhost/cb"]}`,
		"javascript":           `{"client_name":"X","application_type":"web","redirect_uris":["javascript:alert(1)"]}`,
		"custom scheme":        `{"client_name":"X","application_type":"native","redirect_uris":["cursor://cb"]}`,
		"no redirects":         `{"client_name":"X","application_type":"native"}`,
		"no name":              `{"application_type":"native","redirect_uris":["http://localhost/cb"]}`,
		"no code grant":        `{"client_name":"X","application_type":"native","redirect_uris":["http://localhost/cb"],"grant_types":["client_credentials"]}`,
		"token response":       `{"client_name":"X","application_type":"native","redirect_uris":["http://localhost/cb"],"response_types":["token"]}`,
		"not JSON":             `client_name=X`,
		"too large":            `{"client_name":"` + strings.Repeat("a", 17<<10) + `"}`,
	} {
		if status, resp := e.register(body); status != http.StatusBadRequest || str(resp, "error") == "" {
			t.Errorf("%s: %d %v, want 400 with an error", name, status, resp)
		}
	}
	status, resp := e.register(nativeRegistration)
	id := str(resp, "client_id")
	if status != http.StatusCreated || !strings.HasPrefix(id, "dcr_") || str(resp, "token_endpoint_auth_method") != "none" ||
		str(resp, "application_type") != "native" {
		t.Fatalf("registration: %d %v", status, resp)
	}
	redirect := "http://localhost:8787/callback"
	e.signed = true
	params := docParams(id, redirect)
	params.Del("resource")
	if status, loc := e.authorizeRaw(params); status != http.StatusFound || !strings.Contains(loc, "error=invalid_target") {
		t.Fatalf("registered client without a resource: %d %q, want invalid_target", status, loc)
	}
	to := e.authorize(docParams(id, redirect))
	req, err := e.p.Authorization(t.Context(), to.Query().Get("request"))
	if err != nil || req.ClientKind != oauth.ClientRegistered || req.ClientName != "Cursor" || len(req.Warnings) != 1 {
		t.Fatalf("Authorization = %+v, %v", req, err)
	}
	back, err := e.p.Approve(t.Context(), e.who, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(back)
	if err != nil {
		t.Fatal(err)
	}
	form := exchange(u.Query().Get("code"), redirect, verifier)
	form.Set("client_id", id)
	if status, tok := e.call(oauth.PathToken, form); status != http.StatusOK || str(tok, "refresh_token") == "" {
		t.Fatalf("token: %d %v", status, tok)
	}
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventOAuthClientRegistered}})
	if err != nil || len(evs) != 1 || evs[0].Factor != id {
		t.Fatalf("registration events = %+v, %v", evs, err)
	}
}

// TestRegistrationIsRateLimited checks that every registration passes the
// limiter before any other work (invariant 163).
func TestRegistrationIsRateLimited(t *testing.T) {
	t.Parallel()
	lim := &countingLimiter{action: oauth.ActionRegister, max: 2}
	e := newEnvWith(t, []auth.Option{auth.WithLimiter(lim)}, withMCP, withRegistration(0))
	for i := range 2 {
		if status, _ := e.register(nativeRegistration); status != http.StatusCreated {
			t.Fatalf("registration %d: %d, want 201", i, status)
		}
	}
	// Throttled before the body is read: even an invalid body gets 429.
	if status, _ := e.register(`not json`); status != http.StatusTooManyRequests {
		t.Fatalf("third registration: %d, want 429", status)
	}
}

// TestRegisteredClientsExpire checks that a registered client stops
// working after its TTL (invariant 163).
func TestRegisteredClientsExpire(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP, withRegistration(time.Hour))
	_, resp := e.register(nativeRegistration)
	id := str(resp, "client_id")
	e.signed = true
	if status, _ := e.authorizeRaw(docParams(id, "http://localhost:8787/callback")); status != http.StatusFound {
		t.Fatalf("fresh registered client: %d, want 302", status)
	}
	e.clock.Advance(time.Hour + time.Second)
	if status, _ := e.authorizeRaw(docParams(id, "http://localhost:8787/callback")); status != http.StatusBadRequest {
		t.Fatalf("expired registered client: %d, want 400", status)
	}
}
