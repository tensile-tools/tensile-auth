package main

// errors_test.go: each failure tells the developer or the client what to
// fix. Library errors reach the client through authhttp.Error, which
// writes auth.Describe's problem document.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/sqlitestore"
)

// problemOf decodes a problem document and fails the test unless it has
// a code and a fix.
func problemOf(t *testing.T, body []byte) auth.Problem {
	t.Helper()
	var p auth.Problem
	if err := json.Unmarshal(body, &p); err != nil || p.Code == "" {
		t.Fatalf("the body isn't a problem document: %s", body)
	}
	if p.Fix == "" {
		t.Errorf("the %s problem doesn't say how to fix it: %s", p.Code, body)
	}
	return p
}

// bareService is a service on its own store, for the configuration
// errors that need no app.
func bareService(t *testing.T) (*auth.Service, *sqlitestore.Store) {
	t.Helper()
	store, err := sqlitestore.Open(t.Context(), filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := store.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	lim, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	p := preset.MustGet(preset.Standard)
	svc, err := auth.New(store, append(p.ServiceOptions(), auth.WithLimiter(lim), auth.WithAuditKey(make([]byte, auth.MinAuditKeySize)))...)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store
}

func TestErrorExpiredToken(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	p := ta.principalOf(ta.tokenOf(alice))
	a, err := ta.svc.CreateAgent(t.Context(), p, auth.AgentSpec{Name: "short-lived", Scopes: []string{ScopeRead}})
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	tok, _, err := ta.svc.Delegate(t.Context(), p, auth.DelegateSpec{Agent: a.ID, Scopes: []string{ScopeRead}, TTL: time.Second})
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	ta.clock.Advance(2 * time.Second)
	code, body := ta.call(http.MethodGet, "/api/v1/households/"+itoa(hh)+"/tasks", tok.Reveal(), nil)
	if code != http.StatusUnauthorized {
		t.Errorf("an expired agent token = %d, want 401: %s", code, body)
	}
}

func TestErrorTooFewScopes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	_, agentTok := ta.newAgent(hh, ta.tokenOf(alice), ScopeRead)
	code, body := ta.call(http.MethodPost, "/api/v1/households/"+itoa(hh)+"/tasks", agentTok, map[string]string{"title": "nope"})
	if code != http.StatusForbidden {
		t.Fatalf("a read-only agent creates a task = %d, want 403", code)
	}
	p := problemOf(t, body)
	if p.Challenge == nil || len(p.Challenge.Scopes) != 1 || p.Challenge.Scopes[0] != ScopeWrite {
		t.Errorf("the problem doesn't name the missing scope %s: %s", ScopeWrite, body)
	}
}

func TestErrorRPIDWithPort(t *testing.T) {
	t.Parallel()
	svc, store := bareService(t)
	_, err := passkey.New(svc, store, passkey.Config{
		RPID: "localhost:8070", RPName: "Errands", Origins: []string{"http://localhost:8070"},
	})
	if err == nil || !strings.Contains(err.Error(), "RPID") || !strings.Contains(err.Error(), "port") {
		t.Errorf("the RPID error doesn't name the field and the port: %v", err)
	}
}

// TestErrorMountConfig checks that authroutes.Mount names the conflicting
// fields when it panics.
func TestErrorMountConfig(t *testing.T) {
	t.Parallel()
	svc, store := bareService(t)
	pk, err := passkey.New(svc, store, passkey.Config{RPID: "localhost", RPName: "Errands", Origins: []string{testOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	p := preset.MustGet(preset.Standard)
	cfg, err := p.PasswordConfig(password.Config{
		Mailer:  password.MailerFunc(func(context.Context, password.Message) error { return nil }),
		NewUser: func(context.Context, password.NewUser) (auth.UserID, error) { return "usr_x", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	pw, err := password.New(svc, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mount := func(cfg authroutes.Config) (msg string) {
		defer func() { msg = fmt.Sprint(recover()) }()
		authroutes.Mount(authhttp.NewMux(svc, authhttp.WithOrigins(testOrigin)), cfg)
		return ""
	}
	if msg := mount(authroutes.Config{Passkeys: pk}); !strings.Contains(msg, "PasskeyOnly") && !strings.Contains(msg, "Password") {
		t.Errorf("Mount with neither Passwords nor PasskeyOnly: the panic doesn't name the fields: %q", msg)
	}
	if msg := mount(authroutes.Config{Passkeys: pk, Passwords: pw, PasskeyOnly: true}); !strings.Contains(msg, "PasskeyOnly") {
		t.Errorf("Mount with both Passwords and PasskeyOnly: the panic doesn't name the conflict: %q", msg)
	}
}

// TestErrorNoRule checks that Mux.Check catches a route without a rule.
func TestErrorNoRule(t *testing.T) {
	t.Parallel()
	svc, _ := bareService(t)
	mux := authhttp.NewMux(svc, authhttp.WithOrigins(testOrigin))
	mux.HandleFunc("GET /leak", authhttp.Rule{}, func(http.ResponseWriter, *http.Request) {})
	err := mux.Check()
	if err == nil || !strings.Contains(err.Error(), "/leak") {
		t.Errorf("Check doesn't name the route without a rule: %v", err)
	}
}

func TestErrorWeakPassword(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	code, body := ta.call(http.MethodPost, "/auth/password/sign-up", "", map[string]any{
		"email": "weak@example.com", "password": "short",
	})
	if code < http.StatusBadRequest {
		t.Fatalf("a 5-character password was accepted: %d", code)
	}
	problemOf(t, body)
}

func TestErrorDelegateAgentScopeCap(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	_, alice, _, _ := ta.seedHousehold()
	p := ta.principalOf(ta.tokenOf(alice))

	// The agent allows only read; the person holds every scope.
	narrow, err := ta.svc.CreateAgent(t.Context(), p, auth.AgentSpec{Name: "narrow", Scopes: []string{ScopeRead}})
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	_, _, err = ta.svc.Delegate(t.Context(), p, auth.DelegateSpec{Agent: narrow.ID, Scopes: []string{ScopeWrite}})
	if err == nil || !strings.Contains(err.Error(), "AgentSpec.Scopes") {
		t.Errorf("the error for a scope outside the agent's set doesn't name AgentSpec.Scopes: %v", err)
	}

	// A parent session without the scope, for an agent that allows it:
	// the error blames the parent.
	wide, err := ta.svc.CreateAgent(t.Context(), p, auth.AgentSpec{Name: "wide", Scopes: []string{ScopeRead, ScopeWrite}})
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	_, weak := ta.sessionWithScopes(alice, []string{ScopeRead})
	_, _, err = ta.svc.Delegate(t.Context(), weak, auth.DelegateSpec{Agent: wide.ID, Scopes: []string{ScopeWrite}})
	if err == nil || !strings.Contains(err.Error(), "parent") {
		t.Errorf("the error for a scope the parent lacks doesn't name the parent: %v", err)
	}
}
