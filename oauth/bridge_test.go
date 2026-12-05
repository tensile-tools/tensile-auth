package oauth_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

// bridge replaces the env's human session with a bridged one, as
// authhttp.Bridge starts for an application's own login, whose sign-in to
// the application was ago.
func (e *env) bridge(ago time.Duration) {
	e.t.Helper()
	var err error
	e.human, e.who, err = e.svc.StartSession(e.t.Context(), "alice", auth.StartOptions{
		Scopes: []string{"gist", "read:org", "repo"}, Bridged: true, AuthenticatedAt: e.clock.Now().Add(-ago),
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// TestBridgeNeverSkipsConsent checks that a bridged session changes
// nothing about consent: a dynamic client and a loopback redirect still
// see the consent page, prompt=none still answers consent_required, and
// an approval is recorded before its code exists (invariant 170).
func TestBridgeNeverSkipsConsent(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.doc("/client.json", `{"client_id":"`+id+`","client_name":"Web","redirect_uris":["https://client.example/cb"]}`, "")
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen), func(_ *env, c *oauth.Config) {
		c.Clients = append(c.Clients, oauth.Client{
			ID: "first-cli", Name: "First-party CLI", FirstParty: true, Native: true,
			RedirectURIs: []string{"http://127.0.0.1/callback"},
			Grants:       []oauth.GrantType{oauth.GrantAuthorizationCode},
		})
	})
	e.bridge(time.Minute)
	e.signed = true
	params := docParams(id, "https://client.example/cb")
	if to := e.authorize(params); !strings.Contains(to.String(), "request=") {
		t.Fatalf("a dynamic client with a bridged session went to %s, want the consent page", to)
	}
	params.Set("prompt", "none")
	if to := e.authorize(params); to.Query().Get("error") != "consent_required" {
		t.Fatalf("prompt=none with a bridged session went to %s, want consent_required", to)
	}
	loopback := codeParams("first-cli")
	loopback.Set("redirect_uri", "http://127.0.0.1:43210/callback")
	if to := e.authorize(loopback); !strings.Contains(to.String(), "request=") {
		t.Fatalf("a first-party loopback client with a bridged session went to %s, want the consent page", to)
	}
	// Approving from the consent page works, and is recorded.
	back := e.approveRequest(docParams(id, "https://client.example/cb"))
	if back.Query().Get("code") == "" {
		t.Fatalf("approval redirected to %s, want a code", back)
	}
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventOAuthConsented}})
	if err != nil || len(evs) != 1 || evs[0].Session != e.who.Session {
		t.Fatalf("oauth_consented events = %+v, %v", evs, err)
	}
}

// TestBridgedSessionApproves checks that a bridged session approves an
// authorization when the application's sign-in is recent, that the
// tokens record the bridged method, and that an old sign-in to the
// application must sign in again first (invariant 169).
func TestBridgedSessionApproves(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withMCP)
	e.bridge(time.Minute)
	code := e.approveRequest(withResource(codeParams("app"), mcpResource)).Query().Get("code")
	status, tok := e.call(oauth.PathToken, exchange(code, appRedirect, verifier), "app", appSecret)
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}
	p, err := e.svc.Authenticate(t.Context(), str(tok, "access_token"))
	if err != nil || p.Resource != mcpResource || fmt.Sprint(p.Methods) != "[bridged]" || !p.BridgedOnly() {
		t.Fatalf("access token principal = %+v, %v", p, err)
	}
	// The token can't be exchanged for an agent session.
	agent, err := e.svc.CreateAgent(t.Context(), mustHuman(t, e), auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = e.svc.Delegate(t.Context(), p, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"repo"}}); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("Delegate from a token a bridged session approved: err = %v", err)
	}

	// A sign-in to the application an hour ago isn't recent enough.
	stale := newEnv(t, withMCP)
	stale.bridge(time.Hour)
	stale.signed = true
	to := stale.authorize(withResource(codeParams("app"), mcpResource))
	if _, err := stale.p.Approve(t.Context(), stale.who, to.Query().Get("request")); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("Approve from an hour-old bridged sign-in: err = %v, want ErrStepUpRequired", err)
	}
}

// mustHuman starts a plain human session for alice.
func mustHuman(t *testing.T, e *env) auth.Principal {
	t.Helper()
	_, p, err := e.svc.StartSession(t.Context(), "alice", auth.StartOptions{Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
