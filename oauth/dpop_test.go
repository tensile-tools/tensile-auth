package oauth_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/oauth"
)

// withDPoP gives the provider a DPoP verifier on the env's clock.
func withDPoP(e *env, cfg *oauth.Config) {
	v, err := dpop.New(dpop.WithOrigin(cfg.Issuer), dpop.WithClock(e.clock.Now))
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.DPoP = v
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func thumbprint(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	jkt, err := dpop.Thumbprint(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return jkt
}

// sign returns a proof for the token endpoint, covering token when set.
func (e *env) sign(key crypto.Signer, token string) string {
	e.t.Helper()
	p, err := dpop.Sign(key, http.MethodPost, e.srv.URL+oauth.PathToken, token, e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestTokenExchangeBindsToTheDPoPKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withDPoP)
	agent, err := e.svc.CreateAgent(t.Context(), e.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	form := func(subject string, audience bool) url.Values {
		f := url.Values{
			"client_id": {"agentctl"}, "grant_type": {string(oauth.GrantTokenExchange)},
			"subject_token": {subject}, "subject_token_type": {string(oidc.AccessTokenType)}, "scope": {"repo"},
		}
		if audience {
			f.Set("audience", string(agent.ID))
		}
		return f
	}
	key, thief := newKey(t), newKey(t)

	// A human's token exchanges for an agent token bound to the proof's key.
	e.proof = e.sign(key, "")
	status, r := e.call(oauth.PathToken, form(e.human.Reveal(), true))
	bound := str(r, "access_token")
	if status != http.StatusOK || str(r, "token_type") != "DPoP" || bound == "" {
		t.Fatalf("exchange with a proof: %d %v", status, r)
	}
	pr, err := e.svc.Inspect(t.Context(), bound)
	if err != nil || pr.KeyThumbprint != thumbprint(t, key) {
		t.Fatalf("exchanged token = %+v, %v; want bound to the proof's key", pr, err)
	}
	// The same proof can't be used again.
	if _, again := e.call(oauth.PathToken, form(e.human.Reveal(), true)); str(again, "error") != "invalid_grant" {
		t.Fatalf("a replayed proof: %v, want invalid_grant", again)
	}

	// A stolen bound token can't be exchanged without its key: not as a
	// Bearer subject, and not with a proof from the thief's key, which would
	// otherwise rebind it.
	for name, proof := range map[string]string{
		"no proof":       "",
		"thief's key":    e.sign(thief, bound),
		"no ath":         e.sign(key, ""),
		"other token":    e.sign(key, e.human.Reveal()),
		"malformed":      "nonsense",
		"thief, no ath":  e.sign(thief, ""),
		"wrong endpoint": mustSign(t, key, e.srv.URL+oauth.PathIntrospect, bound, e),
	} {
		e.proof = proof
		if _, bad := e.call(oauth.PathToken, form(bound, false)); str(bad, "error") != "invalid_grant" {
			t.Errorf("%s: %v, want invalid_grant", name, bad)
		}
	}

	// With a proof from its key covering it, the bound token exchanges for
	// a sub-session that stays bound to the same key.
	e.proof = e.sign(key, bound)
	status, r = e.call(oauth.PathToken, form(bound, false))
	if status != http.StatusOK || str(r, "token_type") != "DPoP" {
		t.Fatalf("exchange of a bound token with its key: %d %v", status, r)
	}
	if sub, err := e.svc.Inspect(t.Context(), str(r, "access_token")); err != nil || sub.KeyThumbprint != thumbprint(t, key) {
		t.Fatalf("sub-session = %+v, %v", sub, err)
	}

	// Introspection reports the binding.
	e.proof = ""
	_, in := e.call(oauth.PathIntrospect, url.Values{"token": {bound}}, "app", appSecret)
	cnf, ok := in["cnf"].(map[string]any)
	if in["active"] != true || str(in, "token_type") != "DPoP" || !ok || cnf["jkt"] != thumbprint(t, key) {
		t.Fatalf("introspection = %v", in)
	}

	// Without a proof, the exchange issues a Bearer token, as before.
	status, r = e.call(oauth.PathToken, form(e.human.Reveal(), true))
	if status != http.StatusOK || str(r, "token_type") != "Bearer" {
		t.Fatalf("exchange without a proof: %d %v", status, r)
	}
}

func mustSign(t *testing.T, key crypto.Signer, target, token string, e *env) string {
	t.Helper()
	p, err := dpop.Sign(key, http.MethodPost, target, token, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenExchangeNeedsAKeyWhenRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withDPoP)
	svc, err := auth.New(e.store, auth.WithClock(e.clock.Now), auth.RequireAgentKeys())
	if err != nil {
		t.Fatal(err)
	}
	strict, err := oauth.New(svc, e.store, e.store, oauth.Config{
		Issuer: e.srv.URL, SigningKey: signingKey(t), KeyID: "k1",
		Clients: []oauth.Client{{ID: "agentctl", Name: "Agent CLI", Grants: []oauth.GrantType{oauth.GrantTokenExchange}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := e.svc.CreateAgent(t.Context(), e.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	strict.Register(mux, nil)
	e.srv.Config.Handler = mux
	form := url.Values{
		"client_id": {"agentctl"}, "grant_type": {string(oauth.GrantTokenExchange)},
		"subject_token": {e.human.Reveal()}, "subject_token_type": {string(oidc.AccessTokenType)},
		"audience": {string(agent.ID)}, "scope": {"repo"},
	}
	if _, r := e.call(oauth.PathToken, form); str(r, "error") != "invalid_request" {
		t.Fatalf("exchange without a key under RequireAgentKeys: %v, want invalid_request", r)
	}
}

func TestTokenExchangeHonorsTheAddressGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	agent, err := e.svc.CreateAgent(ctx, e.who, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"client_id": {"agentctl"}, "grant_type": {string(oauth.GrantTokenExchange)}, "audience": {string(agent.ID)},
		"subject_token": {e.human.Reveal()}, "subject_token_type": {string(oidc.AccessTokenType)}, "scope": {"repo"},
	}
	r := auth.EmailRecord{Key: "who@example.com", Address: "who@example.com", User: e.who.User, CreatedAt: e.clock.Now()}
	if err = e.store.ClaimEmail(ctx, auth.EmailClaim{Record: r}); err != nil {
		t.Fatal(err)
	}
	if status, out := e.call(oauth.PathToken, form); status == http.StatusOK {
		t.Fatalf("exchange for an account with an unverified address: %d %v", status, out)
	}
	e.svc.FlushFailures(ctx)
	evs, err := e.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil || len(evs) != 1 || evs[0].Reason != auth.ReasonEmailUnverified || evs[0].Action != auth.ActionDelegate {
		t.Fatalf("access_denied events = %+v, %v", evs, err)
	}
	if err = e.store.VerifyEmail(ctx, e.who.User, r.Key, e.clock.Now(), auth.Event{Kind: auth.EventEmailVerified, At: e.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if status, out := e.call(oauth.PathToken, form); status != http.StatusOK {
		t.Fatalf("exchange once the address is confirmed: %d %v", status, out)
	}
}
