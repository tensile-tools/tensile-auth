package authhttp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/memstore"
)

const dpopURL = "https://tensile.example/x"

type dpopEnv struct {
	svc     *auth.Service
	key     *ecdsa.PrivateKey
	bound   auth.Token
	unbound auth.Token
	session auth.SessionID
	handler http.Handler
}

func setupDPoP(t *testing.T, opts ...authhttp.Option) *dpopEnv {
	t.Helper()
	ctx := t.Context()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	_, hp, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, hp, auth.AgentSpec{Name: "bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bound, bp, err := svc.Delegate(ctx, hp, auth.DelegateSpec{Agent: a.ID, KeyThumbprint: jkt})
	if err != nil {
		t.Fatal(err)
	}
	unbound, _, err := svc.Delegate(ctx, hp, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.FromContext(r.Context())
		if _, err := io.WriteString(w, string(p.Session)); err != nil {
			t.Errorf("writing response: %v", err)
		}
	})
	return &dpopEnv{
		svc: svc, key: key, bound: bound, unbound: unbound, session: bp.Session,
		handler: authhttp.Middleware(svc, opts...)(echo),
	}
}

func verifier(t *testing.T) *dpop.Verifier {
	t.Helper()
	v, err := dpop.New(dpop.WithOrigin("https://tensile.example"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (*dpopEnv) proof(t *testing.T, key crypto.Signer, tok auth.Token) string {
	t.Helper()
	p, err := dpop.Sign(key, http.MethodGet, dpopURL, tok.Reveal(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func dpopRequest(t *testing.T, scheme string, tok auth.Token, proofs ...string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://internal:8080/x?page=1", http.NoBody)
	r.Header.Set("Authorization", scheme+" "+tok.Reveal())
	for _, p := range proofs {
		r.Header.Add(dpop.Header, p)
	}
	return r
}

func (e *dpopEnv) do(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	return w
}

func TestStolenBoundTokensAreRejected(t *testing.T) {
	t.Parallel()
	e := setupDPoP(t, authhttp.WithDPoP(verifier(t)))
	_, thief, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// The agent with its key gets in, once per proof.
	good := e.proof(t, e.key, e.bound)
	if w := e.do(dpopRequest(t, "DPoP", e.bound, good)); w.Code != http.StatusOK || w.Body.String() != string(e.session) {
		t.Fatalf("valid proof: %d %q", w.Code, w.Body.String())
	}

	failures := map[string]*http.Request{
		"bound token as Bearer":      dpopRequest(t, "Bearer", e.bound),
		"bound token as Bearer+DPoP": dpopRequest(t, "Bearer", e.bound, e.proof(t, e.key, e.bound)),
		"no proof":                   dpopRequest(t, "DPoP", e.bound),
		"two proofs":                 dpopRequest(t, "DPoP", e.bound, e.proof(t, e.key, e.bound), e.proof(t, e.key, e.bound)),
		"thief's key":                dpopRequest(t, "DPoP", e.bound, e.proof(t, thief, e.bound)),
		"replayed proof":             dpopRequest(t, "DPoP", e.bound, good),
		"proof for another token":    dpopRequest(t, "DPoP", e.bound, e.proof(t, e.key, e.unbound)),
		"unbound token with DPoP":    dpopRequest(t, "DPoP", e.unbound, e.proof(t, e.key, e.unbound)),
		"garbage":                    dpopRequest(t, "Bearer", auth.Token{}),
	}
	var first *httptest.ResponseRecorder
	for name, r := range failures {
		w := e.do(r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", name, w.Code)
		}
		if !strings.Contains(strings.Join(w.Header().Values("WWW-Authenticate"), ","), `DPoP algs="ES256 EdDSA"`) {
			t.Fatalf("%s: WWW-Authenticate = %q, want a DPoP challenge", name, w.Header().Values("WWW-Authenticate"))
		}
		if first == nil {
			first = w
			continue
		}
		if w.Body.String() != first.Body.String() ||
			strings.Join(w.Header().Values("WWW-Authenticate"), ",") != strings.Join(first.Header().Values("WWW-Authenticate"), ",") {
			t.Fatalf("%s: response differs from other failures", name)
		}
	}

	// Unbound tokens keep working as Bearer tokens.
	if w := e.do(dpopRequest(t, "Bearer", e.unbound)); w.Code != http.StatusOK {
		t.Fatalf("unbound Bearer: %d", w.Code)
	}

	// Each rejection is recorded with its own reason.
	rejected, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventTokenRejected}, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[auth.Reason]int{}
	for _, ev := range rejected {
		reasons[ev.Reason]++
	}
	for _, want := range []auth.Reason{
		auth.ReasonKeyRequired, dpop.ReasonMalformed, auth.ReasonKeyMismatch, auth.ReasonProofReplayed,
		dpop.ReasonTokenHash, auth.ReasonNotKeyBound, auth.ReasonMalformed,
	} {
		if reasons[want] == 0 {
			t.Errorf("no token_rejected event with reason %q in %v", want, reasons)
		}
	}
}

func TestDPoPNeedsAVerifier(t *testing.T) {
	t.Parallel()
	e := setupDPoP(t)
	w := e.do(dpopRequest(t, "DPoP", e.bound, e.proof(t, e.key, e.bound)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("DPoP without WithDPoP: %d, want 401", w.Code)
	}
	if strings.Contains(strings.Join(w.Header().Values("WWW-Authenticate"), ","), "DPoP") {
		t.Fatal("a DPoP challenge without WithDPoP")
	}
	rejected, err := e.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventTokenRejected}, Limit: 5})
	if err != nil || len(rejected) != 1 || rejected[0].Reason != authhttp.ReasonDPoPDisabled || rejected[0].Session != e.session {
		t.Fatalf("token_rejected events = %+v, %v", rejected, err)
	}
}

func TestHandlersDontSeeTheProof(t *testing.T) {
	t.Parallel()
	e := setupDPoP(t)
	var seen bool
	h := authhttp.Middleware(e.svc, authhttp.WithDPoP(verifier(t)))(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, seen = auth.KeyProofFrom(r.Context())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, dpopRequest(t, "DPoP", e.bound, e.proof(t, e.key, e.bound)))
	if w.Code != http.StatusOK || seen {
		t.Fatalf("status %d, handler saw the proof: %v", w.Code, seen)
	}
}
