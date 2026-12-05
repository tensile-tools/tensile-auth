package federation_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// fakeOIDC is an OpenID Connect provider for tests. It serves discovery, a
// key set, and a token endpoint that checks PKCE and issues ID tokens
// signed with go-jose. Tests "approve" an authorization request directly
// instead of driving a browser through /authorize.
type fakeOIDC struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	clientID string
	secret   string

	mu    sync.Mutex
	codes map[string]oidcGrant
	// tamper, when set, edits the claims of every ID token issued.
	tamper func(claims map[string]any)
	// signWith, when set, signs ID tokens with this key instead of the
	// published one.
	signWith *rsa.PrivateKey
}

type oidcGrant struct {
	subject, email      string
	nonce, challenge    string
	redirect, clientID  string
	emailVerified, used bool
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	f := &fakeOIDC{t: t, key: newRSAKey(t), clientID: "client-1", secret: "secret-1", codes: map[string]oidcGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /keys", f.keys)
	mux.HandleFunc("POST /token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *fakeOIDC) issuer() string { return f.srv.URL }

func (f *fakeOIDC) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                f.issuer(),
		"authorization_endpoint":                f.issuer() + "/authorize",
		"token_endpoint":                        f.issuer() + "/token",
		"jwks_uri":                              f.issuer() + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (f *fakeOIDC) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &f.key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig",
	}}})
}

// approve plays the user consenting at the provider: it checks the
// authorization URL and returns the callback query the provider would
// redirect to.
func (f *fakeOIDC) approve(authURL, subject, email string) url.Values {
	f.t.Helper()
	q := parseAuthURL(f.t, authURL, f.issuer()+"/authorize")
	if q.Get("client_id") != f.clientID || q.Get("nonce") == "" || !strings.Contains(q.Get("scope"), "openid") {
		f.t.Fatalf("bad authorization request: %v", q)
	}
	code := randomCode(f.t)
	f.mu.Lock()
	f.codes[code] = oidcGrant{
		subject: subject, email: email, emailVerified: true, nonce: q.Get("nonce"),
		challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), clientID: q.Get("client_id"),
	}
	f.mu.Unlock()
	return url.Values{"state": {q.Get("state")}, "code": {code}}
}

func (f *fakeOIDC) setTamper(fn func(map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tamper = fn
}

func (f *fakeOIDC) setSigningKey(k *rsa.PrivateKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signWith = k
}

func (f *fakeOIDC) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	g, found := f.codes[r.PostForm.Get("code")]
	switch {
	case id != f.clientID || secret != f.secret:
		oauthError(w, "invalid_client")
		return
	case r.PostForm.Get("grant_type") != "authorization_code" || !found || g.used || g.clientID != id ||
		g.redirect != r.PostForm.Get("redirect_uri") || s256(r.PostForm.Get("code_verifier")) != g.challenge:
		oauthError(w, "invalid_grant")
		return
	}
	g.used = true
	f.codes[r.PostForm.Get("code")] = g
	now := time.Now()
	claims := map[string]any{
		"iss": f.issuer(), "sub": g.subject, "aud": f.clientID, "azp": f.clientID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": g.nonce,
		"email": g.email, "email_verified": g.emailVerified, "name": "Test User",
	}
	if f.tamper != nil {
		f.tamper(claims)
	}
	key := f.key
	if f.signWith != nil {
		key = f.signWith
	}
	writeJSON(w, map[string]any{
		"access_token": randomCode(f.t), "token_type": "Bearer", "expires_in": 300,
		"id_token": signJWT(f.t, key, claims),
	})
}

func signJWT(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fakeGitHub serves GitHub's OAuth token endpoint, checking PKCE, and the
// /user and /user/emails API routes.
type fakeGitHub struct {
	t        *testing.T
	srv      *httptest.Server
	clientID string
	secret   string

	mu     sync.Mutex
	codes  map[string]githubGrant
	tokens map[string]githubUser
}

type githubGrant struct {
	user      githubUser
	challenge string
	used      bool
}

type githubUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Email string `json:"-"`
	// Unverified marks Email, the primary address, as unverified.
	Unverified bool `json:"-"`
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{
		t: t, clientID: "gh-client", secret: "gh-secret",
		codes: map[string]githubGrant{}, tokens: map[string]githubUser{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login/oauth/access_token", g.token)
	mux.HandleFunc("GET /api/user", g.user)
	mux.HandleFunc("GET /api/user/emails", g.emails)
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGitHub) approve(authURL string, user githubUser) url.Values {
	g.t.Helper()
	q := parseAuthURL(g.t, authURL, g.srv.URL+"/login/oauth/authorize")
	if q.Get("client_id") != g.clientID {
		g.t.Fatalf("bad authorization request: %v", q)
	}
	code := randomCode(g.t)
	g.mu.Lock()
	g.codes[code] = githubGrant{user: user, challenge: q.Get("code_challenge")}
	g.mu.Unlock()
	return url.Values{"state": {q.Get("state")}, "code": {code}}
}

func (g *fakeGitHub) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	code := r.PostForm.Get("code")
	grant, found := g.codes[code]
	if r.PostForm.Get("client_id") != g.clientID || r.PostForm.Get("client_secret") != g.secret ||
		!found || grant.used || s256(r.PostForm.Get("code_verifier")) != grant.challenge {
		// GitHub answers a bad code with 200 and an error body.
		writeJSON(w, map[string]string{"error": "bad_verification_code"})
		return
	}
	grant.used = true
	g.codes[code] = grant
	tok := randomCode(g.t)
	g.tokens[tok] = grant.user
	writeJSON(w, map[string]string{"access_token": tok, "token_type": "bearer", "scope": "read:user,user:email"})
}

func (g *fakeGitHub) caller(r *http.Request) (githubUser, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	u, ok := g.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	return u, ok
}

func (g *fakeGitHub) user(w http.ResponseWriter, r *http.Request) {
	u, ok := g.caller(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{"id": u.ID, "login": u.Login, "name": "Octo Cat", "email": nil})
}

func (g *fakeGitHub) emails(w http.ResponseWriter, r *http.Request) {
	u, ok := g.caller(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, []map[string]any{
		{"email": "secondary@example.com", "primary": false, "verified": true},
		{"email": u.Email, "primary": true, "verified": !u.Unverified},
	})
}

func parseAuthURL(t *testing.T, authURL, wantEndpoint string) url.Values {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if got := u.Scheme + "://" + u.Host + u.Path; got != wantEndpoint {
		t.Fatalf("authorization endpoint = %s, want %s", got, wantEndpoint)
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("state") == "" {
		t.Fatalf("authorization request lacks code flow, PKCE, or state: %v", q)
	}
	return q
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomCode(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func oauthError(w http.ResponseWriter, code string) {
	writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": code})
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(b); err != nil {
		return
	}
}
