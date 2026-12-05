package mcpauth_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tensile.tools/auth/mcpauth"
)

// issuerKeys are the test issuer's signing keys, generated once.
var issuerKeys = sync.OnceValue(func() map[string]crypto.Signer {
	must := func(k crypto.Signer, err error) crypto.Signer {
		if err != nil {
			panic(err)
		}
		return k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return map[string]crypto.Signer{
		"rsa":    must(rsa.GenerateKey(rand.Reader, 2048)),
		"rsa-ps": must(rsa.GenerateKey(rand.Reader, 2048)),
		"rsa2":   must(rsa.GenerateKey(rand.Reader, 2048)),
		"other":  must(rsa.GenerateKey(rand.Reader, 2048)),
		"weak":   must(rsa.GenerateKey(rand.Reader, 1024)),
		"ec":     must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)),
		"ed":     ed,
	}
})

// testIssuer is an authorization server that serves OpenID Connect
// metadata and a key set, and counts fetches of the keys.
type testIssuer struct {
	srv     *httptest.Server
	fetches atomic.Int32
	mu      sync.Mutex
	kids    []string // published keys
	down    bool
	meta    func(issuer string) string
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	is := &testIssuer{kids: []string{"rsa", "rsa-ps", "weak", "ec", "ed"}}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		down, kids, meta := is.down, is.kids, is.meta
		is.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			doc := `{"issuer":"` + is.srv.URL + `","jwks_uri":"` + is.srv.URL + `/keys"}`
			if meta != nil {
				doc = meta(is.srv.URL)
			}
			_, _ = w.Write([]byte(doc)) //nolint:errcheck // a test server
		case "/keys":
			is.fetches.Add(1)
			if down {
				http.Error(w, "down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(publicSet(kids)) //nolint:errcheck // a test server
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *testIssuer) set(f func(*testIssuer)) {
	is.mu.Lock()
	defer is.mu.Unlock()
	f(is)
}

// publicSet is the JWKS of the given keys. rsa-ps declares PS256.
func publicSet(kids []string) jose.JSONWebKeySet {
	var set jose.JSONWebKeySet
	for _, kid := range kids {
		k := jose.JSONWebKey{Key: issuerKeys()[kid].Public(), KeyID: kid, Use: "sig"}
		if kid == "rsa-ps" {
			k.Algorithm = string(jose.PS256)
		}
		set.Keys = append(set.Keys, k)
	}
	return set
}

// sign signs claims with the key kid and alg; typ "" leaves typ out.
func sign(t *testing.T, kid string, alg jose.SignatureAlgorithm, typ string, claims map[string]any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	key := jose.JSONWebKey{Key: issuerKeys()[kid], KeyID: kid}
	if kid == "" {
		key = jose.JSONWebKey{Key: issuerKeys()["rsa"]}
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawJWT builds a token from a header and claims, with signature sig.
func rawJWT(t *testing.T, header, claims map[string]any, sig string) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "." + sig
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newJWT(t *testing.T, cfg mcpauth.JWTConfig, clock *testClock) mcpauth.Verifier {
	t.Helper()
	v, err := mcpauth.JWT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mcpauth.SetJWTClock(v, clock.Now)
	return v
}

// TestJWTRejections checks every rejection of the JWT verifier, and the
// tokens it accepts and how it maps them (invariants 171 and 172).
func TestJWTRejections(t *testing.T) {
	t.Parallel()
	is := newTestIssuer(t)
	now := time.Now().Truncate(time.Second)
	clock := &testClock{now: now}
	cfg := mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource}
	v := newJWT(t, cfg, clock)
	base := func(edit func(map[string]any)) map[string]any {
		c := map[string]any{
			"iss": is.srv.URL, "sub": "alice", "aud": resource, "client_id": "notes-cli", "scope": "notes:read notes:write",
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}
		if edit != nil {
			edit(c)
		}
		return c
	}
	del := func(k string) func(map[string]any) { return func(c map[string]any) { delete(c, k) } }
	set := func(k string, val any) func(map[string]any) { return func(c map[string]any) { c[k] = val } }
	rsaPub, err := x509.MarshalPKIXPublicKey(issuerKeys()["rsa"].Public())
	if err != nil {
		t.Fatal(err)
	}
	hmac, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: jose.JSONWebKey{Key: rsaPub, KeyID: "rsa"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	confused, err := jwt.Signed(hmac).Claims(base(nil)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	signed := sign(t, "rsa", jose.RS256, "at+jwt", base(nil))
	parts := strings.Split(signed, ".")
	ecSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: issuerKeys()["ec"], KeyID: "rsa"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ecUnderRSA, err := jwt.Signed(ecSigner).Claims(base(nil)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: issuerKeys()["other"], KeyID: "rsa"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherUnderRSA, err := jwt.Signed(otherSigner).Claims(base(nil)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	critHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"rsa","crit":["exp"],"exp":1}`))

	for name, raw := range map[string]string{
		"alg none":                       rawJWT(t, map[string]any{"alg": "none", "kid": "rsa"}, base(nil), ""),
		"HMAC with the public key":       confused,
		"an algorithm off the allowlist": sign(t, "rsa", jose.RS384, "at+jwt", base(nil)),
		"an EC alg with an RSA kid":      ecUnderRSA,
		"a key that declares PS256":      sign(t, "rsa-ps", jose.RS256, "", base(nil)),
		"a key under 2,048 bits":         sign(t, "weak", jose.RS256, "", base(nil)),
		"a key not in the set":           sign(t, "other", jose.RS256, "", base(nil)),
		"another key under a known kid":  otherUnderRSA,
		"a crit header":                  critHeader + "." + parts[1] + "." + parts[2],
		"a kid over 256 bytes":           rawJWT(t, map[string]any{"alg": "RS256", "kid": strings.Repeat("k", 257)}, base(nil), parts[2]),
		"over 16 KiB":                    sign(t, "rsa", jose.RS256, "", base(set("pad", strings.Repeat("x", 17<<10)))),
		"another issuer":                 sign(t, "rsa", jose.RS256, "", base(set("iss", is.srv.URL+"/"))),
		"no sub":                         sign(t, "rsa", jose.RS256, "", base(del("sub"))),
		"no exp":                         sign(t, "rsa", jose.RS256, "", base(del("exp"))),
		"expired past the skew":          sign(t, "rsa", jose.RS256, "", base(set("exp", now.Add(-time.Minute).Unix()))),
		"nbf in the future":              sign(t, "rsa", jose.RS256, "", base(set("nbf", now.Add(time.Minute).Unix()))),
		"iat in the future":              sign(t, "rsa", jose.RS256, "", base(set("iat", now.Add(time.Minute).Unix()))),
		"no aud":                         sign(t, "rsa", jose.RS256, "", base(del("aud"))),
		"another aud":                    sign(t, "rsa", jose.RS256, "", base(set("aud", "https://other.example.com/mcp"))),
		"aud array without ours":         sign(t, "rsa", jose.RS256, "", base(set("aud", []string{"https://api.example.com", "notes"}))),
		"aud as a prefix":                sign(t, "rsa", jose.RS256, "", base(set("aud", resource+"/admin"))),
		"typ dpop+jwt":                   sign(t, "rsa", jose.RS256, "dpop+jwt", base(nil)),
		"an ID token with nonce":         sign(t, "rsa", jose.RS256, "JWT", base(set("nonce", "n-1"))),
		"an ID token with at_hash":       sign(t, "rsa", jose.RS256, "", base(set("at_hash", "x"))),
		"an ID token with c_hash":        sign(t, "rsa", jose.RS256, "", base(set("c_hash", "x"))),
		"scope as a number":              sign(t, "rsa", jose.RS256, "", base(set("scope", 7))),
		"not a JWT":                      "tso_not-a-jwt",
		"a JWS in JSON serialization":    `{"payload":"` + parts[1] + `","signatures":[]}`,
	} {
		if _, verr := v.Verify(t.Context(), raw); !errors.Is(verr, mcpauth.ErrInvalidToken) {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, verr)
		}
	}

	// RequireTyp refuses a token without at+jwt; MaxAge refuses an old
	// token and one without iat.
	strict := newJWT(t, mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource, RequireTyp: true, MaxAge: time.Hour}, clock)
	for name, raw := range map[string]string{
		"typ JWT":            sign(t, "rsa", jose.RS256, "JWT", base(nil)),
		"no typ":             sign(t, "rsa", jose.RS256, "", base(nil)),
		"older than MaxAge":  sign(t, "rsa", jose.RS256, "at+jwt", base(set("iat", now.Add(-2*time.Hour).Unix()))),
		"no iat with MaxAge": sign(t, "rsa", jose.RS256, "at+jwt", base(del("iat"))),
	} {
		if _, verr := strict.Verify(t.Context(), raw); !errors.Is(verr, mcpauth.ErrInvalidToken) {
			t.Errorf("strict, %s: err = %v, want ErrInvalidToken", name, verr)
		}
	}
	tok, err := strict.Verify(t.Context(), sign(t, "rsa", jose.RS256, "application/at+jwt",
		base(set("iat", now.Add(-50*time.Minute).Unix()))))
	if err != nil || !tok.ExpiresAt.Equal(now.Add(10*time.Minute)) {
		t.Errorf("strict, MaxAge caps ExpiresAt: %v, %v; want %v", tok.ExpiresAt, err, now.Add(10*time.Minute))
	}

	// Accepted tokens, with every algorithm and claim shape.
	for name, tc := range map[string]struct {
		raw            string
		client, scopes string
	}{
		"RS256, aud string, scope":      {sign(t, "rsa", jose.RS256, "at+jwt", base(nil)), "notes-cli", "notes:read notes:write"},
		"PS256 with a key that says so": {sign(t, "rsa-ps", jose.PS256, "", base(nil)), "notes-cli", "notes:read notes:write"},
		"ES256, aud array, canonical":   {sign(t, "ec", jose.ES256, "JWT", base(set("aud", []string{"x", "https://NOTES.example.com/mcp/"}))), "notes-cli", "notes:read notes:write"},
		"EdDSA, scp array, azp": {sign(t, "ed", jose.EdDSA, "", base(func(c map[string]any) {
			delete(c, "scope")
			delete(c, "client_id")
			c["scp"] = []string{"notes:read"}
			c["azp"] = "web"
		})), "web", "notes:read"},
		"scp as a string":              {sign(t, "rsa", jose.RS256, "", base(func(c map[string]any) { delete(c, "scope"); c["scp"] = "a b" })), "notes-cli", "a b"},
		"no kid, the only fitting key": {sign(t, "", jose.RS256, "", base(nil)), "notes-cli", "notes:read notes:write"},
		"expired within the skew":      {sign(t, "rsa", jose.RS256, "", base(set("exp", now.Add(-10*time.Second).Unix()))), "notes-cli", "notes:read notes:write"},
	} {
		tok, verr := v.Verify(t.Context(), tc.raw)
		if verr != nil {
			t.Errorf("%s: %v", name, verr)
			continue
		}
		if tok.User != "alice" || tok.Client != tc.client || strings.Join(tok.Scopes, " ") != tc.scopes ||
			tok.Resource != resource || tok.Session != "" || tok.Grant != "" {
			t.Errorf("%s: token = %+v", name, tok)
		}
	}
}

// TestJWTRefetchIsBounded checks that tokens with unknown key IDs refetch
// the keys at most once per MinRefetch, and that a rotated key is found
// after it (invariant 171).
func TestJWTRefetchIsBounded(t *testing.T) {
	t.Parallel()
	is := newTestIssuer(t)
	now := time.Now().Truncate(time.Second)
	clock := &testClock{now: now}
	v := newJWT(t, mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource}, clock)
	claims := map[string]any{"iss": is.srv.URL, "sub": "alice", "aud": resource, "exp": now.Add(time.Hour).Unix()}
	if _, err := v.Verify(t.Context(), sign(t, "rsa", jose.RS256, "", claims)); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		raw := rawJWT(t, map[string]any{"alg": "RS256", "kid": "made-up-" + string(rune('a'+i%26))}, claims, "c2ln")
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, mcpauth.ErrInvalidToken) {
			t.Fatalf("an unknown kid: err = %v", err)
		}
	}
	if n := is.fetches.Load(); n != 1 {
		t.Fatalf("50 unknown kids within MinRefetch fetched the keys %d times, want 1", n)
	}
	// The issuer rotates in a key: within MinRefetch it is unknown, after
	// it one fetch finds it.
	is.set(func(is *testIssuer) { is.kids = append(is.kids, "rsa2") })
	rotated := sign(t, "rsa2", jose.RS256, "", claims)
	if _, err := v.Verify(t.Context(), rotated); !errors.Is(err, mcpauth.ErrInvalidToken) {
		t.Fatalf("a new kid within MinRefetch: err = %v", err)
	}
	clock.Advance(mcpauth.DefaultJWTMinRefetch + time.Second)
	for range 10 {
		if _, err := v.Verify(t.Context(), rotated); err != nil {
			t.Fatalf("a new kid after MinRefetch: %v", err)
		}
	}
	if n := is.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}
}

// TestJWTOutageIsUnavailable checks that a key outage is ErrUnavailable,
// never ErrInvalidToken, and that retries wait MinRefetch (invariant
// 173).
func TestJWTOutageIsUnavailable(t *testing.T) {
	t.Parallel()
	is := newTestIssuer(t)
	now := time.Now().Truncate(time.Second)
	clock := &testClock{now: now}
	v := newJWT(t, mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource}, clock)
	claims := map[string]any{"iss": is.srv.URL, "sub": "alice", "aud": resource, "exp": now.Add(48 * time.Hour).Unix()}
	raw := sign(t, "rsa", jose.RS256, "", claims)
	is.set(func(is *testIssuer) { is.down = true })
	for range 5 {
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, mcpauth.ErrUnavailable) {
			t.Fatalf("during an outage: err = %v, want ErrUnavailable", err)
		}
	}
	if n := is.fetches.Load(); n != 1 {
		t.Fatalf("5 requests during an outage fetched %d times, want 1", n)
	}
	is.set(func(is *testIssuer) { is.down = false })
	clock.Advance(mcpauth.DefaultJWTMinRefetch)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("after the outage: %v", err)
	}
	// Expired keys aren't served after a failed refresh.
	is.set(func(is *testIssuer) { is.down = true })
	clock.Advance(2 * time.Hour)
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, mcpauth.ErrUnavailable) {
		t.Fatalf("expired keys during an outage: err = %v, want ErrUnavailable", err)
	}
	// The Protector answers 503.
	p, err := mcpauth.New(mcpauth.Options{Resource: resource, AuthorizationServers: []string{is.srv.URL}, Verifier: v, AllowUnlistedTools: true})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, resource, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	p.Handler(mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1"}, nil), nil).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the Protector during an outage: %d, want 503", w.Code)
	}
}

// TestJWTKeysAreFetchedSafely checks where keys come from: only an https
// URL, or a loopback one for a loopback issuer; discovery requires the
// metadata's issuer to match and its jwks_uri to follow the same rules;
// no redirects; within 64 KiB; and the RFC 8414 path-inserted URI first
// (invariant 173).
func TestJWTKeysAreFetchedSafely(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	claims := func(iss string) map[string]any {
		return map[string]any{"iss": iss, "sub": "alice", "aud": resource, "exp": now.Add(time.Hour).Unix()}
	}
	for name, meta := range map[string]func(string) string{
		"another issuer in the metadata": func(string) string { return `{"issuer":"https://evil.example","jwks_uri":"https://evil.example/keys"}` },
		"jwks_uri to the metadata service": func(iss string) string {
			return `{"issuer":"` + iss + `","jwks_uri":"http://169.254.169.254/latest/meta-data"}`
		},
		"jwks_uri to a private address": func(iss string) string { return `{"issuer":"` + iss + `","jwks_uri":"https://10.0.0.1/keys"}` },
		"jwks_uri with user info": func(iss string) string {
			return `{"issuer":"` + iss + `","jwks_uri":"` + strings.Replace(iss, "://", "://u:p@", 1) + `/keys"}`
		},
		"jwks_uri that redirects": func(iss string) string { return `{"issuer":"` + iss + `","jwks_uri":"` + iss + `/redirect"}` },
		"jwks_uri over 64 KiB":    func(iss string) string { return `{"issuer":"` + iss + `","jwks_uri":"` + iss + `/huge"}` },
	} {
		is := newTestIssuer(t)
		is.set(func(is *testIssuer) { is.meta = meta })
		mux := http.NewServeMux()
		mux.Handle("/", is.srv.Config.Handler)
		mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/keys", http.StatusFound) })
		mux.HandleFunc("/huge", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[],"pad":"` + strings.Repeat("x", 65<<10) + `"}`)) //nolint:errcheck // a test server
		})
		is.srv.Config.Handler = mux
		v := newJWT(t, mcpauth.JWTConfig{Issuer: is.srv.URL, Audience: resource}, &testClock{now: now})
		if _, err := v.Verify(t.Context(), sign(t, "rsa", jose.RS256, "", claims(is.srv.URL))); !errors.Is(err, mcpauth.ErrUnavailable) {
			t.Errorf("%s: err = %v, want ErrUnavailable", name, err)
		}
	}

	// An issuer with a path is discovered at the RFC 8414 URI first.
	var hits []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		iss := "http://" + r.Host + "/tenant"
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/tenant":
			_, _ = w.Write([]byte(`{"issuer":"` + iss + `","jwks_uri":"http://` + r.Host + `/k"}`)) //nolint:errcheck // a test server
		case "/k":
			_ = json.NewEncoder(w).Encode(publicSet([]string{"rsa"})) //nolint:errcheck // a test server
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	v := newJWT(t, mcpauth.JWTConfig{Issuer: srv.URL + "/tenant", Audience: resource}, &testClock{now: now})
	if _, err := v.Verify(t.Context(), sign(t, "rsa", jose.RS256, "", claims(srv.URL+"/tenant"))); err != nil {
		t.Fatalf("RFC 8414 discovery: %v", err)
	}
	if strings.Join(hits, " ") != "/.well-known/oauth-authorization-server/tenant /k" {
		t.Fatalf("fetched %v", hits)
	}
}

// TestJWTRefusesBadConfig checks that the configuration allows only
// asymmetric algorithms and safe URLs (invariant 171).
func TestJWTRefusesBadConfig(t *testing.T) {
	t.Parallel()
	ok := mcpauth.JWTConfig{Issuer: "https://auth.example.com/", Audience: resource}
	if _, err := mcpauth.JWT(ok); err != nil {
		t.Fatalf("a good config: %v", err)
	}
	for name, edit := range map[string]func(*mcpauth.JWTConfig){
		"no issuer":                         func(c *mcpauth.JWTConfig) { c.Issuer = "" },
		"an http issuer":                    func(c *mcpauth.JWTConfig) { c.Issuer = "http://auth.example.com" },
		"an issuer with a query":            func(c *mcpauth.JWTConfig) { c.Issuer = "https://auth.example.com/?x=1" },
		"no audience":                       func(c *mcpauth.JWTConfig) { c.Audience = "" },
		"HS256":                             func(c *mcpauth.JWTConfig) { c.Algorithms = []string{"RS256", "HS256"} },
		"none":                              func(c *mcpauth.JWTConfig) { c.Algorithms = []string{"none"} },
		"an empty allowlist":                func(c *mcpauth.JWTConfig) { c.Algorithms = []string{} },
		"an http JWKS URL":                  func(c *mcpauth.JWTConfig) { c.JWKSURL = "http://169.254.169.254/keys" },
		"a loopback JWKS URL, https issuer": func(c *mcpauth.JWTConfig) { c.JWKSURL = "http://127.0.0.1:8080/keys" },
		"a skew over 5 minutes":             func(c *mcpauth.JWTConfig) { c.Skew = 10 * time.Minute },
		"MinRefetch under 10 seconds":       func(c *mcpauth.JWTConfig) { c.MinRefetch = time.Second },
		"a negative MaxAge":                 func(c *mcpauth.JWTConfig) { c.MaxAge = -time.Second },
	} {
		cfg := ok
		edit(&cfg)
		if _, err := mcpauth.JWT(cfg); err == nil {
			t.Errorf("%s: JWT accepted it", name)
		}
	}
}
