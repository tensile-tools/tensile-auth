package mcpauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	tauth "tensile.tools/auth"
	"tensile.tools/auth/internal/resourceuri"
	"tensile.tools/auth/internal/safefetch"
)

// JWTConfig configures a verifier for JWT access tokens that another
// authorization server issues, such as Auth0, Okta, Keycloak, or Clerk.
//
// A JWT can't be revoked before it expires: the verifier checks it
// without asking the issuer, so revoking a grant at the issuer stops new
// tokens, not the ones it already issued. Keep access tokens short at
// the issuer, set MaxAge to cap how long any token works here, or use
// [Introspection] when revocation must take effect at once.
type JWTConfig struct {
	// Issuer is the authorization server's issuer URL, exactly as the
	// tokens' iss claim holds it, for example
	// "https://example.us.auth0.com/": https, or http on a loopback host
	// for tests and local development. Required.
	Issuer string
	// Audience is the MCP server's resource URI, which every token's aud
	// claim must include. Required. Give the Protector's
	// Options.Resource, and configure the issuer to put it in aud.
	Audience string
	// JWKSURL is the URL of the issuer's JSON Web Key Set. Empty means
	// discovery: the jwks_uri of the issuer's RFC 8414 metadata, or else
	// of its OpenID Connect metadata, whose issuer must equal Issuer.
	JWKSURL string
	// Algorithms is the allowlist of signature algorithms. Nil means
	// RS256, PS256, ES256, and EdDSA. Only asymmetric algorithms are
	// allowed: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384,
	// ES512, and EdDSA.
	Algorithms []string
	// Skew is the clock skew allowed for exp, nbf, and iat. Zero means
	// DefaultJWTSkew; at most 5 minutes. Token.ExpiresAt includes it.
	Skew time.Duration
	// RequireTyp requires the header typ "at+jwt" or "application/at+jwt"
	// (RFC 9068). Without it, a token without typ, or with typ "JWT", is
	// accepted too, because most authorization servers send those; any
	// other typ is refused either way.
	RequireTyp bool
	// MaxAge, when positive, requires iat and refuses a token more than
	// MaxAge after it, whatever its exp says. It caps how long a token
	// the issuer can't revoke works here.
	MaxAge time.Duration
	// MinRefetch is the shortest time between two fetches of the keys,
	// so a flood of tokens with unknown key IDs, or an issuer outage,
	// costs the issuer at most one request per MinRefetch. Zero means
	// DefaultJWTMinRefetch; at least 10 seconds.
	MinRefetch time.Duration
}

// Defaults and limits of the JWT verifier.
const (
	DefaultJWTSkew       = 30 * time.Second
	DefaultJWTMinRefetch = time.Minute
	maxJWTSkew           = 5 * time.Minute
	minJWTRefetch        = 10 * time.Second
	maxJWTBytes          = 16 << 10
	maxKeyIDBytes        = 256
	maxJWKSBytes         = 64 << 10
	minRSABits           = 2048
	defaultJWKSTTL       = time.Hour
	minJWKSTTL           = 5 * time.Minute
	maxJWKSTTL           = 24 * time.Hour
)

// asymmetric is every algorithm the verifier can allow.
var asymmetric = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

var defaultAlgorithms = []string{"RS256", "PS256", "ES256", "EdDSA"}

// JWT returns a Verifier for JWT access tokens from the authorization
// server at cfg.Issuer. It checks, in order: a compact JWS of at most 16
// KiB whose alg is in the allowlist, never none or HMAC; a key from the
// issuer's key set, found by kid and fitting the token's alg; the
// signature; iss, exp, nbf, iat, and MaxAge; aud; and typ. It maps sub to
// Token.User, client_id or else azp to Token.Client, and scope or else
// scp to Token.Scopes. Token.Session and Token.Grant stay empty.
//
// Keys are fetched over https from a public address on port 443, without
// a proxy or redirects, within 64 KiB and 5 seconds, and cached for their
// Cache-Control max-age between 5 minutes and 24 hours, 1 hour without
// one. A token with an unknown kid refetches them at most once per
// MinRefetch. A failed fetch is ErrUnavailable, so the request gets 503.
func JWT(cfg JWTConfig) (Verifier, error) {
	audience, loopback, err := checkJWTConfig(cfg)
	if err != nil {
		return nil, err
	}
	algs, err := allowedAlgorithms(cfg.Algorithms)
	if err != nil {
		return nil, err
	}
	if cfg.Skew == 0 {
		cfg.Skew = DefaultJWTSkew
	}
	if cfg.MinRefetch == 0 {
		cfg.MinRefetch = DefaultJWTMinRefetch
	}
	return &jwtVerifier{
		cfg: cfg, audience: audience, algs: algs, jwksURL: cfg.JWKSURL, now: time.Now,
		fetch: safefetch.New(safefetch.Options{MaxBytes: maxJWKSBytes, AllowLoopback: loopback}),
	}, nil
}

// checkJWTConfig checks cfg's URLs and limits, and returns the canonical
// audience and whether the issuer is on a loopback host, the only case
// in which keys may come from a loopback address.
func checkJWTConfig(cfg JWTConfig) (audience string, loopback bool, err error) {
	issuer, err := url.Parse(cfg.Issuer)
	switch {
	case err != nil || !httpsOrLoopback(cfg.Issuer) || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.User != nil:
		return "", false, fmt.Errorf("mcpauth: JWT issuer %q must be an https URL without query or fragment", cfg.Issuer)
	case cfg.Skew < 0 || cfg.Skew > maxJWTSkew:
		return "", false, fmt.Errorf("mcpauth: JWT skew must be between 0 and %s", maxJWTSkew)
	case cfg.MaxAge < 0:
		return "", false, errors.New("mcpauth: JWT MaxAge is negative")
	case cfg.MinRefetch != 0 && cfg.MinRefetch < minJWTRefetch:
		return "", false, fmt.Errorf("mcpauth: JWT MinRefetch must be at least %s", minJWTRefetch)
	}
	if audience, err = resourceuri.Canonical(cfg.Audience); err != nil {
		return "", false, fmt.Errorf("mcpauth: JWT audience must be the MCP server's resource URI: %q", cfg.Audience)
	}
	loopback = resourceuri.IsLoopbackHost(issuer.Hostname())
	if cfg.JWKSURL != "" && !keysURLAllowed(cfg.JWKSURL, loopback) {
		return "", false, fmt.Errorf("mcpauth: JWKS URL %q must be an https URL", cfg.JWKSURL)
	}
	return audience, loopback, nil
}

// keysURLAllowed reports whether keys may be fetched from raw: an https
// URL without user info, or a loopback URL for a loopback issuer.
func keysURLAllowed(raw string, loopbackIssuer bool) bool {
	u, err := url.Parse(raw)
	return err == nil && httpsOrLoopback(raw) && u.User == nil &&
		(loopbackIssuer || !resourceuri.IsLoopbackHost(u.Hostname()))
}

// allowedAlgorithms checks names against the asymmetric algorithms.
func allowedAlgorithms(names []string) ([]jose.SignatureAlgorithm, error) {
	if names == nil {
		names = defaultAlgorithms
	}
	if len(names) == 0 {
		return nil, errors.New("mcpauth: JWT Algorithms is empty")
	}
	out := make([]jose.SignatureAlgorithm, 0, len(names))
	for _, n := range names {
		alg := jose.SignatureAlgorithm(n)
		if !slices.Contains(asymmetric, alg) {
			return nil, fmt.Errorf("mcpauth: JWT algorithm %q isn't allowed: only asymmetric algorithms are", n)
		}
		out = append(out, alg)
	}
	return out, nil
}

type jwtVerifier struct {
	cfg      JWTConfig
	audience string
	algs     []jose.SignatureAlgorithm
	fetch    *safefetch.Client
	now      func() time.Time

	// fetching serializes fetches, so concurrent requests share one.
	fetching sync.Mutex

	mu        sync.Mutex
	jwksURL   string
	keys      []jose.JSONWebKey
	expires   time.Time // when keys must be fetched again
	attempted time.Time // the last fetch, successful or not
}

// claims is the part of a JWT access token the verifier reads.
type claims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Audience  json.RawMessage  `json:"aud"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
	Scope     json.RawMessage  `json:"scope"`
	Scp       json.RawMessage  `json:"scp"`
	ClientID  string           `json:"client_id"`
	AZP       string           `json:"azp"`
	// Nonce, AtHash, and CHash belong only to ID tokens.
	Nonce  json.RawMessage `json:"nonce"`
	AtHash json.RawMessage `json:"at_hash"`
	CHash  json.RawMessage `json:"c_hash"`
}

func (v *jwtVerifier) Verify(ctx context.Context, raw string) (Token, error) {
	if len(raw) > maxJWTBytes {
		return Token{}, ErrInvalidToken
	}
	typ, ok := protectedHeader(raw)
	if !ok || !v.typAllowed(typ) {
		return Token{}, ErrInvalidToken
	}
	// ParseSigned refuses every algorithm outside the allowlist, so none
	// and HMAC never reach a key, and refuses JWE and JSON serialization.
	tok, err := jwt.ParseSigned(raw, v.algs)
	if err != nil || len(tok.Headers) != 1 {
		return Token{}, ErrInvalidToken
	}
	h := tok.Headers[0]
	if len(h.KeyID) > maxKeyIDBytes {
		return Token{}, ErrInvalidToken
	}
	key, err := v.key(ctx, h.KeyID, jose.SignatureAlgorithm(h.Algorithm))
	if err != nil {
		return Token{}, err
	}
	var c claims
	if err := tok.Claims(key, &c); err != nil {
		return Token{}, ErrInvalidToken
	}
	return v.check(&c)
}

// protectedHeader decodes the JWS header itself, to refuse crit and read
// typ, which go-jose doesn't check.
func protectedHeader(raw string) (typ string, ok bool) {
	head, _, found := strings.Cut(raw, ".")
	if !found {
		return "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return "", false
	}
	var h map[string]json.RawMessage
	if json.Unmarshal(b, &h) != nil {
		return "", false
	}
	if _, crit := h["crit"]; crit {
		return "", false
	}
	if t, present := h["typ"]; present {
		if json.Unmarshal(t, &typ) != nil || typ == "" {
			return "", false
		}
	}
	return typ, true
}

// typAllowed applies RequireTyp.
func (v *jwtVerifier) typAllowed(typ string) bool {
	switch strings.ToLower(typ) {
	case "at+jwt", "application/at+jwt":
		return true
	case "", "jwt":
		return !v.cfg.RequireTyp
	}
	return false
}

// check validates the claims and builds the Token.
func (v *jwtVerifier) check(c *claims) (Token, error) {
	skew := v.cfg.Skew
	switch {
	case c.Issuer != v.cfg.Issuer, c.Subject == "", c.Expiry == nil:
		return Token{}, ErrInvalidToken
	case c.Nonce != nil || c.AtHash != nil || c.CHash != nil:
		// An ID token from the same issuer is signed by the same keys,
		// and typ often can't tell it apart: refuse its claims.
		return Token{}, ErrInvalidToken
	case !v.timely(c), !v.audienceMatches(c.Audience):
		return Token{}, ErrInvalidToken
	}
	scopeRaw := c.Scope
	if scopeRaw == nil {
		scopeRaw = c.Scp
	}
	scopes, ok := scopeClaim(scopeRaw)
	if !ok {
		return Token{}, ErrInvalidToken
	}
	expires := c.Expiry.Time().Add(skew)
	if v.cfg.MaxAge > 0 {
		expires = minTime(expires, c.IssuedAt.Time().Add(v.cfg.MaxAge))
	}
	client := c.ClientID
	if client == "" {
		client = c.AZP
	}
	return Token{
		User: tauth.UserID(c.Subject), Client: client, Resource: v.audience, Scopes: scopes, ExpiresAt: expires,
	}, nil
}

// timely checks exp, nbf, iat, and MaxAge against the clock, with the
// skew. The caller checked that exp is present.
func (v *jwtVerifier) timely(c *claims) bool {
	now, skew := v.now(), v.cfg.Skew
	switch {
	case now.After(c.Expiry.Time().Add(skew)):
		return false
	case c.NotBefore != nil && now.Add(skew).Before(c.NotBefore.Time()):
		return false
	case c.IssuedAt != nil && now.Add(skew).Before(c.IssuedAt.Time()):
		return false
	case v.cfg.MaxAge > 0 && (c.IssuedAt == nil || now.Sub(c.IssuedAt.Time()) > v.cfg.MaxAge):
		return false
	}
	return true
}

// audienceMatches reports whether aud, a string or an array of strings,
// includes the configured audience in its canonical form.
func (v *jwtVerifier) audienceMatches(raw json.RawMessage) bool {
	var list []string
	var one string
	switch {
	case json.Unmarshal(raw, &one) == nil:
		list = []string{one}
	case json.Unmarshal(raw, &list) == nil:
	default:
		return false
	}
	for _, a := range list {
		if c, err := resourceuri.Canonical(a); err == nil && c == v.audience {
			return true
		}
	}
	return false
}

// scopeClaim reads scope or scp: absent, a space-separated string, or an
// array of strings.
func scopeClaim(raw json.RawMessage) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.Fields(s), true
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		out := make([]string, 0, len(list))
		for _, e := range list {
			out = append(out, strings.Fields(e)...)
		}
		return out, true
	}
	return nil, false
}

// key returns the key for a token's kid and alg. An unknown kid refetches
// the keys, at most once per MinRefetch.
func (v *jwtVerifier) key(ctx context.Context, kid string, alg jose.SignatureAlgorithm) (any, error) {
	keys, err := v.current(ctx)
	if err != nil {
		return nil, err
	}
	if k, found := pick(keys, kid, alg); found {
		return k, nil
	}
	if kid == "" || slices.ContainsFunc(keys, func(k jose.JSONWebKey) bool { return k.KeyID == kid }) {
		// No kid, or a known kid whose key doesn't fit the algorithm: a
		// refetch can't help.
		return nil, ErrInvalidToken
	}
	if keys, err = v.refetch(ctx); err != nil {
		return nil, err
	}
	if k, found := pick(keys, kid, alg); found {
		return k, nil
	}
	return nil, ErrInvalidToken
}

// pick returns the key with kid that fits alg. Without a kid, it returns
// the only key that fits alg, and nothing when several do.
func pick(keys []jose.JSONWebKey, kid string, alg jose.SignatureAlgorithm) (any, bool) {
	var found []any
	for i := range keys {
		k := &keys[i]
		if (kid == "" || k.KeyID == kid) && fits(k, alg) {
			found = append(found, k.Key)
		}
	}
	if len(found) == 1 || (kid != "" && len(found) > 0) {
		return found[0], true
	}
	return nil, false
}

// fits reports whether k may verify a signature with alg: its own alg, if
// it states one, is alg, and its type and size suit alg.
func fits(k *jose.JSONWebKey, alg jose.SignatureAlgorithm) bool {
	if k.Algorithm != "" && k.Algorithm != string(alg) {
		return false
	}
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(string(alg), "RS") || strings.HasPrefix(string(alg), "PS")
	case *ecdsa.PublicKey:
		return (alg == jose.ES256 && pub.Curve == elliptic.P256()) || (alg == jose.ES384 && pub.Curve == elliptic.P384()) ||
			(alg == jose.ES512 && pub.Curve == elliptic.P521())
	case ed25519.PublicKey:
		return alg == jose.EdDSA
	}
	return false
}

// current returns the cached keys, fetching them when they've expired.
func (v *jwtVerifier) current(ctx context.Context) ([]jose.JSONWebKey, error) {
	v.mu.Lock()
	keys, fresh := v.keys, v.keys != nil && v.now().Before(v.expires)
	v.mu.Unlock()
	if fresh {
		return keys, nil
	}
	v.fetching.Lock()
	defer v.fetching.Unlock()
	v.mu.Lock()
	keys, fresh = v.keys, v.keys != nil && v.now().Before(v.expires)
	waited := !v.attempted.IsZero() && v.now().Sub(v.attempted) < v.cfg.MinRefetch
	v.mu.Unlock()
	switch {
	case fresh:
		return keys, nil
	case waited:
		// The last fetch failed, or another request just made one that
		// left nothing fresh: don't ask the issuer again yet.
		return nil, fmt.Errorf("%w: the issuer's keys are unavailable", ErrUnavailable)
	}
	return v.load(ctx)
}

// refetch fetches the keys again for an unknown kid, unless the last
// fetch was within MinRefetch; then it returns the keys it has.
func (v *jwtVerifier) refetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	v.fetching.Lock()
	defer v.fetching.Unlock()
	v.mu.Lock()
	keys, recent := v.keys, v.now().Sub(v.attempted) < v.cfg.MinRefetch
	v.mu.Unlock()
	if recent {
		return keys, nil
	}
	return v.load(ctx)
}

// load fetches the keys, discovering where they are first if needed. The
// caller holds v.fetching. Every request shares the result, and a failed
// fetch isn't retried within MinRefetch, so the fetch doesn't end when the
// client that started it hangs up. safefetch bounds its time.
func (v *jwtVerifier) load(ctx context.Context) ([]jose.JSONWebKey, error) {
	ctx = context.WithoutCancel(ctx)
	v.mu.Lock()
	v.attempted = v.now()
	jwksURL := v.jwksURL
	v.mu.Unlock()
	if jwksURL == "" {
		found, err := v.discover(ctx)
		if err != nil {
			return nil, err
		}
		jwksURL = found
	}
	resp, err := v.fetch.GetJSON(ctx, jwksURL)
	if err != nil {
		return nil, fmt.Errorf("%w: fetching the issuer's keys: %w", ErrUnavailable, err)
	}
	keys, err := parseKeySet(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.jwksURL, v.keys, v.expires = jwksURL, keys, v.now().Add(keySetTTL(resp.Header))
	return keys, nil
}

// parseKeySet reads a JSON Web Key Set and keeps the public signing keys
// it can use: RSA of at least 2,048 bits, ECDSA, and Ed25519. A key it
// can't parse, a private or symmetric key, and a key for encryption are
// left out.
func parseKeySet(body []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("decoding the issuer's keys: %w", err)
	}
	keys := make([]jose.JSONWebKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if json.Unmarshal(raw, &k) != nil || !k.Valid() || !k.IsPublic() || (k.Use != "" && k.Use != "sig") {
			continue
		}
		switch pub := k.Key.(type) {
		case *rsa.PublicKey:
			if pub.N.BitLen() < minRSABits {
				continue
			}
		case *ecdsa.PublicKey, ed25519.PublicKey:
		default:
			continue
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// keySetTTL reads Cache-Control max-age, bounded to 5 minutes to 24
// hours, and 1 hour without it.
func keySetTTL(h http.Header) time.Duration {
	for _, d := range strings.Split(h.Get("Cache-Control"), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(d), "=")
		if !strings.EqualFold(name, "max-age") {
			continue
		}
		secs, err := strconv.Atoi(value)
		if err != nil {
			break
		}
		return min(max(time.Duration(secs)*time.Second, minJWKSTTL), maxJWKSTTL)
	}
	return defaultJWKSTTL
}

// metadata is the part of RFC 8414 or OpenID Connect metadata the
// verifier reads.
type metadata struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// discover finds the issuer's jwks_uri from its RFC 8414 metadata, at the
// path-inserted well-known URI, or else its OpenID Connect metadata. The
// document's issuer must equal the configured one, and its jwks_uri must
// follow the same fetch rules as the issuer.
func (v *jwtVerifier) discover(ctx context.Context) (string, error) {
	u, err := url.Parse(v.cfg.Issuer)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	origin := u.Scheme + "://" + u.Host
	var last error
	for _, doc := range []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + path + "/.well-known/openid-configuration",
	} {
		resp, ferr := v.fetch.GetJSON(ctx, doc)
		if errors.Is(ferr, safefetch.ErrTerminal) {
			last = ferr
			continue
		}
		if ferr != nil {
			return "", fmt.Errorf("%w: fetching the issuer's metadata: %w", ErrUnavailable, ferr)
		}
		var m metadata
		if jerr := json.Unmarshal(resp.Body, &m); jerr != nil {
			return "", fmt.Errorf("%w: decoding the issuer's metadata: %w", ErrUnavailable, jerr)
		}
		if m.Issuer != v.cfg.Issuer {
			return "", fmt.Errorf("%w: the metadata at %s names issuer %q", ErrUnavailable, doc, m.Issuer)
		}
		if !keysURLAllowed(m.JWKSURI, v.fetchesLoopback()) {
			return "", fmt.Errorf("%w: the issuer's jwks_uri %q isn't an https URL", ErrUnavailable, m.JWKSURI)
		}
		return m.JWKSURI, nil
	}
	return "", fmt.Errorf("%w: the issuer serves no metadata: %w", ErrUnavailable, last)
}

// fetchesLoopback reports whether the issuer is on a loopback host.
func (v *jwtVerifier) fetchesLoopback() bool {
	u, err := url.Parse(v.cfg.Issuer)
	return err == nil && resourceuri.IsLoopbackHost(u.Hostname())
}
