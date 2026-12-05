// Package dpop checks DPoP proofs (RFC 9449), which prove that the caller
// holds the private key an agent session is bound to.
//
// An agent keeps a private key and gives the service its public key's
// thumbprint, which the service stores on the agent's sessions: see
// [auth.DelegateSpec]. With each request, the agent sends its token as
// "Authorization: DPoP <token>" and a fresh proof, a JWT signed by its
// key, in the DPoP header. [Verifier] checks the proof, and the service
// accepts the token only when the proof's key is the bound key. A stolen
// token is useless without the key.
//
// A [Verifier] accepts a proof only when all of these hold:
//
//   - The JWT is in compact form and its typ header is "dpop+jwt".
//   - Its alg is ES256 or EdDSA (Ed25519), and its jwk header is a public
//     key of that algorithm. Private and symmetric keys are rejected.
//   - The signature verifies with that key.
//   - htm is the request method, and htu is the request URL without its
//     query and fragment, compared after RFC 3986 normalization of the
//     scheme, host, and default port.
//   - iat is within 60 seconds of the server's time, or the skew set with
//     [WithSkew].
//   - ath is the hash of the access token that came with the proof.
//   - jti wasn't used with the same key within the window. The service
//     records it only after the token authenticates, in a [ReplayCache].
//
// Server-provided nonces (RFC 9449, section 8) aren't supported, so the
// time window and the replay cache are what limit a proof's reuse.
//
// Use package authhttp to check proofs on requests, and [Sign] to create
// them in a client.
package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	auth "tensile.tools/auth"
)

// Header is the request header that carries a proof.
const Header = "DPoP"

// Scheme is the Authorization scheme for tokens bound to a key.
const Scheme = "DPoP"

// Algorithms lists the signature algorithms a proof may use, in the form
// of the WWW-Authenticate algs parameter.
const Algorithms = "ES256 EdDSA"

// DefaultSkew is how far a proof's iat may be from the server's time.
const DefaultSkew = 60 * time.Second

// Limits on proofs.
const (
	maxProofLen = 8 << 10
	maxIDLen    = 256
	minSkew     = time.Second
	maxSkew     = 5 * time.Minute
	proofType   = "dpop+jwt"
)

var algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA}

// Reasons a proof is rejected, for logs only. Every one of them fails the
// request like any other rejected token.
const (
	ReasonMalformed auth.Reason = "proof_malformed"
	ReasonType      auth.Reason = "proof_type"
	ReasonAlgorithm auth.Reason = "proof_algorithm"
	ReasonKey       auth.Reason = "proof_key"
	ReasonSignature auth.Reason = "proof_signature"
	ReasonMethod    auth.Reason = "proof_method"
	ReasonURL       auth.Reason = "proof_url"
	ReasonTime      auth.Reason = "proof_time"
	ReasonTokenHash auth.Reason = "proof_token_hash"
)

// ErrInvalidProof matches every error that [Verifier.Verify] returns.
var ErrInvalidProof = errors.New("dpop: invalid proof")

type proofError struct {
	reason auth.Reason
	detail string
}

func (e *proofError) Error() string { return "dpop: invalid proof: " + e.detail }

func (*proofError) Is(target error) bool { return target == ErrInvalidProof }

func invalid(r auth.Reason, detail string) error { return &proofError{reason: r, detail: detail} }

// ReasonOf returns why a proof was rejected, or [auth.ReasonNone] when err
// isn't from [Verifier.Verify].
func ReasonOf(err error) auth.Reason {
	var e *proofError
	if errors.As(err, &e) {
		return e.reason
	}
	return auth.ReasonNone
}

// Verifier checks DPoP proofs. It is safe for concurrent use.
type Verifier struct {
	skew    time.Duration
	replays ReplayCache
	now     func() time.Time
	origin  *url.URL
}

// Option configures a [Verifier].
type Option func(*config)

type config struct {
	skew    time.Duration
	replays ReplayCache
	now     func() time.Time
	origin  string
}

// WithSkew sets how far a proof's iat may be from the server's time, from
// 1 second to 5 minutes. The default is 60 seconds. A wider window lets a
// captured proof be replayed for longer where the replay cache doesn't
// reach, such as on another server with in-memory caches.
func WithSkew(d time.Duration) Option { return func(c *config) { c.skew = d } }

// WithReplays sets where proof IDs are recorded. The default is a
// [Memory] cache, which each server keeps on its own. With several
// servers, use a shared cache, such as pgstore.ProofReplays.
func WithReplays(r ReplayCache) Option { return func(c *config) { c.replays = r } }

// WithClock sets the time source, for tests. The default is time.Now.
func WithClock(now func() time.Time) Option { return func(c *config) { c.now = now } }

// WithOrigin sets the scheme and host that clients send requests to, for
// example "https://api.example.com". It's required: the request's Host
// header is chosen by the client, so a proof checked against it could be
// one made for another host that accepts the same token.
func WithOrigin(origin string) Option { return func(c *config) { c.origin = origin } }

// New returns a Verifier.
func New(opts ...Option) (*Verifier, error) {
	c := config{skew: DefaultSkew, now: time.Now}
	for _, opt := range opts {
		opt(&c)
	}
	if c.skew < minSkew || c.skew > maxSkew {
		return nil, fmt.Errorf("dpop: skew must be %v to %v", minSkew, maxSkew)
	}
	if c.now == nil {
		return nil, errors.New("dpop: nil clock")
	}
	if c.replays == nil {
		c.replays = NewMemory(WithMemoryClock(c.now))
	}
	if c.origin == "" {
		return nil, errors.New("dpop: WithOrigin is required")
	}
	u, err := parseOrigin(c.origin)
	if err != nil {
		return nil, err
	}
	return &Verifier{skew: c.skew, replays: c.replays, now: c.now, origin: u}, nil
}

// parseOrigin parses an origin for WithOrigin.
func parseOrigin(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("dpop: origin %q must be a scheme and a host", origin)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// Proof is a proof that passed [Verifier.Verify].
type Proof struct {
	// Thumbprint is the RFC 7638 SHA-256 thumbprint of the proof's key,
	// base64url without padding.
	Thumbprint string
	// ID is the proof's jti.
	ID string
	// IssuedAt is the proof's iat.
	IssuedAt time.Time
	// TokenHash is the proof's ath, or empty.
	TokenHash string
}

// header is the part of a proof's protected header that Verify checks
// before go-jose parses it.
type header struct {
	Alg  string          `json:"alg"`
	Typ  string          `json:"typ"`
	JWK  json.RawMessage `json:"jwk"`
	Crit []string        `json:"crit"`
}

// claims are a proof's claims.
type claims struct {
	ID        string `json:"jti"`
	Method    string `json:"htm"`
	URL       string `json:"htu"`
	IssuedAt  *int64 `json:"iat"`
	TokenHash string `json:"ath,omitempty"`
}

// Verify checks proof for a request with method to target. When
// accessToken isn't empty, the proof's ath must be its hash. Verify
// doesn't check for replays: call [Verifier.Spend] once the token is
// accepted, or use [Verifier.KeyProof], which lets the service do it.
func (v *Verifier) Verify(proof, method string, target *url.URL, accessToken string) (Proof, error) {
	key, err := checkHeader(proof)
	if err != nil {
		return Proof{}, err
	}
	jws, err := jose.ParseSignedCompact(proof, algorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return Proof{}, invalid(ReasonMalformed, "not a compact JWS")
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return Proof{}, invalid(ReasonSignature, "signature doesn't verify")
	}
	var c claims
	if json.Unmarshal(payload, &c) != nil {
		return Proof{}, invalid(ReasonMalformed, "claims aren't a JSON object")
	}
	if cerr := v.checkClaims(&c, method, target, accessToken); cerr != nil {
		return Proof{}, cerr
	}
	tp, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return Proof{}, invalid(ReasonKey, "no thumbprint")
	}
	return Proof{
		Thumbprint: base64.RawURLEncoding.EncodeToString(tp), ID: c.ID,
		IssuedAt: time.Unix(*c.IssuedAt, 0), TokenHash: c.TokenHash,
	}, nil
}

// checkHeader checks a proof's protected header and returns its key.
func checkHeader(proof string) (*jose.JSONWebKey, error) {
	if proof == "" || len(proof) > maxProofLen {
		return nil, invalid(ReasonMalformed, "empty or too long")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, invalid(ReasonMalformed, "not a compact JWS")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, invalid(ReasonMalformed, "header isn't base64url")
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, invalid(ReasonMalformed, "header isn't a JSON object")
	}
	switch {
	case !strings.EqualFold(h.Typ, proofType):
		return nil, invalid(ReasonType, "typ isn't dpop+jwt")
	case h.Alg != string(jose.ES256) && h.Alg != string(jose.EdDSA):
		return nil, invalid(ReasonAlgorithm, "alg isn't ES256 or EdDSA")
	case len(h.Crit) > 0:
		return nil, invalid(ReasonMalformed, "crit header isn't supported")
	case len(h.JWK) == 0:
		return nil, invalid(ReasonKey, "no jwk header")
	}
	var key jose.JSONWebKey
	if err := json.Unmarshal(h.JWK, &key); err != nil {
		return nil, invalid(ReasonKey, "jwk isn't a key")
	}
	if !key.Valid() || !key.IsPublic() || !keyFits(h.Alg, key.Key) {
		return nil, invalid(ReasonKey, "jwk isn't a public key for alg")
	}
	return &key, nil
}

// keyFits reports whether key is a public key for alg.
func keyFits(alg string, key any) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return alg == string(jose.ES256) && k.Curve == elliptic.P256()
	case ed25519.PublicKey:
		return alg == string(jose.EdDSA) && len(k) == ed25519.PublicKeySize
	}
	return false
}

func (v *Verifier) checkClaims(c *claims, method string, target *url.URL, accessToken string) error {
	switch {
	case c.ID == "" || len(c.ID) > maxIDLen:
		return invalid(ReasonMalformed, "jti is missing or too long")
	case c.IssuedAt == nil:
		return invalid(ReasonMalformed, "iat is missing")
	case c.Method != method:
		return invalid(ReasonMethod, "htm isn't the request method")
	}
	if err := checkURL(c.URL, target); err != nil {
		return err
	}
	now, iat := v.now(), time.Unix(*c.IssuedAt, 0)
	if iat.Before(now.Add(-v.skew)) || iat.After(now.Add(v.skew)) {
		return invalid(ReasonTime, "iat is outside the window")
	}
	if accessToken != "" && (c.TokenHash == "" || !hashEqual(c.TokenHash, auth.TokenHash(accessToken))) {
		return invalid(ReasonTokenHash, "ath doesn't match the access token")
	}
	return nil
}

func hashEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return ha == hb
}

// checkURL checks a proof's htu against the request's target.
func checkURL(htu string, target *url.URL) error {
	u, err := url.Parse(htu)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(htu, "#") {
		return invalid(ReasonURL, "htu isn't a URL without query and fragment")
	}
	got, ok := normalize(u)
	if target == nil {
		return invalid(ReasonURL, "no target URL")
	}
	want, wok := normalize(target)
	if !ok || !wok || got != want {
		return invalid(ReasonURL, "htu isn't the request URL")
	}
	return nil
}

// normalize returns u's scheme, host, and path, with the scheme and host
// lowercased and a default port removed (RFC 3986, section 6.2.2), and
// reports whether u is an absolute http or https URL.
func normalize(u *url.URL) (string, bool) {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "https" && scheme != "http") || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && (scheme != "https" || port != "443") && (scheme != "http" || port != "80") {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}

// Spend records p's ID for its key until p can no longer be accepted, and
// returns [auth.ErrProofReplayed] when it was already recorded.
func (v *Verifier) Spend(ctx context.Context, p Proof) error {
	// Verify accepts p up to and including iat plus the skew, and a cache
	// forgets an ID at its time, so keep the ID one second longer.
	until := p.IssuedAt.Add(v.skew + time.Second)
	fresh, err := v.replays.Spend(ctx, ReplayKey(p.Thumbprint, p.ID), until)
	switch {
	case err != nil:
		return fmt.Errorf("dpop: recording proof: %w", err)
	case !fresh:
		return auth.ErrProofReplayed
	}
	return nil
}

// ReplayKey returns the key under which a proof ID is recorded: the
// SHA-256 hash of the key thumbprint and the ID, so IDs of different keys
// never collide.
func ReplayKey(thumbprint, id string) [32]byte {
	return sha256.Sum256([]byte(thumbprint + "\x00" + id))
}

// KeyProof checks the DPoP header values of a request with method to
// target, which must hold exactly one proof, and returns the
// [auth.KeyProof] to pass with [auth.WithKeyProof]. A proof that fails
// becomes a KeyProof whose Failure says why, so the service rejects the
// token and records the reason.
func (v *Verifier) KeyProof(values []string, method string, target *url.URL, accessToken string) auth.KeyProof {
	if len(values) != 1 {
		return auth.KeyProof{Failure: ReasonMalformed}
	}
	p, err := v.Verify(values[0], method, target, accessToken)
	if err != nil {
		return auth.KeyProof{Failure: ReasonOf(err)}
	}
	return auth.KeyProof{
		Thumbprint: p.Thumbprint, TokenHash: p.TokenHash,
		Spend: func(ctx context.Context) error { return v.Spend(ctx, p) },
	}
}

// Request returns the [auth.KeyProof] for the proofs in r's DPoP header,
// checked against r's method and [Verifier.Target].
func (v *Verifier) Request(r *http.Request, accessToken string) auth.KeyProof {
	return v.KeyProof(r.Header.Values(Header), r.Method, v.Target(r), accessToken)
}

// Target returns the URL r was sent to, without its query: the origin set
// with [WithOrigin] followed by r's path. It never reads r's Host header.
func (v *Verifier) Target(r *http.Request) *url.URL {
	return &url.URL{Scheme: v.origin.Scheme, Host: v.origin.Host, Path: r.URL.Path, RawPath: r.URL.RawPath}
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint, base64url without
// padding, of an ECDSA P-256 or Ed25519 public key, for
// [auth.DelegateSpec].
func Thumbprint(pub crypto.PublicKey) (string, error) {
	alg := string(jose.EdDSA)
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		alg = string(jose.ES256)
	}
	if !keyFits(alg, pub) {
		return "", errors.New("dpop: key must be an ECDSA P-256 or Ed25519 public key")
	}
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("dpop: thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// ThumbprintJWK returns the thumbprint of a public key in JWK form (RFC
// 7517), for example one an agent sends when it signs up. It rejects
// private, symmetric, and unsupported keys.
func ThumbprintJWK(jwk []byte) (string, error) {
	var key jose.JSONWebKey
	if err := json.Unmarshal(jwk, &key); err != nil {
		return "", fmt.Errorf("dpop: parsing JWK: %w", err)
	}
	if !key.Valid() || !key.IsPublic() {
		return "", errors.New("dpop: JWK must be a public key")
	}
	return Thumbprint(key.Key)
}

// Sign returns a proof for a request with method to target, signed with
// key, an *ecdsa.PrivateKey on P-256 or an ed25519.PrivateKey. Pass the
// access token the request carries, or an empty string for none. Sign
// drops target's query and fragment. Clients should send a new proof with
// every request.
func Sign(key crypto.Signer, method, target, accessToken string, now time.Time) (string, error) {
	alg := jose.EdDSA
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		alg = jose.ES256
	}
	if !keyFits(string(alg), key.Public()) {
		return "", errors.New("dpop: key must be an ECDSA P-256 or Ed25519 private key")
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("dpop: parsing target: %w", err)
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("dpop: reading randomness: %w", err)
	}
	c := claims{ID: base64.RawURLEncoding.EncodeToString(id[:]), Method: method, URL: u.String()}
	iat := now.Unix()
	c.IssuedAt = &iat
	if accessToken != "" {
		c.TokenHash = auth.TokenHash(accessToken)
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("dpop: encoding claims: %w", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(proofType))
	if err != nil {
		return "", fmt.Errorf("dpop: creating signer: %w", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("dpop: signing: %w", err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("dpop: encoding proof: %w", err)
	}
	return out, nil
}
