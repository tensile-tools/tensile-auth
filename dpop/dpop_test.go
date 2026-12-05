package dpop_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/dpop/replaytest"
)

var t0 = time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)

const (
	accessToken = "tsa_example"
	targetURL   = "https://api.example/v1/repos"
)

func target(t *testing.T) *url.URL {
	t.Helper()
	u, err := url.Parse(targetURL + "?page=2")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func newVerifier(t *testing.T, opts ...dpop.Option) *dpop.Verifier {
	t.Helper()
	v, err := dpop.New(append([]dpop.Option{dpop.WithOrigin("https://api.example"), dpop.WithClock(func() time.Time { return t0 })}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// jwkOf returns key, public or private, as a JWK object.
func jwkOf(t *testing.T, key any) map[string]any {
	t.Helper()
	raw, err := (&jose.JSONWebKey{Key: key}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64JSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64(raw)
}

// signES256 signs input the way JWS ES256 does: r and s, 32 bytes each.
func signES256(t *testing.T, k *ecdsa.PrivateKey) func([]byte) []byte {
	t.Helper()
	return func(input []byte) []byte {
		h := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
}

// build assembles a compact JWS by hand, so tests can make proofs that no
// well-behaved library would.
func build(t *testing.T, header, claims map[string]any, sign func([]byte) []byte) string {
	t.Helper()
	input := b64JSON(t, header) + "." + b64JSON(t, claims)
	return input + "." + b64(sign([]byte(input)))
}

// parts returns a valid header and claims for key k.
func parts(t *testing.T, k *ecdsa.PrivateKey) (header, claims map[string]any) {
	t.Helper()
	header = map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkOf(t, &k.PublicKey)}
	claims = map[string]any{
		"jti": "proof-1", "htm": "GET", "htu": targetURL, "iat": t0.Unix(), "ath": auth.TokenHash(accessToken),
	}
	return header, claims
}

func TestValidProofIsAccepted(t *testing.T) {
	t.Parallel()
	v := newVerifier(t)
	for name, key := range map[string]any{"ES256": ecKey(t), "EdDSA": edKey(t)} {
		var (
			proof string
			pub   any
			err   error
		)
		switch k := key.(type) {
		case *ecdsa.PrivateKey:
			proof, err = dpop.Sign(k, "GET", targetURL+"?q=1#frag", accessToken, t0)
			pub = &k.PublicKey
		case ed25519.PrivateKey:
			proof, err = dpop.Sign(k, "GET", targetURL, accessToken, t0)
			pub = k.Public()
		}
		if err != nil {
			t.Fatalf("%s: Sign: %v", name, err)
		}
		p, err := v.Verify(proof, "GET", target(t), accessToken)
		if err != nil {
			t.Fatalf("%s: Verify: %v (reason %q)", name, err, dpop.ReasonOf(err))
		}
		want, err := dpop.Thumbprint(pub)
		if err != nil || p.Thumbprint != want || len(want) != 43 {
			t.Fatalf("%s: Thumbprint = %q, want %q (%v)", name, p.Thumbprint, want, err)
		}
		if p.TokenHash != auth.TokenHash(accessToken) || !p.IssuedAt.Equal(t0) || p.ID == "" {
			t.Fatalf("%s: Proof = %+v", name, p)
		}
		// The service spends the proof once.
		kp := v.KeyProof([]string{proof}, "GET", target(t), accessToken)
		if kp.Failure != auth.ReasonNone || kp.Thumbprint != want || kp.Spend == nil {
			t.Fatalf("%s: KeyProof = %+v", name, kp)
		}
		if err := kp.Spend(t.Context()); err != nil {
			t.Fatalf("%s: first Spend: %v", name, err)
		}
		if err := kp.Spend(t.Context()); !errors.Is(err, auth.ErrProofReplayed) {
			t.Fatalf("%s: second Spend: %v, want ErrProofReplayed", name, err)
		}
	}
}

func TestEveryClaimMismatchIsRejected(t *testing.T) {
	t.Parallel()
	v := newVerifier(t)
	k := ecKey(t)
	other := ecKey(t)
	ed := edKey(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	hs256 := func(input []byte) []byte {
		m := hmac.New(sha256.New, secret)
		m.Write(input)
		return m.Sum(nil)
	}
	none := func([]byte) []byte { return nil }
	tests := map[string]struct {
		edit func(h, c map[string]any)
		sign func([]byte) []byte
		want auth.Reason
	}{
		"htm":                {edit: func(_, c map[string]any) { c["htm"] = "POST" }, want: dpop.ReasonMethod},
		"htm lowercase":      {edit: func(_, c map[string]any) { c["htm"] = "get" }, want: dpop.ReasonMethod},
		"htu query":          {edit: func(_, c map[string]any) { c["htu"] = targetURL + "?page=2" }, want: dpop.ReasonURL},
		"htu fragment":       {edit: func(_, c map[string]any) { c["htu"] = targetURL + "#x" }, want: dpop.ReasonURL},
		"htu trailing slash": {edit: func(_, c map[string]any) { c["htu"] = targetURL + "/" }, want: dpop.ReasonURL},
		"htu path case":      {edit: func(_, c map[string]any) { c["htu"] = "https://api.example/v1/Repos" }, want: dpop.ReasonURL},
		"htu host":           {edit: func(_, c map[string]any) { c["htu"] = "https://evil.example/v1/repos" }, want: dpop.ReasonURL},
		"htu scheme":         {edit: func(_, c map[string]any) { c["htu"] = "http://api.example/v1/repos" }, want: dpop.ReasonURL},
		"htu port":           {edit: func(_, c map[string]any) { c["htu"] = "https://api.example:8443/v1/repos" }, want: dpop.ReasonURL},
		"htu relative":       {edit: func(_, c map[string]any) { c["htu"] = "/v1/repos" }, want: dpop.ReasonURL},
		"htu missing":        {edit: func(_, c map[string]any) { delete(c, "htu") }, want: dpop.ReasonURL},
		"iat future":         {edit: func(_, c map[string]any) { c["iat"] = t0.Add(61 * time.Second).Unix() }, want: dpop.ReasonTime},
		"iat past":           {edit: func(_, c map[string]any) { c["iat"] = t0.Add(-61 * time.Second).Unix() }, want: dpop.ReasonTime},
		"iat missing":        {edit: func(_, c map[string]any) { delete(c, "iat") }, want: dpop.ReasonMalformed},
		"iat fraction":       {edit: func(_, c map[string]any) { c["iat"] = 1.5 }, want: dpop.ReasonMalformed},
		"ath missing":        {edit: func(_, c map[string]any) { delete(c, "ath") }, want: dpop.ReasonTokenHash},
		"ath wrong":          {edit: func(_, c map[string]any) { c["ath"] = auth.TokenHash("tsa_other") }, want: dpop.ReasonTokenHash},
		"jti missing":        {edit: func(_, c map[string]any) { delete(c, "jti") }, want: dpop.ReasonMalformed},
		"jti too long":       {edit: func(_, c map[string]any) { c["jti"] = strings.Repeat("j", 257) }, want: dpop.ReasonMalformed},
		"typ jwt":            {edit: func(h, _ map[string]any) { h["typ"] = "JWT" }, want: dpop.ReasonType},
		"typ missing":        {edit: func(h, _ map[string]any) { delete(h, "typ") }, want: dpop.ReasonType},
		"alg none":           {edit: func(h, _ map[string]any) { h["alg"] = "none" }, sign: none, want: dpop.ReasonAlgorithm},
		"alg HS256": {
			edit: func(h, _ map[string]any) { h["alg"] = "HS256"; h["jwk"] = jwkOf(t, secret) },
			sign: hs256, want: dpop.ReasonAlgorithm,
		},
		"alg RS256":    {edit: func(h, _ map[string]any) { h["alg"] = "RS256" }, want: dpop.ReasonAlgorithm},
		"alg ES384":    {edit: func(h, _ map[string]any) { h["alg"] = "ES384" }, want: dpop.ReasonAlgorithm},
		"private jwk":  {edit: func(h, _ map[string]any) { h["jwk"] = jwkOf(t, k) }, want: dpop.ReasonKey},
		"symmetric":    {edit: func(h, _ map[string]any) { h["jwk"] = jwkOf(t, secret) }, want: dpop.ReasonKey},
		"no jwk":       {edit: func(h, _ map[string]any) { delete(h, "jwk") }, want: dpop.ReasonKey},
		"alg mismatch": {edit: func(h, _ map[string]any) { h["jwk"] = jwkOf(t, ed.Public()) }, want: dpop.ReasonKey},
		"P-384 key": {
			edit: func(h, _ map[string]any) {
				p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				h["jwk"] = jwkOf(t, &p384.PublicKey)
			},
			want: dpop.ReasonKey,
		},
		"crit":          {edit: func(h, _ map[string]any) { h["crit"] = []string{"exp"} }, want: dpop.ReasonMalformed},
		"signature":     {sign: signES256(t, other), want: dpop.ReasonSignature},
		"empty sig":     {sign: none, want: dpop.ReasonSignature},
		"claims string": {edit: func(_, c map[string]any) { clear(c) }, want: dpop.ReasonMalformed},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, c := parts(t, k)
			if tt.edit != nil {
				tt.edit(h, c)
			}
			sign := tt.sign
			if sign == nil {
				sign = signES256(t, k)
			}
			_, err := v.Verify(build(t, h, c, sign), "GET", target(t), accessToken)
			if !errors.Is(err, dpop.ErrInvalidProof) || dpop.ReasonOf(err) != tt.want {
				t.Fatalf("err = %v (reason %q), want reason %q", err, dpop.ReasonOf(err), tt.want)
			}
			kp := v.KeyProof([]string{build(t, h, c, sign)}, "GET", target(t), accessToken)
			if kp.Failure != tt.want || kp.Spend != nil {
				t.Fatalf("KeyProof = %+v, want Failure %q", kp, tt.want)
			}
		})
	}
}

func TestMalformedProofsAreRejected(t *testing.T) {
	t.Parallel()
	v := newVerifier(t)
	k := ecKey(t)
	h, c := parts(t, k)
	valid := build(t, h, c, signES256(t, k))
	for name, proof := range map[string]string{
		"empty":       "",
		"two parts":   "a.b",
		"four parts":  valid + ".x",
		"bad base64":  "!!!." + strings.SplitN(valid, ".", 2)[1],
		"header text": b64([]byte("nope")) + "." + strings.SplitN(valid, ".", 2)[1],
		"too long":    valid + strings.Repeat("A", 8<<10),
		"JSON form":   `{"payload":"e30","signatures":[]}`,
	} {
		if _, err := v.Verify(proof, "GET", target(t), accessToken); dpop.ReasonOf(err) != dpop.ReasonMalformed {
			t.Errorf("%s: err = %v (reason %q), want %q", name, err, dpop.ReasonOf(err), dpop.ReasonMalformed)
		}
	}
	// A request must carry exactly one proof.
	for _, values := range [][]string{nil, {valid, valid}} {
		if kp := v.KeyProof(values, "GET", target(t), accessToken); kp.Failure != dpop.ReasonMalformed {
			t.Errorf("%d proofs: KeyProof = %+v, want %q", len(values), kp, dpop.ReasonMalformed)
		}
	}
}

func TestURLsCompareAfterNormalization(t *testing.T) {
	t.Parallel()
	v := newVerifier(t)
	k := ecKey(t)
	for _, htu := range []string{
		"HTTPS://API.EXAMPLE/v1/repos",
		"https://api.example:443/v1/repos",
		"https://Api.Example:443/v1/repos",
	} {
		h, c := parts(t, k)
		c["htu"] = htu
		if _, err := v.Verify(build(t, h, c, signES256(t, k)), "GET", target(t), accessToken); err != nil {
			t.Errorf("htu %q: %v (reason %q)", htu, err, dpop.ReasonOf(err))
		}
	}
	// An empty path is "/".
	h, c := parts(t, k)
	c["htu"] = "https://api.example"
	root := &url.URL{Scheme: "https", Host: "api.example", Path: "/"}
	if _, err := v.Verify(build(t, h, c, signES256(t, k)), "GET", root, accessToken); err != nil {
		t.Errorf("empty path: %v", err)
	}
}

func TestProofsWithoutATokenNeedNoHash(t *testing.T) {
	t.Parallel()
	v := newVerifier(t)
	k := ecKey(t)
	h, c := parts(t, k)
	delete(c, "ath")
	if _, err := v.Verify(build(t, h, c, signES256(t, k)), "GET", target(t), ""); err != nil {
		t.Fatalf("a proof without ath for no token: %v", err)
	}
}

func TestSkewIsConfigurable(t *testing.T) {
	t.Parallel()
	v := newVerifier(t, dpop.WithSkew(5*time.Second))
	k := ecKey(t)
	h, c := parts(t, k)
	c["iat"] = t0.Add(-10 * time.Second).Unix()
	if _, err := v.Verify(build(t, h, c, signES256(t, k)), "GET", target(t), accessToken); dpop.ReasonOf(err) != dpop.ReasonTime {
		t.Fatalf("err = %v, want %q", err, dpop.ReasonTime)
	}
	c["iat"] = t0.Add(-5 * time.Second).Unix()
	if _, err := v.Verify(build(t, h, c, signES256(t, k)), "GET", target(t), accessToken); err != nil {
		t.Fatalf("at the edge of the window: %v", err)
	}
	for _, bad := range []dpop.Option{
		dpop.WithSkew(0), dpop.WithSkew(10 * time.Minute), dpop.WithClock(nil),
		dpop.WithOrigin("api.example"), dpop.WithOrigin("https://api.example/path"), dpop.WithOrigin("ftp://x"),
	} {
		if _, err := dpop.New(bad); err == nil {
			t.Error("New accepted a bad option")
		}
	}
}

func TestTargetUsesTheOrigin(t *testing.T) {
	t.Parallel()
	// The Host header and the connection never change the target: a client
	// chooses its Host header.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://evil.example:8080/v1/repos?page=2", http.NoBody)
	v := newVerifier(t)
	if got := v.Target(r).String(); got != targetURL {
		t.Errorf("Target with Host evil.example = %q, want %q", got, targetURL)
	}
	r.TLS = &tls.ConnectionState{}
	if got := v.Target(r).String(); got != targetURL {
		t.Errorf("Target over TLS = %q, want %q", got, targetURL)
	}
	k := ecKey(t)
	proof, err := dpop.Sign(k, "GET", targetURL, accessToken, t0)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(dpop.Header, proof)
	if kp := v.Request(r, accessToken); kp.Failure != auth.ReasonNone {
		t.Fatalf("Request = %+v", kp)
	}
	// A proof made for the Host the client sent is refused.
	forged, err := dpop.Sign(k, "GET", "http://evil.example:8080/v1/repos", accessToken, t0)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(dpop.Header, forged)
	if kp := v.Request(r, accessToken); kp.Failure == auth.ReasonNone {
		t.Fatal("a proof for the request's Host header was accepted")
	}
	if _, err := dpop.New(); err == nil {
		t.Fatal("New without WithOrigin succeeded")
	}
}

func TestThumbprintsRejectUnsupportedKeys(t *testing.T) {
	t.Parallel()
	k := ecKey(t)
	want, err := dpop.Thumbprint(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jwkOf(t, &k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if got, jerr := dpop.ThumbprintJWK(raw); jerr != nil || got != want {
		t.Fatalf("ThumbprintJWK = %q, %v; want %q", got, jerr, want)
	}
	for name, key := range map[string]any{"private": k, "symmetric": []byte("0123456789abcdef")} {
		bad, merr := json.Marshal(jwkOf(t, key))
		if merr != nil {
			t.Fatal(merr)
		}
		if _, jerr := dpop.ThumbprintJWK(bad); jerr == nil {
			t.Errorf("ThumbprintJWK accepted a %s key", name)
		}
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dpop.Thumbprint(&p384.PublicKey); err == nil {
		t.Error("Thumbprint accepted a P-384 key")
	}
	if _, err := dpop.Sign(p384, "GET", targetURL, "", t0); err == nil {
		t.Error("Sign accepted a P-384 key")
	}
}

func TestMemoryReplaysAreBounded(t *testing.T) {
	t.Parallel()
	now := t0
	m := dpop.NewMemory(dpop.WithMemorySize(3), dpop.WithMemoryClock(func() time.Time { return now }))
	key := func(i int) [32]byte { return dpop.ReplayKey("jkt", string(rune('a'+i))) }
	spend := func(i int, until time.Time) bool {
		t.Helper()
		fresh, err := m.Spend(t.Context(), key(i), until)
		if err != nil {
			t.Fatal(err)
		}
		return fresh
	}
	window := now.Add(time.Minute)
	for i := range 5 {
		if !spend(i, window) {
			t.Fatalf("key %d isn't fresh", i)
		}
	}
	if m.Len() != 3 {
		t.Fatalf("Len = %d, want the cap of 3", m.Len())
	}
	// The newest keys are remembered; the oldest was evicted.
	if spend(4, window) || spend(3, window) {
		t.Fatal("a recorded key is fresh")
	}
	if !spend(0, window) {
		t.Fatal("an evicted key isn't fresh")
	}
	// Expired keys are dropped and are fresh again.
	now = window
	if !spend(4, now.Add(time.Minute)) || m.Len() != 1 {
		t.Fatalf("after the window: Len = %d, want 1", m.Len())
	}
	// The same ID under another key is independent.
	if fresh, err := m.Spend(t.Context(), dpop.ReplayKey("other", "e"), now.Add(time.Minute)); err != nil || !fresh {
		t.Fatalf("an ID under another key isn't fresh: %v, %v", fresh, err)
	}
}

func TestMemoryConformance(t *testing.T) {
	t.Parallel()
	replaytest.Run(t, func(*testing.T) dpop.ReplayCache { return dpop.NewMemory() })
}

func FuzzVerify(f *testing.F) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := dpop.Sign(k, "GET", targetURL, accessToken, t0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add("")
	f.Add("a.b.c")
	f.Add(strings.SplitN(valid, ".", 2)[0] + ".e30.")
	v, err := dpop.New(dpop.WithOrigin("https://api.example"), dpop.WithClock(func() time.Time { return t0 }))
	if err != nil {
		f.Fatal(err)
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, proof string) {
		p, err := v.Verify(proof, "GET", u, accessToken)
		switch {
		case err == nil && (len(p.Thumbprint) != 43 || p.ID == "" || p.TokenHash != auth.TokenHash(accessToken)):
			t.Fatalf("accepted proof = %+v", p)
		case err != nil && dpop.ReasonOf(err) == auth.ReasonNone:
			t.Fatalf("rejection without a reason: %v", err)
		}
	})
}

func TestProofsCantBeReplayedAtTheEdgeOfTheWindow(t *testing.T) {
	t.Parallel()
	// The verifier accepts a proof until exactly iat plus the skew. Its ID
	// must stay recorded at that instant too.
	edge := t0.Add(dpop.DefaultSkew)
	clock := func() time.Time { return edge }
	v := newVerifier(t, dpop.WithClock(clock), dpop.WithReplays(dpop.NewMemory(dpop.WithMemoryClock(clock))))
	proof, err := dpop.Sign(ecKey(t), "GET", targetURL, accessToken, t0)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{nil, auth.ErrProofReplayed} {
		kp := v.KeyProof([]string{proof}, "GET", target(t), accessToken)
		if kp.Failure != auth.ReasonNone {
			t.Fatalf("use %d: proof at the edge of the window rejected: %q", i, kp.Failure)
		}
		if err := kp.Spend(t.Context()); !errors.Is(err, want) {
			t.Fatalf("use %d: Spend = %v, want %v", i, err, want)
		}
	}
}
