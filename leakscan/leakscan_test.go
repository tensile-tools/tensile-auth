package leakscan_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/leakscan"
	"tensile.tools/auth/memstore"
)

var t0 = time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// signer is a provider signing key.
type signer struct {
	id   string
	priv *ecdsa.PrivateKey
}

func newSigner(tb testing.TB, id string) signer {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return signer{id: id, priv: priv}
}

func (s signer) public() leakscan.PublicKey {
	return leakscan.PublicKey{ID: s.id, Key: &s.priv.PublicKey}
}

func (s signer) sign(tb testing.TB, body []byte) string {
	tb.Helper()
	digest := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, s.priv, digest[:])
	if err != nil {
		tb.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// keys is a key source whose keys a test can change, and that counts
// fetches.
type keys struct {
	mu      sync.Mutex
	current []leakscan.PublicKey
	err     error
	fetches atomic.Int32
}

func (k *keys) source(ctx context.Context) ([]leakscan.PublicKey, error) {
	k.fetches.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err // as an HTTP fetch would
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.current, k.err
}

func (k *keys) set(err error, pubs ...leakscan.PublicKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.current, k.err = pubs, err
}

// switchStore fails RevokeTree while broken is set.
type switchStore struct {
	*memstore.Store
	broken atomic.Bool
}

func (s *switchStore) RevokeTree(ctx context.Context, id auth.SessionID, ev auth.Event) (int, error) {
	if s.broken.Load() {
		return 0, errors.New("disk on fire")
	}
	return s.Store.RevokeTree(ctx, id, ev)
}

type fixture struct {
	svc     *auth.Service
	store   *switchStore
	clock   *clock
	keys    *keys
	github  signer
	handler *leakscan.Handler
}

func newFixture(tb testing.TB, opts ...leakscan.Option) *fixture {
	tb.Helper()
	f := &fixture{store: &switchStore{Store: memstore.New()}, clock: &clock{now: t0}, keys: &keys{}}
	f.github = newSigner(tb, "key-1")
	f.keys.set(nil, f.github.public())
	svc, err := auth.New(f.store, auth.WithClock(f.clock.Now), auth.WithLimiter(allowAll{}))
	if err != nil {
		tb.Fatal(err)
	}
	f.svc = svc
	opts = append([]leakscan.Option{leakscan.WithKeySource(f.keys.source)}, opts...)
	if f.handler, err = leakscan.New(svc, opts...); err != nil {
		tb.Fatal(err)
	}
	return f
}

type allowAll struct{}

func (allowAll) Allow(context.Context, auth.Attempt) (time.Duration, error) { return 0, nil }
func (allowAll) Report(context.Context, auth.Attempt, bool)                 {}

type match struct {
	Token  string `json:"token"`
	Type   string `json:"type"`
	URL    string `json:"url"`
	Source string `json:"source"`
}

func body(tb testing.TB, ms ...match) []byte {
	tb.Helper()
	b, err := json.Marshal(ms)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func leak(tok string) match {
	return match{Token: tok, Type: "tensile_session", URL: "https://github.com/octo/repo/blob/0123abc/.env", Source: "content"}
}

// post sends body signed by s, or unsigned when s is nil.
func (f *fixture) post(tb testing.TB, b []byte, s *signer) *httptest.ResponseRecorder {
	tb.Helper()
	var sig string
	if s != nil {
		sig = s.sign(tb, b)
	}
	return f.postSigned(b, idOf(s), sig)
}

func idOf(s *signer) string {
	if s == nil {
		return ""
	}
	return s.id
}

func (f *fixture) postSigned(b []byte, id, sig string) *httptest.ResponseRecorder {
	return f.postSignedCtx(context.Background(), b, id, sig)
}

func (f *fixture) postSignedCtx(parent context.Context, b []byte, id, sig string) *httptest.ResponseRecorder {
	ctx := auth.WithClient(parent, "192.0.2.10")
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leakscan", bytes.NewReader(b))
	if id != "" {
		req.Header.Set(leakscan.HeaderKeyID, id)
	}
	if sig != "" {
		req.Header.Set(leakscan.HeaderSignature, sig)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

type label struct {
	TokenHash string `json:"token_hash"`
	TokenType string `json:"token_type"`
	Label     string `json:"label"`
}

func labels(tb testing.TB, rec *httptest.ResponseRecorder) map[string]string {
	tb.Helper()
	if rec.Code != http.StatusOK {
		tb.Fatalf("status = %d, body %q; want 200", rec.Code, rec.Body.String())
	}
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	var got []label
	if err := dec.Decode(&got); err != nil {
		tb.Fatalf("decoding response: %v", err)
	}
	out := make(map[string]string, len(got))
	for _, l := range got {
		out[l.TokenHash] = l.Label
	}
	return out
}

func hashOf(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func (f *fixture) live(tb testing.TB, tok auth.Token) bool {
	tb.Helper()
	_, err := f.svc.Authenticate(tb.Context(), tok.Reveal())
	if err != nil && !errors.Is(err, auth.ErrUnauthenticated) {
		tb.Fatal(err)
	}
	return err == nil
}

func (f *fixture) events(tb testing.TB, kind auth.EventKind) []auth.Event {
	tb.Helper()
	evs, err := f.svc.Events(tb.Context(), auth.EventFilter{Kinds: []auth.EventKind{kind}, Limit: 1000})
	if err != nil {
		tb.Fatal(err)
	}
	return evs
}

func (f *fixture) human(tb testing.TB) (auth.Token, auth.Principal) {
	tb.Helper()
	tok, p, err := f.svc.StartSession(tb.Context(), "alice", auth.StartOptions{Scopes: []string{"read"}})
	if err != nil {
		tb.Fatal(err)
	}
	return tok, p
}

func (f *fixture) delegate(tb testing.TB, parent auth.Principal) (auth.Token, auth.Principal) {
	tb.Helper()
	a, err := f.svc.CreateAgent(tb.Context(), parent, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}})
	if err != nil {
		tb.Fatal(err)
	}
	tok, p, err := f.svc.Delegate(tb.Context(), parent, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		tb.Fatal(err)
	}
	return tok, p
}

func TestSignedAlertsRevokeLeakedTokensAndTheirTree(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	humanTok, human := f.human(t)
	agentTok, ap := f.delegate(t, human)
	subTok, _, err := f.svc.Delegate(t.Context(), ap, auth.DelegateSpec{})
	if err != nil {
		t.Fatal(err)
	}
	otherTok, _ := f.human(t)
	unknown := "tss_" + strings.Repeat("A", 43) + "000000"

	got := labels(t, f.post(t, body(t, leak(humanTok.Reveal()), leak(unknown), leak("ghp_notours")), &f.github))
	want := map[string]string{
		hashOf(humanTok.Reveal()): leakscan.LabelTruePositive,
		hashOf(unknown):           leakscan.LabelFalsePositive,
		hashOf("ghp_notours"):     leakscan.LabelFalsePositive,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("labels = %v\nwant %v", got, want)
	}
	for name, tok := range map[string]auth.Token{"human": humanTok, "agent": agentTok, "sub-agent": subTok} {
		if f.live(t, tok) {
			t.Errorf("%s session is live after its tree leaked", name)
		}
	}
	if !f.live(t, otherTok) {
		t.Error("the user's other session was revoked")
	}
	leaks := f.events(t, auth.EventTokenLeaked)
	if len(leaks) != 1 {
		t.Fatalf("token_leaked events = %d, want 1", len(leaks))
	}
	if e := leaks[0]; e.Session != human.Session || e.Count != 3 || e.Source != leak("").URL || e.Client != "192.0.2.10" {
		t.Fatalf("token_leaked = %+v", e)
	}
}

func TestResponsesRevealOnlyHashesAndLabels(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	m := leak(tok.Reveal())
	m.Type = "tensile\x00_session\n" + strings.Repeat("x", 300)
	rec := f.post(t, body(t, m, m), &f.github)
	raw := rec.Body.String()
	if strings.Contains(raw, tok.Reveal()) || strings.Contains(raw, "github.com") {
		t.Fatalf("response %q contains the token or its source", raw)
	}
	var got []map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got) != 1 {
		t.Fatalf("response = %q, %v; want one entry for the repeated token", raw, err)
	}
	if typ := got[0]["token_type"]; len(typ) > 128 || strings.ContainsAny(typ, "\x00\n") {
		t.Fatalf("token_type = %q; want printable and at most 128 bytes", typ)
	}
	if len(got[0]) != 3 {
		t.Fatalf("response fields = %v; want token_hash, token_type, label", got[0])
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestBadSignaturesAreRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	b := body(t, leak(tok.Reveal()))
	impostor := newSigner(t, f.github.id) // same key ID, different key
	stranger := newSigner(t, "key-2")     // a key the provider doesn't publish
	good := f.github.sign(t, b)
	tampered := bytes.Replace(b, []byte(".env"), []byte(".gnu"), 1)

	for name, tc := range map[string]struct {
		body    []byte
		id, sig string
	}{
		"unsigned":             {b, "", ""},
		"no key identifier":    {b, "", good},
		"no signature":         {b, f.github.id, ""},
		"not base64":           {b, f.github.id, "%%%"},
		"not DER":              {b, f.github.id, base64.StdEncoding.EncodeToString([]byte("garbage"))},
		"wrong key":            {b, impostor.id, impostor.sign(t, b)},
		"unpublished key":      {b, stranger.id, stranger.sign(t, b)},
		"tampered body":        {tampered, f.github.id, good},
		"other key's ID":       {b, stranger.id, good},
		"oversized signature":  {b, f.github.id, strings.Repeat("A", 200)},
		"oversized identifier": {b, strings.Repeat("k", 200), good},
	} {
		rec := f.postSigned(tc.body, tc.id, tc.sig)
		if rec.Code != http.StatusBadRequest || rec.Body.String() != "Bad Request\n" {
			t.Errorf("%s: status %d body %q; want a plain 400", name, rec.Code, rec.Body.String())
		}
	}
	if !f.live(t, tok) {
		t.Fatal("a rejected alert revoked the token")
	}
	rejected := f.events(t, auth.EventFactorRejected)
	if len(rejected) == 0 {
		t.Fatal("rejected alerts weren't audited")
	}
	for _, e := range rejected {
		if e.Action != leakscan.Action || e.Reason != leakscan.ReasonSignatureInvalid || e.Client != "192.0.2.10" {
			t.Fatalf("rejection event = %+v", e)
		}
	}
	if n := len(f.events(t, auth.EventTokenLeaked)); n != 0 {
		t.Fatalf("rejected alerts recorded %d token_leaked events", n)
	}
	// The good signature still works on the untouched body.
	if got := labels(t, f.postSigned(b, f.github.id, good)); got[hashOf(tok.Reveal())] != leakscan.LabelTruePositive {
		t.Fatalf("labels = %v", got)
	}
}

func TestUnknownKeyIDsRefetchAtMostOncePerInterval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	rotated := newSigner(t, "key-2")

	// The first request fetches the keys.
	labels(t, f.post(t, body(t, leak("x")), &f.github))
	if n := f.keys.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
	// Later, the provider rotates to a new key; the first request signed
	// with it fetches the keys again, before the TTL ends.
	f.clock.Advance(leakscan.DefaultLimits().KeyRefetch)
	f.keys.set(nil, f.github.public(), rotated.public())
	if got := labels(t, f.post(t, body(t, leak(tok.Reveal())), &rotated)); got[hashOf(tok.Reveal())] != leakscan.LabelTruePositive {
		t.Fatalf("labels = %v", got)
	}
	if n := f.keys.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}
	// Made-up key IDs don't cause more fetches within the interval.
	for i := range 20 {
		bogus := newSigner(t, fmt.Sprint("bogus-", i))
		if rec := f.post(t, body(t, leak("y")), &bogus); rec.Code != http.StatusBadRequest {
			t.Fatalf("bogus key: status %d", rec.Code)
		}
	}
	if n := f.keys.fetches.Load(); n != 2 {
		t.Fatalf("fetches after made-up key IDs = %d, want 2", n)
	}
	// After the interval, an unknown key ID fetches again.
	f.clock.Advance(leakscan.DefaultLimits().KeyRefetch)
	third := newSigner(t, "key-3")
	f.keys.set(nil, third.public())
	labels(t, f.post(t, body(t, leak("z")), &third))
	if n := f.keys.fetches.Load(); n != 3 {
		t.Fatalf("fetches = %d, want 3", n)
	}
	// The provider dropped key-1, so it no longer verifies.
	if rec := f.post(t, body(t, leak("w")), &f.github); rec.Code != http.StatusBadRequest {
		t.Fatalf("dropped key: status %d, want 400", rec.Code)
	}
}

func TestKeysExpireAfterTheirTTL(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	labels(t, f.post(t, body(t, leak("a")), &f.github))
	f.clock.Advance(leakscan.DefaultLimits().KeyTTL - time.Second)
	labels(t, f.post(t, body(t, leak("b")), &f.github))
	if n := f.keys.fetches.Load(); n != 1 {
		t.Fatalf("fetches within the TTL = %d, want 1", n)
	}
	f.clock.Advance(time.Second)
	labels(t, f.post(t, body(t, leak("c")), &f.github))
	if n := f.keys.fetches.Load(); n != 2 {
		t.Fatalf("fetches after the TTL = %d, want 2", n)
	}
}

func TestKeyOutagesAreServerErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.keys.set(errors.New("api.github.com is down"))
	if rec := f.post(t, body(t, leak("a")), &f.github); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	// Within the refetch interval it doesn't fetch again.
	if rec := f.post(t, body(t, leak("b")), &f.github); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if n := f.keys.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
	if n := len(f.events(t, auth.EventFactorRejected)); n != 0 {
		t.Fatalf("a key outage recorded %d rejections", n)
	}
	f.keys.set(nil, f.github.public())
	f.clock.Advance(leakscan.DefaultLimits().KeyRefetch)
	labels(t, f.post(t, body(t, leak("c")), &f.github))
}

func TestAClientThatHangsUpCantBlockKeyFetches(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// An attacker sends an alert and cancels the request at once, before
	// the keys have been fetched.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	b := body(t, leak("a"))
	f.postSignedCtx(gone, b, f.github.id, f.github.sign(t, b))
	// The fetch still completed, so a genuine alert right after is
	// handled, not refused until the refetch interval passes.
	labels(t, f.post(t, body(t, leak("b")), &f.github))
	if n := f.keys.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestReplaysAreRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	b := body(t, leak(tok.Reveal()))
	sig := f.github.sign(t, b)
	labels(t, f.postSigned(b, f.github.id, sig))

	// The same request again, a fresh signature of the same body, and the
	// malleated signature (r, n-s) are all replays.
	for name, s := range map[string]string{
		"same signature": sig,
		"new signature":  f.github.sign(t, b),
		"malleated":      malleate(t, sig),
	} {
		if rec := f.postSigned(b, f.github.id, s); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
	}
	replays := 0
	for _, e := range f.events(t, auth.EventFactorRejected) {
		if e.Reason == leakscan.ReasonReplayed {
			replays++
		}
	}
	if replays != 3 {
		t.Fatalf("recorded %d alert_replayed events, want 3", replays)
	}
	if n := len(f.events(t, auth.EventTokenLeaked)); n != 1 {
		t.Fatalf("token_leaked events = %d, want 1", n)
	}
	// After the window, the provider may report the same match again.
	f.clock.Advance(leakscan.DefaultLimits().ReplayWindow)
	labels(t, f.postSigned(b, f.github.id, f.github.sign(t, b)))
}

// malleate returns the other valid signature (r, n-s) of the same message.
func malleate(t *testing.T, sig string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	var rs struct{ R, S *big.Int }
	if _, err = asn1.Unmarshal(der, &rs); err != nil {
		t.Fatal(err)
	}
	rs.S.Sub(elliptic.P256().Params().N, rs.S)
	out, err := asn1.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

func TestRepeatedTokensAreHandledOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	first := leak(tok.Reveal())
	again := first
	again.URL = "https://github.com/octo/fork/blob/0123abc/.env"
	labels(t, f.post(t, body(t, first, first), &f.github))
	if got := labels(t, f.post(t, body(t, again), &f.github)); got[hashOf(tok.Reveal())] != leakscan.LabelTruePositive {
		t.Fatalf("repeated token labeled %v", got)
	}
	if n := len(f.events(t, auth.EventTokenLeaked)); n != 1 {
		t.Fatalf("token_leaked events = %d, want 1", n)
	}
}

func TestOversizedRequestsAreRejected(t *testing.T) {
	t.Parallel()
	lim := leakscan.DefaultLimits()
	lim.MaxBody, lim.MaxTokens = 4096, 3
	f := newFixture(t, leakscan.WithLimits(lim))
	tok, _ := f.human(t)

	large := body(t, match{Token: tok.Reveal(), URL: strings.Repeat("x", 5000)})
	if rec := f.post(t, large, &f.github); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: status %d, want 413", rec.Code)
	}
	if e := f.events(t, auth.EventFactorRejected); len(e) != 1 || e[0].Reason != leakscan.ReasonTooLarge {
		t.Fatalf("large body recorded %+v", e)
	}
	many := body(t, leak("a"), leak("b"), leak("c"), leak(tok.Reveal()))
	if rec := f.post(t, many, &f.github); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many tokens: status %d, want 413", rec.Code)
	}
	if !f.live(t, tok) {
		t.Fatal("an oversized request revoked a token")
	}
	labels(t, f.post(t, body(t, leak("a"), leak("b"), leak(tok.Reveal())), &f.github))
	if f.live(t, tok) {
		t.Fatal("a request at the limit didn't revoke the token")
	}
}

func TestMalformedSignedBodiesAreRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, b := range []string{"", "{}", `[{"token":1}]`, `[] []`, `[{"token":"a"}`, "null"} {
		if rec := f.post(t, []byte(b), &f.github); rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status %d, want 400", b, rec.Code)
		}
	}
	// The provider signed them, so they aren't failed attempts.
	if n := len(f.events(t, auth.EventFactorRejected)); n != 0 {
		t.Fatalf("malformed signed bodies recorded %d rejections", n)
	}
}

func TestOnlyPostIsAllowed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/leakscan", http.NoBody))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET: status %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}

// limiter throttles or fails every attempt, and records them.
type limiter struct {
	wait     time.Duration
	err      error
	mu       sync.Mutex
	attempts []auth.Attempt
	reports  []bool
}

func (l *limiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = append(l.attempts, a)
	return l.wait, l.err
}

func (l *limiter) Report(_ context.Context, _ auth.Attempt, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reports = append(l.reports, ok)
}

func TestTheLimiterRunsBeforeAnyWork(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		lim    *limiter
		status int
	}{
		"throttled": {&limiter{wait: 1500 * time.Millisecond}, http.StatusTooManyRequests},
		"outage":    {&limiter{err: errors.New("valkey down")}, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := &keys{}
			gh := newSigner(t, "key-1")
			k.set(nil, gh.public())
			svc, err := auth.New(memstore.New(), auth.WithLimiter(tc.lim))
			if err != nil {
				t.Fatal(err)
			}
			h, err := leakscan.New(svc, leakscan.WithKeySource(k.source))
			if err != nil {
				t.Fatal(err)
			}
			f := &fixture{svc: svc, handler: h}
			rec := f.post(t, body(t, leak("a")), &gh)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if tc.status == http.StatusTooManyRequests && rec.Header().Get("Retry-After") != "2" {
				t.Fatalf("Retry-After = %q, want 2", rec.Header().Get("Retry-After"))
			}
			if k.fetches.Load() != 0 {
				t.Fatal("the handler fetched keys before the limiter allowed the request")
			}
			if a := tc.lim.attempts; len(a) != 1 || a[0].Action != leakscan.Action || a[0].Client != "192.0.2.10" || a[0].User != "" {
				t.Fatalf("limiter saw %+v", a)
			}
		})
	}
}

func TestTheLimiterHearsHowAttemptsEnd(t *testing.T) {
	t.Parallel()
	lim := &limiter{}
	k := &keys{}
	gh := newSigner(t, "key-1")
	k.set(nil, gh.public())
	svc, err := auth.New(memstore.New(), auth.WithLimiter(lim))
	if err != nil {
		t.Fatal(err)
	}
	h, err := leakscan.New(svc, leakscan.WithKeySource(k.source))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{svc: svc, handler: h}
	f.post(t, body(t, leak("a")), &gh)
	f.post(t, body(t, leak("b")), nil)
	if fmt.Sprint(lim.reports) != "[true false]" {
		t.Fatalf("reports = %v, want [true false]", lim.reports)
	}
}

func TestStoreOutagesLetTheProviderRetry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t)
	b := body(t, leak(tok.Reveal()))
	f.store.broken.Store(true)
	if rec := f.post(t, b, &f.github); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	f.store.broken.Store(false)
	if got := labels(t, f.post(t, b, &f.github)); got[hashOf(tok.Reveal())] != leakscan.LabelTruePositive {
		t.Fatalf("retry labels = %v", got)
	}
	if f.live(t, tok) {
		t.Fatal("the retry didn't revoke the token")
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()
	if _, err := leakscan.New(nil); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("nil service: %v", err)
	}
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leakscan.New(svc, leakscan.WithLimits(leakscan.Limits{})); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("zero limits: %v", err)
	}
}

// roundTripper answers requests with a fixed response and records them.
type roundTripper struct {
	status   int
	header   http.Header
	body     string
	requests []*http.Request
}

func (rt *roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.requests = append(rt.requests, r)
	h := rt.header
	if h == nil {
		h = http.Header{}
	}
	return &http.Response{
		StatusCode: rt.status, Header: h, Body: io.NopCloser(strings.NewReader(rt.body)), Request: r,
	}, nil
}

func pemOf(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func keysDoc(t *testing.T, entries ...[2]string) string {
	t.Helper()
	type entry struct {
		ID      string `json:"key_identifier"`
		Key     string `json:"key"`
		Current bool   `json:"is_current"`
	}
	doc := struct {
		Keys []entry `json:"public_keys"`
	}{}
	for _, e := range entries {
		doc.Keys = append(doc.Keys, entry{ID: e[0], Key: e[1], Current: true})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGitHubKeysReadsOnlyTheKeysURL(t *testing.T) {
	t.Parallel()
	gh := newSigner(t, "90a421169f0a406205f1563a953312f0be898d3c7b6c06b681aa86a874555f4a")
	rt := &roundTripper{status: http.StatusOK, body: keysDoc(t, [2]string{gh.id, pemOf(t, &gh.priv.PublicKey)})}
	got, err := leakscan.GitHubKeys(&http.Client{Transport: rt})(t.Context())
	if err != nil || len(got) != 1 || got[0].ID != gh.id || !got[0].Key.Equal(&gh.priv.PublicKey) {
		t.Fatalf("GitHubKeys = %+v, %v", got, err)
	}
	if len(rt.requests) != 1 || rt.requests[0].URL.String() != leakscan.KeysURL || rt.requests[0].Method != http.MethodGet {
		t.Fatalf("requests = %v", rt.requests)
	}

	// The whole handler, with the default key source on that client.
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	h, err := leakscan.New(svc, leakscan.WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		t.Fatal(err)
	}
	labels(t, (&fixture{svc: svc, handler: h}).post(t, body(t, leak("a")), &gh))
	if last := rt.requests[len(rt.requests)-1]; last.URL.String() != leakscan.KeysURL {
		t.Fatalf("handler fetched %s", last.URL)
	}
}

func TestGitHubKeysRejectsBadDocuments(t *testing.T) {
	t.Parallel()
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := newSigner(t, "k")
	goodPEM := pemOf(t, &good.priv.PublicKey)
	for name, rt := range map[string]*roundTripper{
		"redirect": {
			status: http.StatusFound, header: http.Header{"Location": {"http://169.254.169.254/latest/meta-data"}},
			body: keysDoc(t, [2]string{"k", goodPEM}),
		},
		"server error":  {status: http.StatusInternalServerError},
		"not JSON":      {status: http.StatusOK, body: "<html>"},
		"no keys":       {status: http.StatusOK, body: `{"public_keys":[]}`},
		"P-384 key":     {status: http.StatusOK, body: keysDoc(t, [2]string{"k", pemOf(t, &p384.PublicKey)})},
		"not PEM":       {status: http.StatusOK, body: keysDoc(t, [2]string{"k", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"})},
		"no identifier": {status: http.StatusOK, body: keysDoc(t, [2]string{"", goodPEM})},
		"too large":     {status: http.StatusOK, body: `{"public_keys":[` + strings.Repeat(" ", 70<<10) + `]}`},
	} {
		if keys, err := leakscan.GitHubKeys(&http.Client{Transport: rt})(t.Context()); err == nil {
			t.Errorf("%s: GitHubKeys = %v, want an error", name, keys)
		}
		if len(rt.requests) != 1 {
			t.Errorf("%s: %d requests, want 1 (no redirects followed)", name, len(rt.requests))
		}
	}
}

func FuzzParseAlerts(f *testing.F) {
	f.Add([]byte(`[{"token":"tss_x","type":"t","url":"https://github.com/a","source":"content"}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`[null, {"extra": [1, {"x": "y"}]}]`))
	f.Add([]byte(`[{"token":"a"},{"token":"a"},{"token":"b"},{"token":"c"},{"token":"d"}]`))
	f.Add([]byte(`[{"token":"a"}] trailing`))
	fx := newFixture(f, leakscan.WithLimits(func() leakscan.Limits {
		l := leakscan.DefaultLimits()
		l.MaxTokens, l.MaxBody = 4, 8192
		return l
	}()))
	f.Fuzz(func(t *testing.T, b []byte) {
		rec := fx.post(t, b, &fx.github)
		switch rec.Code {
		case http.StatusOK:
			var got []label
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("200 with an undecodable body %q: %v", rec.Body.String(), err)
			}
			if len(got) > 4 {
				t.Fatalf("%d results for at most 4 tokens", len(got))
			}
			var in []json.RawMessage
			if err := json.Unmarshal(b, &in); err != nil {
				t.Fatalf("accepted %q, which isn't a JSON array: %v", b, err)
			}
			for _, l := range got {
				if l.Label != leakscan.LabelFalsePositive || len(l.TokenHash) != 64 {
					t.Fatalf("result %+v for a body with no tokens of ours", l)
				}
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("status %d for %q", rec.Code, b)
		}
	})
}

func TestRevokersRevokeTheApplicationsOwnKeys(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var revoked []string
	appKey := "tsx_" + strings.Repeat("B", 43) + "000000"
	outage := "tsx_" + strings.Repeat("C", 43) + "000000"
	f := newFixture(t, leakscan.WithRevoker(func(_ context.Context, tok, source string) (bool, error) {
		if tok == outage {
			return false, errors.New("database down")
		}
		mu.Lock()
		defer mu.Unlock()
		if tok != appKey {
			return false, nil
		}
		revoked = append(revoked, source)
		return true, nil
	}))
	humanTok, _ := f.human(t)
	got := labels(t, f.post(t, body(t, leak(appKey), leak(humanTok.Reveal()), leak("ghp_notours")), &f.github))
	want := map[string]string{
		hashOf(appKey):            leakscan.LabelTruePositive,
		hashOf(humanTok.Reveal()): leakscan.LabelTruePositive,
		hashOf("ghp_notours"):     leakscan.LabelFalsePositive,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("labels = %v\nwant %v", got, want)
	}
	if len(revoked) != 1 || revoked[0] != leak("").URL {
		t.Fatalf("the revoker saw %v; want the app key once, with its source", revoked)
	}
	if f.live(t, humanTok) {
		t.Error("the session is live after it leaked")
	}
	// A revoker that can't tell makes the provider retry.
	if rec := f.post(t, body(t, leak(outage)), &f.github); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("revoker outage: %d", rec.Code)
	}
}
