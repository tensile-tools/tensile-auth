package cachestore_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/storetest"
)

// The cache must not change what a store means: the full conformance suite
// passes through it, with a TTL long enough that every read after a write
// could be served from the cache.
func TestConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(*testing.T) auth.Store {
		return cachestore.New(memstore.New(), cachestore.WithTTL(time.Minute))
	})
}

// The optional conformance suites pass through the cache too, so factors,
// device codes, addresses, identities, signup, and transfers mean the same
// with and without it.
func TestOptionalConformance(t *testing.T) {
	t.Parallel()
	cached := func(t *testing.T) cachestore.Store {
		t.Helper()
		return cachestore.New(memstore.New(), cachestore.WithTTL(time.Minute))
	}
	storetest.RunFactors(t, func(t *testing.T) storetest.FullStore { return as[storetest.FullStore](t, cached(t)) })
	storetest.RunDevices(t, func(t *testing.T) storetest.DeviceStore { return as[storetest.DeviceStore](t, cached(t)) })
	storetest.RunEmails(t, func(t *testing.T) storetest.EmailStore { return as[storetest.EmailStore](t, cached(t)) })
	storetest.RunIdentities(t, func(t *testing.T) storetest.IdentityStore { return as[storetest.IdentityStore](t, cached(t)) })
	storetest.RunSignup(t, func(t *testing.T) storetest.SignupStore { return as[storetest.SignupStore](t, cached(t)) })
	storetest.RunSignupSettings(t, func(t *testing.T) auth.Store { return cached(t) })
	storetest.RunTransfer(t, func(t *testing.T) storetest.TransferStore { return as[storetest.TransferStore](t, cached(t)) })
}

// as returns s as a T, or fails the test.
func as[T any](t *testing.T, s auth.Store) T {
	t.Helper()
	v, ok := s.(T)
	if !ok {
		var zero T
		t.Fatalf("%T doesn't implement %T", s, &zero)
	}
	return v
}

// The cache implements each optional interface exactly when the store it
// wraps does: it drops none, so a service behind it keeps every feature,
// and it claims none that the wrapped store lacks.
func TestOptionalInterfacesMatchTheWrappedStore(t *testing.T) {
	t.Parallel()
	wrap := func(s auth.Store) auth.Store { return cachestore.New(s) }
	storetest.RunWrapper(t, memstore.New(), wrap)
	m := memstore.New()
	for _, inner := range []auth.Store{
		factorsOnly{m, m},
		emailsAndSignup{m, m, m},
	} {
		storetest.CheckWrapper(t, inner, wrap(inner))
	}
}

// factorsOnly hides every optional interface but auth.FactorStore.
type factorsOnly struct {
	auth.Store
	auth.FactorStore
}

// emailsAndSignup hides every optional interface but auth.EmailStore and
// auth.SignupStore.
type emailsAndSignup struct {
	auth.Store
	auth.EmailStore
	auth.SignupStore
}

// countingStore counts lookups that reach the wrapped store.
type countingStore struct {
	*memstore.Store
	lookups atomic.Int64
}

func (s *countingStore) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	s.lookups.Add(1)
	return s.Store.SessionByHash(ctx, h)
}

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

type fixture struct {
	inner *countingStore
	cache cachestore.Store
	svc   *auth.Service
	clock *clock
}

func setup(t *testing.T, opts ...cachestore.Option) *fixture {
	t.Helper()
	c := &clock{now: time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)}
	inner := &countingStore{Store: memstore.New()}
	cache := cachestore.New(inner, append([]cachestore.Option{cachestore.WithClock(c.Now)}, opts...)...)
	svc, err := auth.New(cache, auth.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{inner: inner, cache: cache, svc: svc, clock: c}
}

func (f *fixture) start(t *testing.T) (auth.Token, auth.Principal) {
	t.Helper()
	tok, p, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tok, p
}

func (f *fixture) authN(t *testing.T, tok auth.Token) error {
	t.Helper()
	_, err := f.svc.Authenticate(t.Context(), tok.Reveal())
	return err
}

func TestRepeatedLookupsAreServedFromCache(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tok, _ := f.start(t)
	for range 10 {
		if err := f.authN(t, tok); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.inner.lookups.Load(); n != 1 {
		t.Fatalf("store lookups = %d, want 1", n)
	}
	f.clock.Advance(cachestore.DefaultTTL)
	if err := f.authN(t, tok); err != nil {
		t.Fatal(err)
	}
	if n := f.inner.lookups.Load(); n != 2 {
		t.Fatalf("after the TTL, store lookups = %d, want 2", n)
	}
}

func TestLocalRevocationIsImmediate(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tok, p := f.start(t)
	if err := f.authN(t, tok); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Revoke(t.Context(), p.Session); err != nil {
		t.Fatal(err)
	}
	if err := f.authN(t, tok); auth.ReasonOf(err) != auth.ReasonRevoked {
		t.Fatalf("after revoke: reason %q, want revoked", auth.ReasonOf(err))
	}
}

func TestRotationThroughTheCacheDetectsReuse(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tok, _ := f.start(t)
	if err := f.authN(t, tok); err != nil {
		t.Fatal(err)
	}
	next, err := f.svc.Rotate(t.Context(), tok.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	if err := f.authN(t, tok); auth.ReasonOf(err) != auth.ReasonReused {
		t.Fatalf("old token after grace: reason %q, want reused", auth.ReasonOf(err))
	}
	if err := f.authN(t, next); auth.ReasonOf(err) != auth.ReasonRevoked {
		t.Fatalf("new token after reuse: reason %q, want revoked", auth.ReasonOf(err))
	}
}

func TestRemoteChangesNeedInvalidate(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tok, p := f.start(t)
	if err := f.authN(t, tok); err != nil {
		t.Fatal(err)
	}
	// Another process revokes the session directly in the shared database.
	if _, err := f.inner.RevokeTree(t.Context(), p.Session, auth.Event{Kind: auth.EventSessionRevoked, At: f.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.authN(t, tok); err != nil {
		t.Fatalf("before Invalidate the cache should still serve the old record: %v", err)
	}
	f.cache.Invalidate()
	if err := f.authN(t, tok); auth.ReasonOf(err) != auth.ReasonRevoked {
		t.Fatalf("after Invalidate: reason %q, want revoked", auth.ReasonOf(err))
	}
}

func TestBypassReadsTheStore(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tok, _ := f.start(t)
	if err := f.authN(t, tok); err != nil {
		t.Fatal(err)
	}
	f.cache.SetBypass(true)
	if !f.cache.Bypassed() || f.cache.Len() != 0 {
		t.Fatalf("bypass on: Bypassed %v, Len %d; want true, 0", f.cache.Bypassed(), f.cache.Len())
	}
	before := f.inner.lookups.Load()
	for range 3 {
		if err := f.authN(t, tok); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.inner.lookups.Load() - before; n != 3 {
		t.Fatalf("bypassed lookups reaching the store = %d, want 3", n)
	}
	f.cache.SetBypass(false)
	if err := f.authN(t, tok); err != nil || f.cache.Len() != 1 {
		t.Fatalf("bypass off: err %v, Len %d; want nil, 1", err, f.cache.Len())
	}
}

func TestTouchUpdatesCachedEntry(t *testing.T) {
	t.Parallel()
	pol := auth.DefaultPolicy()
	pol.HumanIdle = 10 * time.Minute
	c := &clock{now: time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)}
	cache := cachestore.New(memstore.New(), cachestore.WithClock(c.Now), cachestore.WithTTL(time.Minute))
	svc, err := auth.New(cache, auth.WithClock(c.Now), auth.WithPolicy(pol))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Use the token every 3 minutes for 30 minutes. With a stale cached
	// LastSeenAt the session would idle out after 10 minutes.
	for range 10 {
		c.Advance(3 * time.Minute)
		if _, err := svc.Authenticate(t.Context(), tok.Reveal()); err != nil {
			t.Fatalf("active session rejected: %v (%s)", err, auth.ReasonOf(err))
		}
	}
}

func TestFullCacheIsCleared(t *testing.T) {
	t.Parallel()
	f := setup(t, cachestore.WithMaxEntries(3))
	for range 5 {
		tok, _ := f.start(t)
		if err := f.authN(t, tok); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.cache.Len(); n > 3 {
		t.Fatalf("Len = %d, want at most 3", n)
	}
}

func TestUnknownTokensAreNotCached(t *testing.T) {
	t.Parallel()
	f := setup(t)
	other := setup(t)
	foreign, _ := other.start(t)
	for range 5 {
		if err := f.authN(t, foreign); auth.ReasonOf(err) != auth.ReasonUnknown {
			t.Fatalf("reason %q, want unknown", auth.ReasonOf(err))
		}
	}
	if f.cache.Len() != 0 {
		t.Fatalf("Len = %d; failed lookups must not be cached", f.cache.Len())
	}
}
