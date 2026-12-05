// Package cachestore wraps an [auth.Store] with a short-lived, in-memory
// cache of token lookups, so most calls to Authenticate don't reach the
// database.
//
// The cache stays correct for changes made through it: rotation clears
// that session's entries, any revocation or deletion clears the whole
// cache, and recording a session's use updates its cached entries.
//
// Changes made by other processes are invisible until an entry expires,
// which takes at most the TTL (5 seconds by default). To make them visible
// at once, run a watcher such as pgstore.Watch, which calls [Store.Invalidate]
// whenever any process commits a change, and switches the cache off with
// [Store.SetBypass] while it can't hear about changes. With SQLite, use the
// cache only when a single process owns the database.
//
// The store that [New] returns implements each optional store interface of
// the root package exactly when the wrapped store does: [auth.FactorStore],
// [auth.DeviceStore], [auth.TransferStore], [auth.EmailStore],
// [auth.IdentityStore], [auth.SignupStore], and [auth.SignupSettingsStore].
// A service behind the cache therefore has the same features as one on the
// wrapped store, and never sees an interface that the wrapped store lacks.
package cachestore

//go:generate go run gen.go

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	auth "tensile.tools/auth"
)

// Defaults and limits for [WithTTL] and [WithMaxEntries].
const (
	DefaultTTL        = 5 * time.Second
	MaxTTL            = time.Minute
	DefaultMaxEntries = 100_000
)

// Store is a caching store, returned by [New]. It caches SessionByHash
// results from the wrapped store, and every other method passes through.
// It is safe for concurrent use.
//
// Its dynamic type also implements each optional store interface that the
// wrapped store implements, and no other, so check for one with a type
// assertion, as with any store.
type Store interface {
	auth.Store
	// Invalidate clears the cache. Watchers call it when another process
	// commits a change.
	Invalidate()
	// SetBypass turns the cache off (true) or back on (false). While
	// bypassed, every lookup reads the wrapped store. Turning bypass on
	// also clears the cache. Watchers set it while they are disconnected.
	SetBypass(on bool)
	// Bypassed reports whether the cache is off.
	Bypassed() bool
	// Len reports how many lookups are cached.
	Len() int
}

// cache is the state behind every Store. It implements Store, and the
// generated types in combos_gen.go add the optional interfaces.
type cache struct {
	auth.Store

	ttl    time.Duration
	max    int
	now    func() time.Time
	bypass atomic.Bool

	mu        sync.Mutex
	byHash    map[[32]byte]entry
	bySession map[auth.SessionID][][32]byte
	gen       uint64 // incremented by every invalidation
}

type entry struct {
	rec     auth.SessionRecord
	match   auth.HashMatch
	expires time.Time
}

var _ Store = (*cache)(nil)

// Option configures a [Store].
type Option func(*cache)

// WithTTL sets how long a lookup stays cached, from 1 millisecond to
// [MaxTTL]. Values outside that range are clamped. The default is
// [DefaultTTL].
func WithTTL(d time.Duration) Option {
	return func(s *cache) { s.ttl = min(max(d, time.Millisecond), MaxTTL) }
}

// WithMaxEntries bounds the cache. When it is full, it is cleared. The
// default is [DefaultMaxEntries].
func WithMaxEntries(n int) Option { return func(s *cache) { s.max = max(n, 1) } }

// WithClock sets the time source, for tests.
func WithClock(now func() time.Time) Option { return func(s *cache) { s.now = now } }

// New returns a caching wrapper around inner. The result implements each
// optional store interface listed in the package documentation exactly
// when inner does.
func New(inner auth.Store, opts ...Option) Store {
	s := &cache{
		Store:     inner,
		ttl:       DefaultTTL,
		max:       DefaultMaxEntries,
		now:       time.Now,
		byHash:    map[[32]byte]entry{},
		bySession: map[auth.SessionID][][32]byte{},
	}
	for _, opt := range opts {
		opt(s)
	}
	return wrap(s)
}

// Invalidate implements [Store].
func (s *cache) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearLocked()
}

// SetBypass implements [Store].
func (s *cache) SetBypass(on bool) {
	s.bypass.Store(on)
	if on {
		s.Invalidate()
	}
}

// Bypassed implements [Store].
func (s *cache) Bypassed() bool { return s.bypass.Load() }

// Len implements [Store].
func (s *cache) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byHash)
}

// SessionByHash implements [auth.Store] with caching. Only successful
// lookups are cached, so random tokens can't fill the cache.
func (s *cache) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	if s.bypass.Load() {
		return s.Store.SessionByHash(ctx, h)
	}
	now := s.now()
	s.mu.Lock()
	e, ok := s.byHash[h]
	gen := s.gen
	s.mu.Unlock()
	if ok && now.Before(e.expires) {
		return clone(&e.rec), e.match, nil
	}

	rec, match, err := s.Store.SessionByHash(ctx, h)
	if err != nil {
		return rec, match, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Don't cache a result read before an invalidation that happened while
	// the read was in flight: it may predate the change that caused it.
	if gen == s.gen && !s.bypass.Load() {
		if len(s.byHash) >= s.max {
			s.clearLocked()
		}
		s.byHash[h] = entry{rec: clone(&rec), match: match, expires: now.Add(s.ttl)}
		s.bySession[rec.ID] = append(s.bySession[rec.ID], h)
	}
	return rec, match, nil
}

// Touch implements [auth.Store] and updates cached entries for the session.
func (s *cache) Touch(ctx context.Context, id auth.SessionID, seen time.Time) error {
	if err := s.Store.Touch(ctx, id, seen); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.bySession[id] {
		if e, ok := s.byHash[h]; ok && seen.After(e.rec.LastSeenAt) {
			e.rec.LastSeenAt = seen
			s.byHash[h] = e
		}
	}
	return nil
}

// SwapToken implements [auth.Store] and clears the session's entries.
func (s *cache) SwapToken(ctx context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	err := s.Store.SwapToken(ctx, id, sw, ev)
	s.forgetSession(id)
	return err
}

// RevokeTree implements [auth.Store] and clears the cache.
func (s *cache) RevokeTree(ctx context.Context, root auth.SessionID, ev auth.Event) (int, error) {
	n, err := s.Store.RevokeTree(ctx, root, ev)
	s.Invalidate()
	return n, err
}

// RevokeUser implements [auth.Store] and clears the cache.
func (s *cache) RevokeUser(ctx context.Context, u auth.UserID, ev auth.Event) (int, error) {
	n, err := s.Store.RevokeUser(ctx, u, ev)
	s.Invalidate()
	return n, err
}

// RevokeAgent implements [auth.Store] and clears the cache.
func (s *cache) RevokeAgent(ctx context.Context, id auth.AgentID, ev auth.Event) (int, error) {
	n, err := s.Store.RevokeAgent(ctx, id, ev)
	s.Invalidate()
	return n, err
}

// DeleteExpired implements [auth.Store] and clears the cache.
func (s *cache) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	n, err := s.Store.DeleteExpired(ctx, before)
	s.Invalidate()
	return n, err
}

func (s *cache) forgetSession(id auth.SessionID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.bySession[id] {
		delete(s.byHash, h)
	}
	delete(s.bySession, id)
	s.gen++
}

func (s *cache) clearLocked() {
	clear(s.byHash)
	clear(s.bySession)
	s.gen++
}

func clone(r *auth.SessionRecord) auth.SessionRecord {
	out := *r
	out.Scopes = slices.Clone(r.Scopes)
	out.Methods = slices.Clone(r.Methods)
	out.PreviousMethods = slices.Clone(r.PreviousMethods)
	return out
}
