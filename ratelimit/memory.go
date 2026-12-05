package ratelimit

import (
	"container/list"
	"context"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// memoryKeys caps the counters a Memory backend keeps in each of its three
// tables. When a table is full, its least recently used counter is
// dropped, so memory stays bounded and a client that rotates its key
// can't push other clients into a shared, throttled counter.
//
// Per-user and per-target counters each have their own table. Rotating
// client keys evicts only client counters, which gives an attacker nothing
// that rotating already didn't, and never resets the limit on attempts
// against a user or a target.
const memoryKeys = 100_000

// Memory is a [Backend] that keeps counters in the process, using
// golang.org/x/time/rate. Use it for a single server; with several, each
// server counts on its own, so use redislimit or pgstore instead.
type Memory struct {
	now     func() time.Time
	maxKeys int

	mu      sync.Mutex
	clients memoryTable
	users   memoryTable
	targets memoryTable
}

// memoryTable is an LRU of counters.
type memoryTable struct {
	keys map[memoryKey]*list.Element
	lru  *list.List // of *memoryEntry, most recently used first
}

// memoryKey includes the limit, so a counter is never reused, or reset,
// for a different limit.
type memoryKey struct {
	key   string
	limit Limit
}

type memoryEntry struct {
	id  memoryKey
	lim *rate.Limiter
}

// MemoryOption configures [NewMemory].
type MemoryOption func(*Memory)

// WithMemoryClock sets the time source, for tests. The default is
// time.Now.
func WithMemoryClock(now func() time.Time) MemoryOption { return func(m *Memory) { m.now = now } }

// WithMemoryKeys replaces the cap of 100,000 counters.
func WithMemoryKeys(n int) MemoryOption { return func(m *Memory) { m.maxKeys = max(n, 1) } }

// NewMemory returns an in-process [Backend].
func NewMemory(opts ...MemoryOption) *Memory {
	m := &Memory{
		now: time.Now, maxKeys: memoryKeys,
		clients: memoryTable{keys: map[memoryKey]*list.Element{}, lru: list.New()},
		users:   memoryTable{keys: map[memoryKey]*list.Element{}, lru: list.New()},
		targets: memoryTable{keys: map[memoryKey]*list.Element{}, lru: list.New()},
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Allow implements [Backend].
func (m *Memory) Allow(_ context.Context, key string, l Limit) (time.Duration, error) {
	now := m.now()
	id := memoryKey{key: key, limit: l}
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &m.clients
	switch {
	case strings.HasPrefix(key, userScope+sep):
		t = &m.users
	case strings.HasPrefix(key, targetScope+sep):
		t = &m.targets
	}
	e := t.entry(id, m.maxKeys)
	r := e.lim.ReserveN(now, 1)
	if d := r.DelayFrom(now); d > 0 {
		r.CancelAt(now)
		return d, nil
	}
	return 0, nil
}

// entry returns the counter for id, creating it and evicting the least
// recently used counter if the table holds max. The caller holds m.mu.
func (t *memoryTable) entry(id memoryKey, maxKeys int) *memoryEntry {
	if el, ok := t.keys[id]; ok {
		t.lru.MoveToFront(el)
		if e, ok := el.Value.(*memoryEntry); ok {
			return e
		}
	}
	if len(t.keys) >= maxKeys {
		oldest := t.lru.Back()
		t.lru.Remove(oldest)
		if e, ok := oldest.Value.(*memoryEntry); ok {
			delete(t.keys, e.id)
		}
	}
	e := &memoryEntry{id: id, lim: rate.NewLimiter(rate.Every(id.limit.Interval()), id.limit.Burst)}
	t.keys[id] = t.lru.PushFront(e)
	return e
}

// Len returns how many counters m holds.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.clients.keys) + len(m.users.keys) + len(m.targets.keys)
}
