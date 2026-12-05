package dpop

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// ReplayCache records proof IDs until their proofs can no longer be
// accepted. Package replaytest checks implementations.
type ReplayCache interface {
	// Spend records key until the time passed and reports whether it is fresh:
	// false means key is already recorded with a time after now. A
	// recorded key whose time has passed counts as fresh, and is recorded
	// again. Concurrent calls with one key must have one winner.
	Spend(ctx context.Context, key [32]byte, until time.Time) (bool, error)
}

// memoryKeys is the default cap on the IDs a [Memory] cache holds.
const memoryKeys = 100_000

// Memory is a [ReplayCache] in the process, bounded in size. Use it for a
// single server: each server keeps its own, so with several servers a
// proof can be replayed once on each until its window passes. Use a shared
// cache, such as pgstore.ProofReplays, for those.
//
// When Memory is full, it drops the least recently recorded ID, even one
// whose proof could still be accepted, which lets that proof be replayed.
// Only callers with a live token bound to a key can record IDs, and
// every ID lives at most twice the skew plus 1 second, so set the size
// above the most proofs your server accepts in that time. The default is
// 100,000.
type Memory struct {
	now     func() time.Time
	maxKeys int

	mu   sync.Mutex
	keys map[[32]byte]*list.Element
	lru  *list.List // of *replayEntry, most recently recorded first
}

type replayEntry struct {
	key   [32]byte
	until time.Time
}

// MemoryOption configures [NewMemory].
type MemoryOption func(*Memory)

// WithMemoryClock sets the time source, for tests. The default is
// time.Now.
func WithMemoryClock(now func() time.Time) MemoryOption { return func(m *Memory) { m.now = now } }

// WithMemorySize replaces the cap of 100,000 IDs.
func WithMemorySize(n int) MemoryOption { return func(m *Memory) { m.maxKeys = max(n, 1) } }

// NewMemory returns an in-process [ReplayCache].
func NewMemory(opts ...MemoryOption) *Memory {
	m := &Memory{now: time.Now, maxKeys: memoryKeys, keys: map[[32]byte]*list.Element{}, lru: list.New()}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Spend implements [ReplayCache].
func (m *Memory) Spend(_ context.Context, key [32]byte, until time.Time) (bool, error) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropExpired(now)
	if el, ok := m.keys[key]; ok {
		if e, ok := el.Value.(*replayEntry); ok && e.until.After(now) {
			return false, nil
		}
		m.remove(el)
	}
	if m.lru.Len() >= m.maxKeys {
		m.remove(m.lru.Back())
	}
	m.keys[key] = m.lru.PushFront(&replayEntry{key: key, until: until})
	return true, nil
}

// dropExpired removes expired IDs from the old end of the list. The caller
// holds m.mu.
func (m *Memory) dropExpired(now time.Time) {
	for el := m.lru.Back(); el != nil; el = m.lru.Back() {
		if e, ok := el.Value.(*replayEntry); ok && e.until.After(now) {
			return
		}
		m.remove(el)
	}
}

// remove deletes el. The caller holds m.mu.
func (m *Memory) remove(el *list.Element) {
	m.lru.Remove(el)
	if e, ok := el.Value.(*replayEntry); ok {
		delete(m.keys, e.key)
	}
}

// Len returns how many IDs m holds.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lru.Len()
}
