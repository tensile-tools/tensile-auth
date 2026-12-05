package leakscan

import (
	"sync"
	"time"
)

// window remembers keys for a fixed period, up to a fixed number. Every
// entry lives for the same period, so insertion order is expiry order,
// and a queue finds the expired ones. When it's full, it forgets the
// oldest entry.
type window[K comparable, V any] struct {
	period time.Duration
	max    int

	mu    sync.Mutex
	items map[K]windowItem[V]
	order []windowKey[K]
	gen   uint64
}

type windowItem[V any] struct {
	value V
	gen   uint64 // which add stored it
}

type windowKey[K comparable] struct {
	key   K
	until time.Time
	gen   uint64
}

func newWindow[K comparable, V any](period time.Duration, maxItems int) *window[K, V] {
	return &window[K, V]{period: period, max: maxItems, items: make(map[K]windowItem[V])}
}

// get returns the value for k, if it was added within the period.
func (w *window[K, V]) get(k K, now time.Time) (V, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.expire(now)
	it, ok := w.items[k]
	return it.value, ok
}

// add stores v for k unless k is already present, and reports whether it
// stored it.
func (w *window[K, V]) add(k K, v V, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.expire(now)
	if _, ok := w.items[k]; ok {
		return false
	}
	// Removed keys leave their queue entries behind, so the queue is
	// capped too.
	for (len(w.items) >= w.max || len(w.order) >= 2*w.max) && len(w.order) > 0 {
		w.drop()
	}
	w.gen++
	w.items[k] = windowItem[V]{value: v, gen: w.gen}
	w.order = append(w.order, windowKey[K]{key: k, until: now.Add(w.period), gen: w.gen})
	return true
}

// remove forgets k.
func (w *window[K, V]) remove(k K) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.items, k)
}

// expire drops the entries whose period ended.
func (w *window[K, V]) expire(now time.Time) {
	for len(w.order) > 0 && !now.Before(w.order[0].until) {
		w.drop()
	}
}

// drop removes the oldest queued entry. A key that was removed and added
// again has a later entry in the queue, so drop only deletes the map entry
// that the queued one created.
func (w *window[K, V]) drop() {
	head := w.order[0]
	w.order[0] = windowKey[K]{}
	w.order = w.order[1:]
	if it, ok := w.items[head.key]; ok && it.gen == head.gen {
		delete(w.items, head.key)
	}
	if len(w.order) == 0 {
		w.order = nil // let the backing array go
	}
}
