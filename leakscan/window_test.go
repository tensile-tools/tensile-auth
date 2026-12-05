package leakscan

import (
	"testing"
	"time"
)

func TestWindowIsBoundedAndExpires(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	w := newWindow[int, string](time.Hour, 3)
	for i := range 3 {
		if !w.add(i, "v", t0) {
			t.Fatalf("add(%d) = false", i)
		}
	}
	if w.add(1, "again", t0) {
		t.Fatal("add of a present key = true")
	}
	// A fourth key evicts the oldest.
	w.add(3, "v", t0)
	if _, ok := w.get(0, t0); ok {
		t.Fatal("the oldest key survived a full window")
	}
	if v, ok := w.get(3, t0); !ok || v != "v" {
		t.Fatalf("get(3) = %q, %v", v, ok)
	}
	// Removing and re-adding a key keeps the new entry when the old
	// queue entry is dropped.
	w.remove(1)
	w.add(1, "new", t0.Add(time.Minute))
	w.add(4, "v", t0.Add(time.Minute)) // evicts 2, then the stale 1
	if v, ok := w.get(1, t0.Add(time.Minute)); !ok || v != "new" {
		t.Fatalf("re-added key = %q, %v; want new", v, ok)
	}
	// Entries expire after the period.
	if _, ok := w.get(3, t0.Add(time.Hour)); ok {
		t.Fatal("key 3 outlived the period")
	}
	if _, ok := w.get(1, t0.Add(time.Hour)); !ok {
		t.Fatal("key 1, added later, expired early")
	}
	// Removals can't grow the queue without bound.
	for i := range 100 {
		w.remove(1)
		w.add(1, "v", t0.Add(time.Hour))
		if len(w.order) > 2*w.max {
			t.Fatalf("after %d removals the queue holds %d entries", i, len(w.order))
		}
	}
}
