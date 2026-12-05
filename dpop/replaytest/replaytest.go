// Package replaytest is a conformance suite for [dpop.ReplayCache]
// implementations. Every cache in this module passes it:
//
//	func TestReplayConformance(t *testing.T) {
//		replaytest.Run(t, func(t *testing.T) dpop.ReplayCache { return newCache(t) })
//	}
//
// The tests use the real clock, because shared caches may read the time
// from their server. Each test uses its own keys, so a cache may keep
// state between tests.
package replaytest

import (
	"crypto/sha256"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tensile.tools/auth/dpop"
)

// Run runs every conformance test against caches from newCache.
func Run(t *testing.T, newCache func(t *testing.T) dpop.ReplayCache) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, dpop.ReplayCache)
	}{
		{"SecondSpendIsAReplay", testSecondSpend},
		{"KeysAreIndependent", testKeysAreIndependent},
		{"ExpiredKeysAreFreshAgain", testExpired},
		{"ConcurrentSpendsHaveOneWinner", testConcurrent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newCache(t))
		})
	}
}

// keyFor returns a key no earlier run used, since shared caches keep
// state.
func keyFor(t *testing.T, suffix string) [32]byte {
	return sha256.Sum256([]byte(t.Name() + "/" + strconv.FormatInt(time.Now().UnixNano(), 36) + "/" + suffix))
}

func spend(t *testing.T, c dpop.ReplayCache, key [32]byte, until time.Time) bool {
	t.Helper()
	fresh, err := c.Spend(t.Context(), key, until)
	if err != nil {
		t.Fatalf("Spend: %v", err)
	}
	return fresh
}

func testSecondSpend(t *testing.T, c dpop.ReplayCache) {
	k := keyFor(t, "a")
	until := time.Now().Add(time.Minute)
	if !spend(t, c, k, until) {
		t.Fatal("first Spend isn't fresh")
	}
	if spend(t, c, k, until) {
		t.Fatal("second Spend is fresh")
	}
}

func testKeysAreIndependent(t *testing.T, c dpop.ReplayCache) {
	until := time.Now().Add(time.Minute)
	for i := range 10 {
		if !spend(t, c, keyFor(t, strconv.Itoa(i)), until) {
			t.Fatalf("key %d isn't fresh", i)
		}
	}
}

func testExpired(t *testing.T, c dpop.ReplayCache) {
	k := keyFor(t, "a")
	if !spend(t, c, k, time.Now().Add(200*time.Millisecond)) {
		t.Fatal("first Spend isn't fresh")
	}
	time.Sleep(500 * time.Millisecond)
	if !spend(t, c, k, time.Now().Add(time.Minute)) {
		t.Fatal("an expired key isn't fresh again")
	}
	if spend(t, c, k, time.Now().Add(time.Minute)) {
		t.Fatal("a key recorded again is fresh")
	}
}

func testConcurrent(t *testing.T, c dpop.ReplayCache) {
	k := keyFor(t, "a")
	until := time.Now().Add(time.Minute)
	var (
		wg      sync.WaitGroup
		winners atomic.Int32
	)
	for range 20 {
		wg.Go(func() {
			fresh, err := c.Spend(t.Context(), k, until)
			if err != nil {
				t.Error(err)
				return
			}
			if fresh {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if n := winners.Load(); n != 1 {
		t.Fatalf("%d concurrent Spends were fresh, want 1", n)
	}
}
