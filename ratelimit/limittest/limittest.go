// Package limittest is a conformance suite for [ratelimit.Backend]
// implementations. Every backend in this module passes it:
//
//	func TestConformance(t *testing.T) {
//		limittest.Run(t, func(t *testing.T) ratelimit.Backend { return newBackend(t) })
//	}
//
// The tests use the real clock, because shared backends read the time from
// their server. Each test uses its own keys, so a backend may keep state
// between tests.
package limittest

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/ratelimit"
)

// Run runs every conformance test against backends from newBackend.
func Run(t *testing.T, newBackend func(t *testing.T) ratelimit.Backend) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, ratelimit.Backend)
	}{
		{"BurstThenThrottle", testBurstThenThrottle},
		{"RecoversAfterRetryAfter", testRecovers},
		{"KeysAreIndependent", testKeysAreIndependent},
		{"ConcurrentAttemptsRespectTheBurst", testConcurrent},
		{"TargetsCountApartFromClients", testTargets},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newBackend(t))
		})
	}
}

// keys returns a key no earlier run used, since shared backends keep
// state.
func keyFor(t *testing.T, suffix string) string {
	return t.Name() + "/" + strconv.FormatInt(time.Now().UnixNano(), 36) + "/" + suffix
}

func attempt(t *testing.T, b ratelimit.Backend, key string, l ratelimit.Limit) time.Duration {
	t.Helper()
	d, err := b.Allow(t.Context(), key, l)
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	return d
}

func testBurstThenThrottle(t *testing.T, b ratelimit.Backend) {
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 3}
	k := keyFor(t, "a")
	for i := range 3 {
		if d := attempt(t, b, k, l); d != 0 {
			t.Fatalf("attempt %d of a burst of 3 waited %v", i+1, d)
		}
	}
	d := attempt(t, b, k, l)
	if d <= 59*time.Minute || d > time.Hour {
		t.Fatalf("fourth attempt: retry after %v, want about 1h", d)
	}
	// A throttled attempt isn't counted, so the wait doesn't grow.
	if d2 := attempt(t, b, k, l); d2 > d {
		t.Fatalf("a second throttled attempt waits %v, more than %v", d2, d)
	}
}

func testRecovers(t *testing.T, b ratelimit.Backend) {
	l := ratelimit.Limit{Rate: 10, Period: time.Second, Burst: 1}
	k := keyFor(t, "a")
	if d := attempt(t, b, k, l); d != 0 {
		t.Fatalf("first attempt waited %v", d)
	}
	d := attempt(t, b, k, l)
	if d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("second attempt: retry after %v, want at most 100ms", d)
	}
	time.Sleep(d + 20*time.Millisecond)
	if d := attempt(t, b, k, l); d != 0 {
		t.Fatalf("after waiting, the attempt still waits %v", d)
	}
}

func testKeysAreIndependent(t *testing.T, b ratelimit.Backend) {
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	a, c := keyFor(t, "a"), keyFor(t, "b")
	attempt(t, b, a, l)
	if d := attempt(t, b, a, l); d == 0 {
		t.Fatal("key a wasn't throttled after its burst")
	}
	if d := attempt(t, b, c, l); d != 0 {
		t.Fatalf("key b waited %v because of key a", d)
	}
}

func testConcurrent(t *testing.T, b ratelimit.Backend) {
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 5}
	k := keyFor(t, "a")
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			d, err := b.Allow(t.Context(), k, l)
			if err != nil {
				t.Errorf("Allow: %v", err)
				return
			}
			if d == 0 {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := allowed.Load(); n != 5 {
		t.Fatalf("40 concurrent attempts with a burst of 5: %d allowed", n)
	}
}

// testTargets runs a [ratelimit.Limiter] on the backend: attempts against
// one target from many clients share one counter, and don't use the
// clients' budgets.
func testTargets(t *testing.T, b ratelimit.Backend) {
	action := keyFor(t, "action")
	rule := ratelimit.Rule{
		PerClient: ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 2},
		PerTarget: ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 3},
	}
	lim, err := ratelimit.New(b, ratelimit.Rules{Actions: map[string]ratelimit.Rule{action: rule}})
	if err != nil {
		t.Fatal(err)
	}
	allow := func(a auth.Attempt) time.Duration {
		t.Helper()
		d, err := lim.Allow(context.Background(), a)
		if err != nil {
			t.Fatalf("Allow: %v", err)
		}
		return d
	}
	for i := range 3 {
		if d := allow(auth.Attempt{Action: action, Client: "c" + strconv.Itoa(i), Target: "0123abcd"}); d != 0 {
			t.Fatalf("target attempt %d waited %v", i+1, d)
		}
	}
	if d := allow(auth.Attempt{Action: action, Client: "c9", Target: "0123abcd"}); d == 0 {
		t.Fatal("the fourth attempt against the target from a new client wasn't throttled")
	}
	for i := range 2 {
		if d := allow(auth.Attempt{Action: action, Client: "c0"}); d != 0 {
			t.Fatalf("client attempt %d waited %v after target attempts", i+1, d)
		}
	}
	if d := allow(auth.Attempt{Action: action, Client: "c0", Target: "ffff"}); d != 0 {
		t.Fatalf("another target waited %v", d)
	}
}
