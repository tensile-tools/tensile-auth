package pgstore_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/ratelimit/limittest"
)

func newRateLimits(t *testing.T) *pgstore.RateLimits {
	t.Helper()
	pool := newPool(t)
	if err := pgstore.Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return pgstore.NewRateLimits(pool)
}

func TestRateLimitConformance(t *testing.T) {
	t.Parallel()
	limittest.Run(t, func(t *testing.T) ratelimit.Backend { return newRateLimits(t) })
}

func TestRateLimitPruneDeletesOnlyExpiredCounters(t *testing.T) {
	t.Parallel()
	r := newRateLimits(t)
	short := ratelimit.Limit{Rate: 100, Period: time.Second, Burst: 1} // expires in 10ms
	long := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	for i := range 5 {
		if _, err := r.Allow(t.Context(), "short-"+strconv.Itoa(i), short); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Allow(t.Context(), "long", long); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	n, err := r.Prune(t.Context())
	if err != nil || n != 5 {
		t.Fatalf("Prune = %d, %v; want 5", n, err)
	}
	if d, err := r.Allow(t.Context(), "long", long); err != nil || d == 0 {
		t.Fatalf("the unexpired counter was pruned: %v, %v", d, err)
	}
}
