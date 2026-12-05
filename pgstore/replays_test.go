package pgstore_test

import (
	"context"
	"testing"
	"time"

	"tensile.tools/auth/dpop"
	"tensile.tools/auth/dpop/replaytest"
	"tensile.tools/auth/pgstore"
)

var _ dpop.ReplayCache = (*pgstore.ProofReplays)(nil)

func newProofReplays(t *testing.T) *pgstore.ProofReplays {
	t.Helper()
	pool := newPool(t)
	if err := pgstore.Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return pgstore.NewProofReplays(pool)
}

func TestProofReplayConformance(t *testing.T) {
	t.Parallel()
	replaytest.Run(t, func(t *testing.T) dpop.ReplayCache { return newProofReplays(t) })
}

func TestProofReplayPruneDeletesOnlyExpiredIDs(t *testing.T) {
	t.Parallel()
	r := newProofReplays(t)
	for i := range 5 {
		key := dpop.ReplayKey("jkt", "short-"+string(rune('a'+i)))
		if _, err := r.Spend(t.Context(), key, time.Now().Add(10*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	long := dpop.ReplayKey("jkt", "long")
	if _, err := r.Spend(t.Context(), long, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	n, err := r.Prune(t.Context())
	if err != nil || n != 5 {
		t.Fatalf("Prune = %d, %v; want 5", n, err)
	}
	if fresh, err := r.Spend(t.Context(), long, time.Now().Add(time.Hour)); err != nil || fresh {
		t.Fatalf("the unexpired ID was pruned: %v, %v", fresh, err)
	}
}
