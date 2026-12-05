package authroutes

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// fakeChain is a chainChecker whose checks answer the next error from
// results, on a clock the test moves.
type fakeChain struct {
	*chainChecker
	mu      sync.Mutex
	clock   time.Time
	results []error
	calls   atomic.Int32
	gate    chan struct{}
}

func newFakeChain(results ...error) *fakeChain {
	f := &fakeChain{clock: time.Date(2026, 12, 1, 14, 32, 0, 0, time.UTC), results: results}
	f.chainChecker = &chainChecker{
		now: func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock },
		verify: func(ctx context.Context) error {
			f.calls.Add(1)
			if f.gate != nil {
				<-f.gate
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			err := f.results[0]
			f.results = f.results[1:]
			return err
		},
		every: time.Minute, timeout: time.Second,
	}
	return f
}

func (f *fakeChain) advance(d time.Duration) { f.mu.Lock(); f.clock = f.clock.Add(d); f.mu.Unlock() }

// settle waits for a background check to finish.
func (f *fakeChain) settle() {
	f.chainChecker.mu.Lock()
	wait := f.inflight
	f.chainChecker.mu.Unlock()
	if wait != nil {
		<-wait
	}
}

// refresh moves the clock by d and runs one check to the end.
func (f *fakeChain) refresh(t *testing.T, d time.Duration) chainView {
	t.Helper()
	f.advance(d)
	f.state(t.Context())
	f.settle()
	return f.state(t.Context())
}

func TestACanceledRequestDoesntChangeTheChainState(t *testing.T) {
	t.Parallel()
	f := newFakeChain(nil, nil)
	// The request is canceled before the check runs; the check still
	// runs to the end, under a context the request can't cancel.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.state(ctx)
	f.settle()
	if v := f.state(t.Context()); v.State != chainVerified || v.VerifiedAt.IsZero() || v.LastFailed {
		t.Fatalf("after a canceled request: %+v, want verified", v)
	}
}

func TestAStoreErrorDoesntKeepVerifiedPastItsAge(t *testing.T) {
	t.Parallel()
	down := errors.New("store down")
	f := newFakeChain(nil, down, context.DeadlineExceeded, down)
	first := f.state(t.Context())
	if first.State != chainVerified {
		t.Fatalf("first check: %+v", first)
	}
	// A failed check shows next to the result that still counts.
	v := f.refresh(t, time.Minute)
	if v.State != chainVerified || !v.VerifiedAt.Equal(first.VerifiedAt) || !v.LastFailed || !v.CheckedAt.After(first.CheckedAt) {
		t.Fatalf("after one failed check: %+v", v)
	}
	f.refresh(t, time.Minute)
	// 3 intervals after the last verification, it no longer counts.
	if v = f.refresh(t, time.Minute); v.State != chainUnavailable || !v.VerifiedAt.IsZero() {
		t.Fatalf("3 intervals of failed checks: %+v, want unavailable", v)
	}
}

func TestTamperingWinsOverAnOlderVerification(t *testing.T) {
	t.Parallel()
	f := newFakeChain(nil, auth.ErrAuditTampered, errors.New("store down"), nil)
	f.state(t.Context())
	if v := f.refresh(t, time.Minute); v.State != chainTampered {
		t.Fatalf("after tampering: %+v, want tampered", v)
	}
	// A failed check doesn't clear it, and it doesn't age out.
	if v := f.refresh(t, 10*time.Minute); v.State != chainTampered || !v.LastFailed {
		t.Fatalf("after a failed check: %+v, want tampered", v)
	}
	// Only a later verification does.
	if v := f.refresh(t, time.Minute); v.State != chainVerified {
		t.Fatalf("after a verification: %+v, want verified", v)
	}
}

func TestAFailedFirstCheckIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newFakeChain(errors.New("store down"))
	if v := f.state(t.Context()); v.State != chainUnavailable || v.CheckedAt.IsZero() {
		t.Fatalf("after a failed first check: %+v, want unavailable", v)
	}
}

func TestOneChainCheckRunsAtATime(t *testing.T) {
	t.Parallel()
	f := newFakeChain(nil)
	f.gate = make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { f.state(t.Context()) })
	}
	time.Sleep(20 * time.Millisecond)
	close(f.gate)
	wg.Wait()
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("8 requests ran %d checks, want 1", n)
	}
}
