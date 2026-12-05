package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// waitFixture returns a human, the raw token of an agent session of
// theirs, and a pending approval that the agent asked for.
func waitFixture(t *testing.T, f *fixture) (human auth.Principal, agent string, req auth.Approval) {
	t.Helper()
	_, human = f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	tok, p := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	act := auth.Action{Kind: "repo.delete", Resource: "acme/api", Summary: "Delete acme/api"}
	req, err := f.svc.RequestApproval(t.Context(), p, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	return human, tok.Reveal(), req
}

// redeemWait is RedeemApprovalWait for req with the longest wait.
func redeemWait(ctx context.Context, f *fixture, agent string, req auth.Approval) error {
	_, err := f.svc.RedeemApprovalWait(ctx, agent, req.ID, req.Action, testNeed, auth.MaxApprovalWait)
	return err
}

// waitResult starts a RedeemApprovalWait in the background and returns
// the channel its error arrives on.
func waitResult(ctx context.Context, f *fixture, agent string, req auth.Approval) <-chan error {
	done := make(chan error, 1)
	go func() { done <- redeemWait(ctx, f, agent, req) }()
	return done
}

// within returns the error from done, or fails when none arrives in d.
func within(t *testing.T, done <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the wait didn't return within 5 seconds", what)
		return nil
	}
}

// waitOpen waits until s holds n approval waits.
func waitOpen(t *testing.T, s *auth.Service, n int) {
	t.Helper()
	for range 500 {
		if open, _ := auth.ApprovalWaitsForTest(s); open == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	open, _ := auth.ApprovalWaitsForTest(s)
	t.Fatalf("open waits = %d, want %d", open, n)
}

func TestApprovalWaitEndsAtTheDecision(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, req := waitFixture(t, f)
	var err error
	if _, err = f.svc.RedeemApprovalWait(ctx, agent, req.ID, req.Action, testNeed, 2*auth.MaxApprovalWait); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a wait over the maximum: err = %v", err)
	}
	if _, err = f.svc.RedeemApprovalWait(ctx, agent, req.ID, req.Action, testNeed, 0); !errors.Is(err, auth.ErrApprovalPending) {
		t.Fatalf("no wait: err = %v, want pending", err)
	}
	// The poll is far longer than the test: only the signal can wake it.
	auth.SetApprovalPollForTest(f.svc, time.Hour)
	done := waitResult(ctx, f, agent, req)
	waitOpen(t, f.svc, 1)
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	if err = within(t, done, "a grant"); err != nil {
		t.Fatalf("the wait after a grant: %v", err)
	}
	// The wait spent the approval: it runs once.
	if err = redeemNow(ctx, f, agent, req); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("a redeem after the wait: err = %v, want invalid", err)
	}
	if open, signals := auth.ApprovalWaitsForTest(f.svc); open != 0 || signals != 0 {
		t.Fatalf("after the wait: %d open, %d signals", open, signals)
	}

	// A denial ends the wait too.
	act := auth.Action{Kind: "repo.delete", Resource: "acme/web", Summary: "Delete acme/web"}
	p, err := f.svc.Authenticate(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := f.svc.RequestApproval(ctx, p, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	done = waitResult(ctx, f, agent, denied)
	waitOpen(t, f.svc, 1)
	if err = f.svc.Deny(ctx, human, denied.ID); err != nil {
		t.Fatal(err)
	}
	if err = within(t, done, "a denial"); !errors.Is(err, auth.ErrApprovalDenied) {
		t.Fatalf("the wait after a denial: err = %v, want denied", err)
	}
}

// TestApprovalWaitRunsOnceForConcurrentWaiters checks that two waits on
// one approval spend it once between them.
func TestApprovalWaitRunsOnceForConcurrentWaiters(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, req := waitFixture(t, f)
	var err error
	auth.SetApprovalPollForTest(f.svc, time.Hour)
	first := waitResult(ctx, f, agent, req)
	second := waitResult(ctx, f, agent, req)
	waitOpen(t, f.svc, 2)
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	ok := 0
	for _, done := range []<-chan error{first, second} {
		switch err := within(t, done, "concurrent waits"); {
		case err == nil:
			ok++
		case !errors.Is(err, auth.ErrApprovalInvalid):
			t.Fatalf("the losing wait: err = %v, want invalid", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d waits ran the approval, want 1", ok)
	}
}

// TestApprovalWaitEndsWithTheClient checks that a canceled wait returns at
// once and leaves the approval to redeem later.
func TestApprovalWaitEndsWithTheClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	human, agent, req := waitFixture(t, f)
	var err error
	auth.SetApprovalPollForTest(f.svc, time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	done := waitResult(ctx, f, agent, req)
	waitOpen(t, f.svc, 1)
	cancel()
	if err = within(t, done, "a disconnect"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled wait: err = %v", err)
	}
	if open, signals := auth.ApprovalWaitsForTest(f.svc); open != 0 || signals != 0 {
		t.Fatalf("after the disconnect: %d open, %d signals", open, signals)
	}
	if err = f.svc.Approve(t.Context(), human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	if err = redeemNow(t.Context(), f, agent, req); err != nil {
		t.Fatalf("a redeem after the canceled wait: %v", err)
	}
}

// TestApprovalWaitEndsAtExpiry checks that the store poll ends a wait when
// the approval expires, with no decision to signal it.
func TestApprovalWaitEndsAtExpiry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, agent, req := waitFixture(t, f)
	var err error
	auth.SetApprovalPollForTest(f.svc, 10*time.Millisecond)
	done := waitResult(ctx, f, agent, req)
	waitOpen(t, f.svc, 1)
	f.clock.Advance(auth.ApprovalTTL + time.Second)
	if err = within(t, done, "an expiry"); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("the wait after expiry: err = %v, want invalid", err)
	}
}

// TestApprovalWaitsAreBounded checks the limits per agent and in all: a
// wait over either returns pending at once.
func TestApprovalWaitsAreBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, agent, req := waitFixture(t, f)
	var err error
	auth.SetApprovalPollForTest(f.svc, time.Hour)
	auth.SetApprovalWaitLimitsForTest(f.svc, 2, 3)
	var wg sync.WaitGroup
	held := make(chan error, 3)
	for range 2 {
		wg.Go(func() { held <- redeemWait(ctx, f, agent, req) })
	}
	waitOpen(t, f.svc, 2)
	start := time.Now()
	if err = redeemWait(ctx, f, agent, req); !errors.Is(err, auth.ErrApprovalPending) || time.Since(start) > 2*time.Second {
		t.Fatalf("a third wait by one agent: err = %v after %v, want pending at once", err, time.Since(start))
	}
	// Another agent of the same person takes the last slot in all.
	_, second, req2 := waitFixture(t, f)
	wg.Go(func() { held <- redeemWait(ctx, f, second, req2) })
	waitOpen(t, f.svc, 3)
	start = time.Now()
	if err = redeemWait(ctx, f, second, req2); !errors.Is(err, auth.ErrApprovalPending) || time.Since(start) > 2*time.Second {
		t.Fatalf("a wait over the limit in all: err = %v after %v, want pending at once", err, time.Since(start))
	}
	cancel()
	wg.Wait()
	close(held)
	for err := range held {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("a held wait after the cancel: err = %v", err)
		}
	}
	waitOpen(t, f.svc, 0)
}

// redeemNow redeems req without waiting.
func redeemNow(ctx context.Context, f *fixture, agent string, req auth.Approval) error {
	_, err := f.svc.RedeemApprovalWait(ctx, agent, req.ID, req.Action, testNeed, 0)
	return err
}

// TestApprovalWaitChecksTheTokenAgain checks that an agent, or the
// session tree above it, revoked during a wait can't redeem: the wait
// returns ErrUnauthenticated and the approval stays unspent.
func TestApprovalWaitChecksTheTokenAgain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		revoke func(f *fixture, human auth.Principal, agent string) error
	}{
		{"agent", func(f *fixture, _ auth.Principal, agent string) error {
			p, err := f.svc.Authenticate(t.Context(), agent)
			if err != nil {
				return err
			}
			return f.svc.RevokeAgent(t.Context(), p.Agent)
		}},
		{"owner's session tree", func(f *fixture, human auth.Principal, _ string) error {
			return f.svc.Revoke(t.Context(), human.Session)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			ctx := t.Context()
			human, agent, req := waitFixture(t, f)
			// Only the poll can notice a revocation.
			auth.SetApprovalPollForTest(f.svc, 10*time.Millisecond)
			done := waitResult(ctx, f, agent, req)
			waitOpen(t, f.svc, 1)
			if err := tc.revoke(f, human, agent); err != nil {
				t.Fatal(err)
			}
			if err := within(t, done, "a revocation"); !errors.Is(err, auth.ErrUnauthenticated) {
				t.Fatalf("the wait after the revocation: err = %v, want unauthenticated", err)
			}
		})
	}

	// A grant that wakes the wait after the revocation spends nothing.
	f := newFixture(t)
	ctx := t.Context()
	_, alice := f.human(t, "alice", "repo")
	human, agent, req := waitFixture(t, f)
	auth.SetApprovalPollForTest(f.svc, time.Hour)
	done := waitResult(ctx, f, agent, req)
	waitOpen(t, f.svc, 1)
	if err := f.svc.Revoke(ctx, human.Session); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Approve(ctx, alice, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	if err := within(t, done, "a grant after a revocation"); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("the wait woken by a grant after the revocation: err = %v, want unauthenticated", err)
	}
	if a, err := f.svc.Approval(ctx, alice, req.ID); err != nil || a.State != auth.ApprovalApproved {
		t.Fatalf("the approval after the refused wait: %+v, %v; want it approved and unspent", a, err)
	}
}
