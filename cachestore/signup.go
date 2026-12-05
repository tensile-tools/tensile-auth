package cachestore

import (
	"context"
	"time"

	auth "tensile.tools/auth"
)

// signups adds [auth.SignupStore] to a Store whose wrapped store has it.
// A claim, a sweep, and a deletion revoke or delete sessions, so they
// clear the cache.
type signups struct {
	c  *cache
	st auth.SignupStore
}

var _ auth.SignupStore = signups{}

// InsertSignup implements [auth.SignupStore] by passing through. The new
// session's token was never looked up, so no entry can be stale.
func (s signups) InsertSignup(ctx context.Context, a auth.Agent, c auth.SignupClaim, rec auth.SessionRecord, maxUnclaimed int, ev auth.Event) error {
	return s.st.InsertSignup(ctx, a, c, rec, maxUnclaimed, ev)
}

// ClaimAgent implements [auth.SignupStore] and clears the cache, because a
// claim revokes sessions.
func (s signups) ClaimAgent(ctx context.Context, code [32]byte, c auth.Claim, rec auth.SessionRecord, ev auth.Event) (auth.Agent, int, error) {
	a, n, err := s.st.ClaimAgent(ctx, code, c, rec, ev)
	s.c.Invalidate()
	return a, n, err
}

// ExpireUnclaimed implements [auth.SignupStore] and clears the cache,
// because expiry deletes sessions.
func (s signups) ExpireUnclaimed(ctx context.Context, now time.Time, limit int, ev auth.Event) ([]auth.Event, error) {
	evs, err := s.st.ExpireUnclaimed(ctx, now, limit, ev)
	s.c.Invalidate()
	return evs, err
}

// DeleteSignup implements [auth.SignupStore] and clears the cache, because
// it deletes sessions.
func (s signups) DeleteSignup(ctx context.Context, code [32]byte, ev auth.Event) (auth.Agent, int, error) {
	a, n, err := s.st.DeleteSignup(ctx, code, ev)
	s.c.Invalidate()
	return a, n, err
}

// AgentByClaimCode implements [auth.SignupStore]. It reads through, since
// it changes nothing.
func (s signups) AgentByClaimCode(ctx context.Context, code [32]byte) (auth.Agent, error) {
	return s.st.AgentByClaimCode(ctx, code)
}
