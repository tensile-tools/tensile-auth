package auth

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// Default and maximum page sizes for [Service.Users] and
// [Service.Agents].
const (
	defaultListLimit = 100
	maxListLimit     = 1000
)

func listLimit(n int) (int, error) {
	switch {
	case n < 0:
		return 0, fmt.Errorf("%w: negative Limit", ErrInvalidInput)
	case n == 0:
		return defaultListLimit, nil
	default:
		return min(n, maxListLimit), nil
	}
}

// Users returns a summary of every user who has a stored session or owns
// an agent, ordered by ID. A zero Limit means 100; the maximum is 1,000. To
// page, pass the last user's ID as f.After.
//
// The library knows users only through their sessions and agents, so a
// user whose sessions were all pruned and who owns no agent is absent. The
// application's own user directory is the source of truth for accounts.
func (s *Service) Users(ctx context.Context, f UserFilter) ([]UserSummary, error) {
	limit, err := listLimit(f.Limit)
	if err != nil {
		return nil, err
	}
	f.Limit = limit
	out, err := s.store.ListUsers(ctx, f, s.now())
	if err != nil {
		return nil, storeErr("list users", err)
	}
	return out, nil
}

// User returns the summary of one user, or ErrNotFound when the user has
// no stored session and owns no agent.
func (s *Service) User(ctx context.Context, u UserID) (UserSummary, error) {
	if err := validateID("user", string(u)); err != nil {
		return UserSummary{}, err
	}
	// ListUsers after the largest ID smaller than u can't be expressed,
	// so build the summary from the user's own rows.
	recs, err := s.store.ListSessions(ctx, u)
	if err != nil {
		return UserSummary{}, storeErr("list sessions", err)
	}
	now := s.now()
	sum := UserSummary{User: u}
	for i := range recs {
		r := &recs[i]
		if r.RevokedAt.IsZero() && now.Before(r.ExpiresAt) {
			sum.LiveSessions++
		}
		if r.LastSeenAt.After(sum.LastSeenAt) {
			sum.LastSeenAt = r.LastSeenAt
		}
	}
	enabled, owned, err := countAgents(ctx, s.store, u)
	if err != nil {
		return UserSummary{}, err
	}
	sum.Agents = enabled
	if len(recs) == 0 && owned == 0 {
		return UserSummary{}, ErrNotFound
	}
	return sum, nil
}

// Agents returns agents ordered by ID, owned by f.Owner when it's set, or
// only unclaimed ones when f.Unclaimed is set. A
// zero Limit means 100; the maximum is 1,000. To page, pass the last
// agent's ID as f.After.
func (s *Service) Agents(ctx context.Context, f AgentFilter) ([]Agent, error) {
	if f.Unclaimed && f.Owner != "" {
		return nil, fmt.Errorf("%w: an unclaimed agent has no Owner", ErrInvalidInput)
	}
	limit, err := listLimit(f.Limit)
	if err != nil {
		return nil, err
	}
	f.Limit = limit
	out, err := s.store.ListAgents(ctx, f)
	if err != nil {
		return nil, storeErr("list agents", err)
	}
	return out, nil
}

// Counts returns totals for an admin overview, with EventsSince counting
// the audit events of the last window. window must be positive.
func (s *Service) Counts(ctx context.Context, window time.Duration) (Counts, error) {
	if window <= 0 {
		return Counts{}, fmt.Errorf("%w: window must be positive", ErrInvalidInput)
	}
	now := s.now()
	c, err := s.store.Counts(ctx, now, now.Add(-window))
	if err != nil {
		return Counts{}, storeErr("count", err)
	}
	return c, nil
}

// Agent returns the agent with the given ID, or ErrNotFound.
func (s *Service) Agent(ctx context.Context, id AgentID) (Agent, error) {
	if err := validateID("agent", string(id)); err != nil {
		return Agent{}, err
	}
	a, err := s.store.Agent(ctx, id)
	if err != nil {
		return Agent{}, storeErr("load agent", err)
	}
	a.Scopes = slices.Clone(a.Scopes)
	return a, nil
}

// SessionState says whether a session can still be used.
type SessionState string

// Session states, in the order [SessionInfo.State] checks them.
const (
	SessionRevoked SessionState = "revoked"
	SessionExpired SessionState = "expired"
	SessionIdle    SessionState = "idle"
	SessionLive    SessionState = "live"
)

// State reports whether the session is revoked, past its absolute expiry,
// idle for longer than its IdleTimeout, or live, at now. It matches the
// checks of [Service.Authenticate].
func (i *SessionInfo) State(now time.Time) SessionState {
	switch {
	case !i.RevokedAt.IsZero():
		return SessionRevoked
	case !now.Before(i.ExpiresAt):
		return SessionExpired
	case i.IdleTimeout > 0 && now.Sub(i.LastSeenAt) >= i.IdleTimeout:
		return SessionIdle
	default:
		return SessionLive
	}
}
