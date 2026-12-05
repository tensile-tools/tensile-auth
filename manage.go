package auth

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Needs that the ownership-checked management calls check. [WithNeeds]
// tightens them.
var (
	// NeedRevokeOwn is checked by [Service.RevokeOwn] and
	// [Service.RevokeOwnAgent]. Ending your own session or agent is safe
	// from any human session, including one in recovery mode.
	NeedRevokeOwn = Need{Action: "session.revoke_own", Assurance: AssuranceRecovering, Human: true}
	// NeedRevokeOthers is checked by [Service.RevokeOthers]. It refuses
	// recovery mode, so a stolen recovery code can't sign the person out
	// of the devices that could undo the recovery.
	NeedRevokeOthers = Need{Action: "session.revoke_others", Assurance: AssuranceSingle, Within: 10 * time.Minute, Human: true}
)

// RevokeOwn revokes one of by's own sessions, and everything delegated
// from it, after checking [NeedRevokeOwn]. It returns [ErrNotFound] for a
// session that doesn't exist or isn't by's, so it never confirms another
// account's session. The bare [Service.Revoke] is for administrators.
//
// A session in recovery mode may revoke only itself and what is
// delegated from it. For any other session it checks [NeedRevokeOthers],
// which refuses recovery mode, so a stolen recovery code can't sign the
// person out of the devices that could undo the recovery.
func (s *Service) RevokeOwn(ctx context.Context, by Principal, id SessionID) error {
	if err := s.Require(ctx, by, NeedRevokeOwn); err != nil {
		return err
	}
	recs, err := s.store.ListSessions(ctx, by.User)
	if err != nil {
		return storeErr("list sessions", err)
	}
	if !slices.ContainsFunc(recs, func(r SessionRecord) bool { return r.ID == id }) {
		return ErrNotFound
	}
	if by.Assurance() == AssuranceRecovering && !descendsFrom(recs, id, by.Session) {
		if err := s.Require(ctx, by, NeedRevokeOthers); err != nil {
			return err
		}
	}
	return s.Revoke(WithActor(ctx, by), id)
}

// descendsFrom reports whether session id is root or delegated from it,
// at any depth, in recs.
func descendsFrom(recs []SessionRecord, id, root SessionID) bool {
	parent := make(map[SessionID]SessionID, len(recs))
	for i := range recs {
		parent[recs[i].ID] = recs[i].Parent
	}
	for range len(recs) + 1 {
		if id == root {
			return true
		}
		next, ok := parent[id]
		if !ok || next == "" {
			return false
		}
		id = next
	}
	return false
}

// RevokeOthers revokes every human session, personal access token, and
// OAuth grant of by's account except by's own session and what is
// delegated from it, after checking [NeedRevokeOthers]. Agents keep
// working through sessions delegated from by's session. It returns how
// many sessions it revoked.
func (s *Service) RevokeOthers(ctx context.Context, by Principal) (int, error) {
	if err := s.Require(ctx, by, NeedRevokeOthers); err != nil {
		return 0, err
	}
	recs, err := s.store.ListSessions(ctx, by.User)
	if err != nil {
		return 0, storeErr("list sessions", err)
	}
	ctx = WithActor(ctx, by)
	now := s.now()
	n := 0
	for i := range recs {
		r := &recs[i]
		if r.ID == by.Session || r.Parent != "" || !r.RevokedAt.IsZero() || !now.Before(r.ExpiresAt) {
			continue
		}
		if err := s.Revoke(ctx, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}

// RevokeOwnAgent disables one of by's agents and revokes its sessions,
// after checking [NeedRevokeOwn]. It returns [ErrNotFound] for an agent
// that doesn't exist or belongs to someone else. The bare
// [Service.RevokeAgent] is for administrators.
func (s *Service) RevokeOwnAgent(ctx context.Context, by Principal, id AgentID) error {
	if err := s.Require(ctx, by, NeedRevokeOwn); err != nil {
		return err
	}
	a, err := s.store.Agent(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && a.Owner != by.User):
		return ErrNotFound
	case err != nil:
		return storeErr("read agent", err)
	}
	return s.RevokeAgent(WithActor(ctx, by), id)
}

// SessionFilter narrows [Service.ListSessions].
type SessionFilter struct {
	// Kinds keeps only these kinds. Empty keeps every kind.
	Kinds []SessionKind
	// Live keeps only sessions that aren't revoked or past their absolute
	// expiry.
	Live bool
	// Agent keeps only sessions of this agent.
	Agent AgentID
}

// ListSessions lists u's sessions that match f, oldest first.
func (s *Service) ListSessions(ctx context.Context, u UserID, f SessionFilter) ([]SessionInfo, error) {
	all, err := s.Sessions(ctx, u)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := all[:0]
	for i := range all {
		si := &all[i]
		switch {
		case len(f.Kinds) > 0 && !slices.Contains(f.Kinds, si.Kind):
		case f.Live && (!si.RevokedAt.IsZero() || !now.Before(si.ExpiresAt)):
		case f.Agent != "" && si.Agent != f.Agent:
		default:
			out = append(out, *si)
		}
	}
	slices.SortStableFunc(out, func(a, b SessionInfo) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}
