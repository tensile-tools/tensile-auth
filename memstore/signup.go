package memstore

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.SignupStore = (*Store)(nil)

// InsertSignup implements [auth.SignupStore].
func (s *Store) InsertSignup(_ context.Context, a auth.Agent, c auth.SignupClaim, rec auth.SessionRecord, maxUnclaimed int, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.agents[a.ID]; dup {
		return fmt.Errorf("%w: agent %s", errDuplicate, a.ID)
	}
	if _, dup := s.byCode[c.CodeHash]; dup {
		return fmt.Errorf("%w: claim code", errDuplicate)
	}
	if _, dup := s.sessions[rec.ID]; dup {
		return fmt.Errorf("%w: session %s", errDuplicate, rec.ID)
	}
	unclaimed := 0
	for _, x := range s.agents {
		if x.Unclaimed() {
			unclaimed++
		}
	}
	if unclaimed >= maxUnclaimed {
		return auth.ErrQuotaExceeded
	}
	a.Scopes = slices.Clone(a.Scopes)
	s.agents[a.ID] = &a
	s.signups[a.ID] = c
	s.byCode[c.CodeHash] = a.ID
	if err := s.insertSession(&rec); err != nil {
		delete(s.agents, a.ID)
		delete(s.signups, a.ID)
		delete(s.byCode, c.CodeHash)
		return err
	}
	s.appendEvent(ev)
	return nil
}

// AgentByClaimCode implements [auth.SignupStore].
func (s *Store) AgentByClaimCode(_ context.Context, code [32]byte) (auth.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byCode[code]
	if !ok || s.agents[id] == nil || !s.agents[id].Unclaimed() {
		return auth.Agent{}, auth.ErrNotFound
	}
	return cloneAgent(s.agents[id]), nil
}

// ClaimAgent implements [auth.SignupStore].
func (s *Store) ClaimAgent(_ context.Context, code [32]byte, c auth.Claim, rec auth.SessionRecord, ev auth.Event) (auth.Agent, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byCode[code]
	if !ok {
		return auth.Agent{}, 0, auth.ErrNotFound
	}
	a := s.agents[id]
	if a == nil || !a.Unclaimed() || !a.DisabledAt.IsZero() || !a.ClaimBy.After(c.At) {
		return auth.Agent{}, 0, auth.ErrNotFound
	}
	if _, dup := s.sessions[rec.ID]; dup {
		return auth.Agent{}, 0, fmt.Errorf("%w: session %s", errDuplicate, rec.ID)
	}
	if rec.Parent != "" {
		if p, ok := s.sessions[rec.Parent]; !ok || !p.RevokedAt.IsZero() {
			return auth.Agent{}, 0, auth.ErrParentInactive
		}
	}
	if c.MaxOwned > 0 && s.ownedAgents(c.Owner) >= c.MaxOwned {
		return auth.Agent{}, 0, auth.ErrQuotaExceeded
	}
	claim := s.signups[id]
	a.Owner, a.Scopes, a.ClaimedAt = c.Owner, slices.Clone(c.Scopes), c.At
	delete(s.signups, id)
	delete(s.byCode, code)
	ev.Agent, ev.Count = id, s.revokeFrom(s.agentSessions(id), c.At)
	rec.Agent, rec.CurrentHash = id, claim.PickupHash
	if err := s.insertSession(&rec); err != nil {
		return auth.Agent{}, 0, err // unreachable: every check above passed
	}
	s.appendEvent(ev)
	return cloneAgent(a), ev.Count, nil
}

// ExpireUnclaimed implements [auth.SignupStore].
func (s *Store) ExpireUnclaimed(_ context.Context, now time.Time, limit int, ev auth.Event) ([]auth.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []*auth.Agent
	for _, a := range s.agents {
		if a.Unclaimed() && !a.ClaimBy.After(now) {
			due = append(due, a)
		}
	}
	slices.SortFunc(due, func(x, y *auth.Agent) int {
		return cmp.Or(x.ClaimBy.Compare(y.ClaimBy), cmp.Compare(x.ID, y.ID))
	})
	out := make([]auth.Event, 0, min(len(due), limit))
	for _, a := range due[:min(len(due), limit)] {
		e := ev
		e.Agent = a.ID
		for _, id := range s.agentSessions(a.ID) {
			s.deleteSession(id)
			e.Count++
		}
		delete(s.byCode, s.signups[a.ID].CodeHash)
		delete(s.signups, a.ID)
		delete(s.agents, a.ID)
		s.appendEvent(e)
		out = append(out, e)
	}
	return out, nil
}

// DeleteSignup implements [auth.SignupStore].
func (s *Store) DeleteSignup(_ context.Context, code [32]byte, ev auth.Event) (auth.Agent, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byCode[code]
	a := s.agents[id]
	if !ok || a == nil || !a.Unclaimed() {
		return auth.Agent{}, 0, auth.ErrNotFound
	}
	ev.Agent = id
	for _, sid := range s.agentSessions(id) {
		s.deleteSession(sid)
		ev.Count++
	}
	delete(s.byCode, code)
	delete(s.signups, id)
	delete(s.agents, id)
	s.appendEvent(ev)
	return cloneAgent(a), ev.Count, nil
}

// agentSessions returns the IDs of every session of the agent. The caller
// holds s.mu.
func (s *Store) agentSessions(id auth.AgentID) []auth.SessionID {
	var out []auth.SessionID
	for sid, r := range s.sessions {
		if r.Agent == id {
			out = append(out, sid)
		}
	}
	return out
}
