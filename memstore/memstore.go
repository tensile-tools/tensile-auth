// Package memstore is an in-memory [auth.Store] for tests, examples and
// single-process tools. Data is lost when the process exits.
package memstore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	auth "tensile.tools/auth"
)

var errDuplicate = errors.New("memstore: duplicate id")

// Store is safe for concurrent use. Every method holds one lock for its
// whole duration, which makes each operation atomic.
type Store struct {
	mu       sync.Mutex
	sessions map[auth.SessionID]*auth.SessionRecord
	byHash   map[[32]byte]hashRef
	hashes   map[auth.SessionID][][32]byte // every hash ever issued, for cleanup
	children map[auth.SessionID][]auth.SessionID
	agents   map[auth.AgentID]*auth.Agent
	signups  map[auth.AgentID]auth.SignupClaim // claim state of unclaimed agents
	byCode   map[[32]byte]auth.AgentID
	events   []auth.Event
	// chain lists sealed events' Seq in chain order, and chainHead is the
	// last link.
	chain     []int64
	chainHead auth.ChainHead
	// override is the signup override and overrideVersion its version.
	override        auth.SignupOverride
	overrideVersion int64
	f               *factors // created on first use
	devices         map[[32]byte]*auth.DeviceCode
	identities      map[identityKey]auth.IdentityRecord
	emails          map[string]auth.EmailRecord // by normalized address
	passwords       map[auth.UserID]auth.PasswordRecord
}

type hashRef struct {
	id    auth.SessionID
	match auth.HashMatch
}

var _ auth.Store = (*Store)(nil)

// New returns an empty Store.
func New() *Store {
	return &Store{
		sessions: map[auth.SessionID]*auth.SessionRecord{},
		byHash:   map[[32]byte]hashRef{},
		hashes:   map[auth.SessionID][][32]byte{},
		children: map[auth.SessionID][]auth.SessionID{},
		agents:   map[auth.AgentID]*auth.Agent{},
		signups:  map[auth.AgentID]auth.SignupClaim{},
		byCode:   map[[32]byte]auth.AgentID{},
	}
}

// InsertSession implements [auth.Store].
func (s *Store) InsertSession(_ context.Context, r auth.SessionRecord, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.insertSession(&r); err != nil {
		return err
	}
	s.appendEvent(ev)
	return nil
}

// insertSession checks and stores r. The caller holds s.mu.
func (s *Store) insertSession(r *auth.SessionRecord) error {
	if _, dup := s.sessions[r.ID]; dup {
		return fmt.Errorf("%w: session %s", errDuplicate, r.ID)
	}
	if r.Parent != "" {
		p, ok := s.sessions[r.Parent]
		if !ok || !p.RevokedAt.IsZero() {
			return auth.ErrParentInactive
		}
	}
	if r.Agent != "" {
		a, ok := s.agents[r.Agent]
		if !ok || !a.DisabledAt.IsZero() {
			return auth.ErrAgentInactive
		}
	}
	rec := cloneRecord(r)
	s.sessions[r.ID] = &rec
	s.byHash[r.CurrentHash] = hashRef{id: r.ID, match: auth.MatchCurrent}
	s.hashes[r.ID] = [][32]byte{r.CurrentHash}
	if r.Parent != "" {
		s.children[r.Parent] = append(s.children[r.Parent], r.ID)
	}
	return nil
}

// appendEvent assigns the next Seq and stores ev. The caller holds s.mu.
func (s *Store) appendEvent(ev auth.Event) {
	ev.Seq = int64(len(s.events)) + 1
	ev.Methods = slices.Clone(ev.Methods)
	s.events = append(s.events, ev)
}

// RecordEvent implements [auth.Store].
func (s *Store) RecordEvent(_ context.Context, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendEvent(ev)
	return nil
}

// SessionByHash implements [auth.Store].
func (s *Store) SessionByHash(_ context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref, ok := s.byHash[h]
	if !ok {
		return auth.SessionRecord{}, 0, auth.ErrNotFound
	}
	return cloneRecord(s.sessions[ref.id]), ref.match, nil
}

// Touch implements [auth.Store].
func (s *Store) Touch(_ context.Context, id auth.SessionID, seen time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.sessions[id]
	if !ok {
		return auth.ErrNotFound
	}
	if seen.After(r.LastSeenAt) {
		r.LastSeenAt = seen
	}
	return nil
}

// SwapToken implements [auth.Store].
func (s *Store) SwapToken(_ context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.sessions[id]
	if !ok {
		return auth.ErrNotFound
	}
	if r.CurrentHash != sw.Old {
		return auth.ErrRotateConflict
	}
	old, next := sw.Old, sw.Next
	if r.PreviousHash != ([32]byte{}) {
		s.byHash[r.PreviousHash] = hashRef{id: id, match: auth.MatchRetired}
	}
	s.byHash[old] = hashRef{id: id, match: auth.MatchPrevious}
	s.byHash[next] = hashRef{id: id, match: auth.MatchCurrent}
	s.hashes[id] = append(s.hashes[id], next)
	r.PreviousHash, r.PreviousValidUntil, r.CurrentHash = old, sw.GraceUntil, next
	r.PreviousAuthenticatedAt, r.PreviousMethods = r.AuthenticatedAt, slices.Clone(r.Methods)
	if !sw.At.IsZero() {
		r.RotatedAt = sw.At
	}
	if !sw.AuthenticatedAt.IsZero() {
		r.AuthenticatedAt = sw.AuthenticatedAt
	}
	if sw.Methods != nil {
		r.Methods = slices.Clone(sw.Methods)
	}
	s.appendEvent(ev)
	return nil
}

// RevokeTree implements [auth.Store].
func (s *Store) RevokeTree(_ context.Context, root auth.SessionID, ev auth.Event) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.sessions[root]
	if !ok {
		return 0, auth.ErrNotFound
	}
	if ev.User == "" {
		ev.User = r.User
	}
	ev.Count = s.revokeFrom([]auth.SessionID{root}, ev.At)
	s.appendEvent(ev)
	return ev.Count, nil
}

// RevokeUser implements [auth.Store].
func (s *Store) RevokeUser(_ context.Context, u auth.UserID, ev auth.Event) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var queue []auth.SessionID
	for id, r := range s.sessions {
		if r.User == u {
			queue = append(queue, id)
		}
	}
	ev.Count = s.revokeFrom(queue, ev.At)
	s.appendEvent(ev)
	return ev.Count, nil
}

// RevokeAgent implements [auth.Store].
func (s *Store) RevokeAgent(_ context.Context, id auth.AgentID, ev auth.Event) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[id]
	if !ok {
		return 0, auth.ErrNotFound
	}
	if a.DisabledAt.IsZero() {
		a.DisabledAt = ev.At
	}
	if ev.User == "" {
		ev.User = a.Owner
	}
	var queue []auth.SessionID
	for sid, r := range s.sessions {
		if r.Agent == id {
			queue = append(queue, sid)
		}
	}
	ev.Count = s.revokeFrom(queue, ev.At)
	s.appendEvent(ev)
	return ev.Count, nil
}

// revokeFrom revokes the given sessions and all their descendants. The
// caller holds s.mu.
func (s *Store) revokeFrom(queue []auth.SessionID, at time.Time) int {
	n := 0
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if r := s.sessions[id]; r != nil && r.RevokedAt.IsZero() {
			r.RevokedAt = at
			n++
		}
		queue = append(queue, s.children[id]...)
	}
	return n
}

// InsertAgent implements [auth.Store].
func (s *Store) InsertAgent(_ context.Context, a auth.Agent, maxOwned int, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.agents[a.ID]; dup {
		return fmt.Errorf("%w: agent %s", errDuplicate, a.ID)
	}
	if maxOwned > 0 && s.ownedAgents(a.Owner) >= maxOwned {
		return auth.ErrQuotaExceeded
	}
	a.Scopes = slices.Clone(a.Scopes)
	s.agents[a.ID] = &a
	s.appendEvent(ev)
	return nil
}

// ownedAgents returns how many enabled agents u owns. The caller holds
// s.mu.
func (s *Store) ownedAgents(u auth.UserID) int {
	n := 0
	for _, a := range s.agents {
		if a.Owner == u && a.DisabledAt.IsZero() {
			n++
		}
	}
	return n
}

// Agent implements [auth.Store].
func (s *Store) Agent(_ context.Context, id auth.AgentID) (auth.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[id]
	if !ok {
		return auth.Agent{}, auth.ErrNotFound
	}
	return cloneAgent(a), nil
}

func cloneAgent(a *auth.Agent) auth.Agent {
	out := *a
	out.Scopes = slices.Clone(a.Scopes)
	return out
}

// ListSessions implements [auth.Store]. Results are ordered by creation time.
func (s *Store) ListSessions(_ context.Context, u auth.UserID) ([]auth.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.SessionRecord
	for _, r := range s.sessions {
		if r.User == u {
			out = append(out, cloneRecord(r))
		}
	}
	slices.SortFunc(out, func(a, b auth.SessionRecord) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// DeleteExpired implements [auth.Store].
func (s *Store) DeleteExpired(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.sessions {
		if !r.ExpiresAt.Before(before) {
			continue
		}
		s.deleteSession(id)
		n++
	}
	return n, nil
}

// deleteSession deletes a session and its token hashes. The caller holds
// s.mu.
func (s *Store) deleteSession(id auth.SessionID) {
	for _, h := range s.hashes[id] {
		delete(s.byHash, h)
	}
	delete(s.hashes, id)
	delete(s.children, id)
	delete(s.sessions, id)
}

// ListEvents implements [auth.Store].
func (s *Store) ListEvents(_ context.Context, f auth.EventFilter) ([]auth.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.Event
	match := func(e *auth.Event) bool {
		return e.Seq > f.AfterSeq && (f.BeforeSeq <= 0 || e.Seq < f.BeforeSeq) &&
			(f.User == "" || e.User == f.User) && (f.Agent == "" || e.Agent == f.Agent) &&
			(f.Actor == "" || e.Actor.User == f.Actor) &&
			(len(f.Kinds) == 0 || slices.Contains(f.Kinds, e.Kind))
	}
	for i := range s.events {
		j := i
		if f.Descending {
			j = len(s.events) - 1 - i
		}
		e := s.events[j]
		if !match(&e) {
			continue
		}
		e.Methods = slices.Clone(e.Methods)
		out = append(out, e)
		if len(out) == f.Limit {
			break
		}
	}
	return out, nil
}

// ListUsers implements [auth.Store].
func (s *Store) ListUsers(_ context.Context, f auth.UserFilter, now time.Time) ([]auth.UserSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byUser := map[auth.UserID]*auth.UserSummary{}
	get := func(u auth.UserID) *auth.UserSummary {
		if sum, ok := byUser[u]; ok {
			return sum
		}
		sum := &auth.UserSummary{User: u}
		byUser[u] = sum
		return sum
	}
	for _, r := range s.sessions {
		if r.User <= f.After {
			continue
		}
		sum := get(r.User)
		if r.RevokedAt.IsZero() && now.Before(r.ExpiresAt) {
			sum.LiveSessions++
		}
		if r.LastSeenAt.After(sum.LastSeenAt) {
			sum.LastSeenAt = r.LastSeenAt
		}
	}
	for _, a := range s.agents {
		if a.Owner <= f.After {
			continue
		}
		sum := get(a.Owner)
		if a.DisabledAt.IsZero() {
			sum.Agents++
		}
	}
	out := make([]auth.UserSummary, 0, len(byUser))
	for _, sum := range byUser {
		out = append(out, *sum)
	}
	slices.SortFunc(out, func(a, b auth.UserSummary) int { return cmp.Compare(a.User, b.User) })
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// ListAgents implements [auth.Store].
func (s *Store) ListAgents(_ context.Context, f auth.AgentFilter) ([]auth.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.Agent
	for _, a := range s.agents {
		if a.ID > f.After && (f.Owner == "" || a.Owner == f.Owner) && (!f.Unclaimed || a.Owner == "") &&
			(!f.Disabled || !a.DisabledAt.IsZero()) {
			c := *a
			c.Scopes = slices.Clone(a.Scopes)
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b auth.Agent) int { return cmp.Compare(a.ID, b.ID) })
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// Counts implements [auth.Store].
func (s *Store) Counts(_ context.Context, now, since time.Time) (auth.Counts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c auth.Counts
	users := map[auth.UserID]bool{}
	for _, r := range s.sessions {
		if r.User != "" {
			users[r.User] = true
		}
		if r.RevokedAt.IsZero() && now.Before(r.ExpiresAt) {
			c.LiveSessions++
		}
	}
	for _, a := range s.agents {
		if a.Owner != "" {
			users[a.Owner] = true
		}
		switch {
		case !a.DisabledAt.IsZero():
			c.DisabledAgents++
		case a.Owner == "":
			c.UnclaimedAgents++
		default:
			c.ActiveAgents++
		}
	}
	c.Users = len(users)
	for i := range s.events {
		if !s.events[i].At.Before(since) {
			c.EventsSince++
		}
	}
	return c, nil
}

// SealEvents implements [auth.Store].
func (s *Store) SealEvents(_ context.Context, limit int,
	seal func(head auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error),
) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var evs []auth.Event
	for i := range s.events {
		if s.events[i].Pos == 0 {
			e := s.events[i]
			e.Methods = slices.Clone(e.Methods)
			evs = append(evs, e)
			if len(evs) == limit {
				break
			}
		}
	}
	if len(evs) == 0 {
		return 0, nil
	}
	links, err := seal(s.chainHead, evs)
	if err != nil {
		return 0, err
	}
	for _, l := range links {
		e := &s.events[l.Seq-1]
		e.Pos, e.Hash = l.Pos, l.Hash
		s.chain = append(s.chain, l.Seq)
		s.chainHead = auth.ChainHead{Pos: l.Pos, Hash: l.Hash}
	}
	return len(links), nil
}

// ChainEvents implements [auth.Store].
func (s *Store) ChainEvents(_ context.Context, after int64, limit int) ([]auth.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.Event
	for _, seq := range s.chain {
		e := s.events[seq-1]
		if e.Pos > after {
			e.Methods = slices.Clone(e.Methods)
			out = append(out, e)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func cloneRecord(r *auth.SessionRecord) auth.SessionRecord {
	out := *r
	out.Scopes = slices.Clone(r.Scopes)
	out.Methods = slices.Clone(r.Methods)
	out.PreviousMethods = slices.Clone(r.PreviousMethods)
	return out
}
