// Package storetest is the conformance suite for [auth.Store]
// implementations. Every store must pass it:
//
//	func TestConformance(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) auth.Store { return newStore(t) })
//	}
//
// The factory must return an empty store each time it is called.
package storetest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// Factory returns a new, empty store. Use t.Cleanup to release resources.
type Factory func(t *testing.T) auth.Store

var base = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// Run runs every conformance test against stores made by newStore.
func Run(t *testing.T, newStore Factory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, auth.Store)
	}{
		{"InsertAndFind", testInsertAndFind},
		{"UnknownHash", testUnknownHash},
		{"ReturnedRecordsAreCopies", testCopies},
		{"ParentMustBeLive", testParentMustBeLive},
		{"AgentMustBeEnabled", testAgentMustBeEnabled},
		{"SwapTokenIsCompareAndSwap", testSwapToken},
		{"ConcurrentSwapHasOneWinner", testConcurrentSwap},
		{"RevokeTreeCascades", testRevokeTree},
		{"DelegateRacingRevokeLeavesNoLiveChild", testDelegateRevokeRace},
		{"RevokeUserAndAgent", testRevokeUserAndAgent},
		{"RevokeAgentCascades", testRevokeAgentCascades},
		{"TouchIsMonotonic", testTouch},
		{"Agents", testAgents},
		{"ListSessions", testListSessions},
		{"DeleteExpired", testDeleteExpired},
		{"EventsAreRecorded", testEventsRecorded},
		{"FailedOperationsRecordNoEvent", testFailedOperationsRecordNothing},
		{"ListEventsFiltersAndPages", testListEventsPaging},
		{"SwapCarriesStepUp", testSwapCarriesStepUp},
		{"DeviceAndRotationRoundTrip", testDeviceAndRotation},
		{"ResourceRoundTrips", testResourceRoundTrips},
		{"EventFieldsAndKinds", testEventFieldsAndKinds},
		{"RecordedEventsKeepEveryField", testRecordEvent},
		{"SealEventsBuildsTheChain", testSealEvents},
		{"FailedSealStoresNothing", testFailedSeal},
		{"ConcurrentSealersShareOneChain", testConcurrentSeal},
		{"AppTokenKindsRoundTrip", testAppTokenKinds},
		{"RevokeUserEndsAppTokens", testRevokeUserEndsAppTokens},
		{"LeakRevocationKeepsItsSource", testLeakSource},
		{"EventsRecordTheActor", testEventsRecordTheActor},
		{"ListEventsNewestFirst", testListEventsNewestFirst},
		{"ListUsers", testListUsers},
		{"ListAgents", testListAgents},
		{"KeyBindingRoundTrips", testKeyBinding},
		{"AgentCapHolds", testAgentCap},
		{"ConcurrentAgentCapHolds", testConcurrentAgentCap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

var seq atomic.Int64

func event(kind auth.EventKind, at time.Time) auth.Event { return auth.Event{Kind: kind, At: at} }

func hashOf(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func newHash() [32]byte { return hashOf(fmt.Sprint("hash-", seq.Add(1))) }

func newRecord(user auth.UserID, parent *auth.SessionRecord) auth.SessionRecord {
	n := seq.Add(1)
	r := auth.SessionRecord{
		ID:              auth.SessionID(fmt.Sprint("ses_", n)),
		Kind:            auth.SessionHuman,
		User:            user,
		Scopes:          []string{"read", "write"},
		CreatedAt:       base.Add(time.Duration(n) * time.Millisecond),
		AuthenticatedAt: base,
		LastSeenAt:      base,
		IdleTimeout:     time.Hour,
		ExpiresAt:       base.Add(24 * time.Hour),
		CurrentHash:     newHash(),
	}
	if parent != nil {
		r.Kind = auth.SessionAgent
		r.Parent = parent.ID
		r.Depth = parent.Depth + 1
	}
	return r
}

func mustInsert(t *testing.T, s auth.Store, r *auth.SessionRecord) {
	t.Helper()
	if err := s.InsertSession(t.Context(), *r, event(auth.EventSessionStarted, base)); err != nil {
		t.Fatalf("InsertSession(%s): %v", r.ID, err)
	}
}

func mustFind(t *testing.T, s auth.Store, h [32]byte) (auth.SessionRecord, auth.HashMatch) {
	t.Helper()
	r, m, err := s.SessionByHash(t.Context(), h)
	if err != nil {
		t.Fatalf("SessionByHash: %v", err)
	}
	return r, m
}

func testInsertAndFind(t *testing.T, s auth.Store) {
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	got, m := mustFind(t, s, r.CurrentHash)
	if m != auth.MatchCurrent {
		t.Fatalf("match = %v, want MatchCurrent", m)
	}
	if got.ID != r.ID || got.User != r.User || got.Kind != r.Kind || !got.ExpiresAt.Equal(r.ExpiresAt) ||
		got.IdleTimeout != r.IdleTimeout || len(got.Scopes) != len(r.Scopes) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, r)
	}
}

func testUnknownHash(t *testing.T, s auth.Store) {
	if _, _, err := s.SessionByHash(t.Context(), newHash()); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if err := s.Touch(t.Context(), "ses_missing", base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Touch err = %v, want ErrNotFound", err)
	}
	if _, err := s.RevokeTree(t.Context(), "ses_missing", event(auth.EventSessionRevoked, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("RevokeTree err = %v, want ErrNotFound", err)
	}
}

func testCopies(t *testing.T, s auth.Store) {
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	r.Scopes[0] = "mutated-after-insert"
	got, _ := mustFind(t, s, r.CurrentHash)
	got.Scopes[0] = "mutated-after-read"
	again, _ := mustFind(t, s, r.CurrentHash)
	if again.Scopes[0] != "read" {
		t.Fatalf("store shares slices with callers: scopes = %v", again.Scopes)
	}
}

func testParentMustBeLive(t *testing.T, s auth.Store) {
	missing := newRecord("u1", nil)
	child := newRecord("u1", &missing)
	if err := s.InsertSession(t.Context(), child, event(auth.EventSessionStarted, base)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("missing parent: err = %v, want ErrParentInactive", err)
	}
	parent := newRecord("u1", nil)
	mustInsert(t, s, &parent)
	if _, err := s.RevokeTree(t.Context(), parent.ID, event(auth.EventSessionRevoked, base)); err != nil {
		t.Fatal(err)
	}
	child = newRecord("u1", &parent)
	if err := s.InsertSession(t.Context(), child, event(auth.EventSessionStarted, base)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("revoked parent: err = %v, want ErrParentInactive", err)
	}
}

func testAgentMustBeEnabled(t *testing.T, s auth.Store) {
	ctx := t.Context()
	parent := newRecord("u1", nil)
	mustInsert(t, s, &parent)
	child := newRecord("u1", &parent)
	child.Agent = "agt_missing"
	if err := s.InsertSession(ctx, child, event(auth.EventSessionStarted, base)); !errors.Is(err, auth.ErrAgentInactive) {
		t.Fatalf("missing agent: err = %v, want ErrAgentInactive", err)
	}
	a := auth.Agent{ID: "agt_1", Owner: "u1", Name: "bot", CreatedAt: base}
	if err := s.InsertAgent(ctx, a, 0, event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeAgent(ctx, a.ID, event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	child.Agent = a.ID
	if err := s.InsertSession(ctx, child, event(auth.EventSessionStarted, base)); !errors.Is(err, auth.ErrAgentInactive) {
		t.Fatalf("disabled agent: err = %v, want ErrAgentInactive", err)
	}
}

func testSwapToken(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	first, second, third := r.CurrentHash, newHash(), newHash()
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: newHash(), Next: second, GraceUntil: base}, event(auth.EventSessionRotated, base)); !errors.Is(err, auth.ErrRotateConflict) {
		t.Fatalf("wrong old hash: err = %v, want ErrRotateConflict", err)
	}
	grace := base.Add(10 * time.Second)
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: first, Next: second, GraceUntil: grace}, event(auth.EventSessionRotated, base)); err != nil {
		t.Fatalf("SwapToken: %v", err)
	}
	if _, m := mustFind(t, s, second); m != auth.MatchCurrent {
		t.Fatalf("new hash match = %v, want MatchCurrent", m)
	}
	got, m := mustFind(t, s, first)
	if m != auth.MatchPrevious || !got.PreviousValidUntil.Equal(grace) {
		t.Fatalf("old hash: match = %v, grace = %v; want MatchPrevious, %v", m, got.PreviousValidUntil, grace)
	}
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: second, Next: third, GraceUntil: grace}, event(auth.EventSessionRotated, base)); err != nil {
		t.Fatalf("second SwapToken: %v", err)
	}
	if _, m := mustFind(t, s, first); m != auth.MatchRetired {
		t.Fatalf("first hash after two swaps: match = %v, want MatchRetired", m)
	}
	if _, m := mustFind(t, s, second); m != auth.MatchPrevious {
		t.Fatalf("second hash after two swaps: match = %v, want MatchPrevious", m)
	}
}

func testConcurrentSwap(t *testing.T, s auth.Store) {
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	const n = 16
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			err := s.SwapToken(context.Background(), r.ID, auth.Swap{Old: r.CurrentHash, Next: newHash(), GraceUntil: base}, event(auth.EventSessionRotated, base))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrRotateConflict):
				conflicts.Add(1)
			default:
				t.Errorf("SwapToken: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != n-1 {
		t.Fatalf("wins = %d, conflicts = %d; want 1 and %d", wins.Load(), conflicts.Load(), n-1)
	}
}

func testRevokeTree(t *testing.T, s auth.Store) {
	ctx := t.Context()
	root := newRecord("u1", nil)
	mustInsert(t, s, &root)
	child := newRecord("u1", &root)
	mustInsert(t, s, &child)
	grandchild := newRecord("u1", &child)
	mustInsert(t, s, &grandchild)
	other := newRecord("u1", nil)
	mustInsert(t, s, &other)

	n, err := s.RevokeTree(ctx, child.ID, event(auth.EventSessionRevoked, base))
	if err != nil || n != 2 {
		t.Fatalf("RevokeTree(child) = %d, %v; want 2, nil", n, err)
	}
	for _, r := range []*auth.SessionRecord{&child, &grandchild} {
		if got, _ := mustFind(t, s, r.CurrentHash); got.RevokedAt.IsZero() {
			t.Fatalf("%s not revoked", r.ID)
		}
	}
	for _, r := range []*auth.SessionRecord{&root, &other} {
		if got, _ := mustFind(t, s, r.CurrentHash); !got.RevokedAt.IsZero() {
			t.Fatalf("%s revoked but was not in the tree", r.ID)
		}
	}
	if n, err := s.RevokeTree(ctx, root.ID, event(auth.EventSessionRevoked, base.Add(time.Second))); err != nil || n != 1 {
		t.Fatalf("RevokeTree(root) = %d, %v; want 1 (only root still live), nil", n, err)
	}
	if got, _ := mustFind(t, s, child.CurrentHash); !got.RevokedAt.Equal(base) {
		t.Fatalf("second revoke changed RevokedAt of an already revoked session: %v", got.RevokedAt)
	}
}

func testDelegateRevokeRace(t *testing.T, s auth.Store) {
	iterations := 300
	if testing.Short() {
		iterations = 50
	}
	for range iterations {
		parent := newRecord("u1", nil)
		mustInsert(t, s, &parent)
		child := newRecord("u1", &parent)
		var insertErr, revokeErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			insertErr = s.InsertSession(context.Background(), child, event(auth.EventSessionStarted, base))
		})
		wg.Go(func() {
			_, revokeErr = s.RevokeTree(context.Background(), parent.ID, event(auth.EventSessionRevoked, base))
		})
		wg.Wait()
		if revokeErr != nil {
			t.Fatalf("RevokeTree: %v", revokeErr)
		}
		switch {
		case errors.Is(insertErr, auth.ErrParentInactive):
		case insertErr != nil:
			t.Fatalf("InsertSession: %v", insertErr)
		default:
			if got, _ := mustFind(t, s, child.CurrentHash); got.RevokedAt.IsZero() {
				t.Fatal("live child under a revoked parent")
			}
		}
	}
}

func testRevokeUserAndAgent(t *testing.T, s auth.Store) {
	ctx := t.Context()
	if err := s.InsertAgent(ctx, auth.Agent{ID: "agt_a", Owner: "u1", Name: "a", CreatedAt: base}, 0, event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	u1 := newRecord("u1", nil)
	mustInsert(t, s, &u1)
	agentSession := newRecord("u1", &u1)
	agentSession.Agent = "agt_a"
	mustInsert(t, s, &agentSession)
	u2 := newRecord("u2", nil)
	mustInsert(t, s, &u2)

	if n, err := s.RevokeAgent(ctx, "agt_a", event(auth.EventAgentRevoked, base)); err != nil || n != 1 {
		t.Fatalf("RevokeAgent = %d, %v; want 1, nil", n, err)
	}
	if n, err := s.RevokeUser(ctx, "u1", event(auth.EventUserRevoked, base)); err != nil || n != 1 {
		t.Fatalf("RevokeUser = %d, %v; want 1 (agent session already revoked), nil", n, err)
	}
	if got, _ := mustFind(t, s, u2.CurrentHash); !got.RevokedAt.IsZero() {
		t.Fatal("other user's session revoked")
	}
	if a, err := s.Agent(ctx, "agt_a"); err != nil || a.DisabledAt.IsZero() {
		t.Fatalf("RevokeAgent did not disable the agent: %+v, %v", a, err)
	}
}

func testRevokeAgentCascades(t *testing.T, s auth.Store) {
	ctx := t.Context()
	for _, id := range []auth.AgentID{"agt_a", "agt_b"} {
		if err := s.InsertAgent(ctx, auth.Agent{ID: id, Owner: "u1", Name: string(id), CreatedAt: base}, 0, event(auth.EventAgentCreated, base)); err != nil {
			t.Fatal(err)
		}
	}
	human := newRecord("u1", nil)
	mustInsert(t, s, &human)
	a := newRecord("u1", &human)
	a.Agent = "agt_a"
	mustInsert(t, s, &a)
	// A descendant recorded under a different agent must still die with its
	// ancestor, whatever let it be created.
	b := newRecord("u1", &a)
	b.Agent = "agt_b"
	mustInsert(t, s, &b)

	n, err := s.RevokeAgent(ctx, "agt_a", event(auth.EventAgentRevoked, base))
	if err != nil || n != 2 {
		t.Fatalf("RevokeAgent(agt_a) = %d, %v; want 2 (the session and its descendant), nil", n, err)
	}
	if got, _ := mustFind(t, s, b.CurrentHash); got.RevokedAt.IsZero() {
		t.Fatal("descendant of a revoked agent session is still live")
	}
	if got, _ := mustFind(t, s, human.CurrentHash); !got.RevokedAt.IsZero() {
		t.Fatal("ancestor was revoked")
	}
}

func testTouch(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	later := base.Add(time.Minute)
	if err := s.Touch(ctx, r.ID, later); err != nil {
		t.Fatal(err)
	}
	if err := s.Touch(ctx, r.ID, base); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, r.CurrentHash); !got.LastSeenAt.Equal(later) {
		t.Fatalf("LastSeenAt = %v, want %v (must not move backwards)", got.LastSeenAt, later)
	}
}

func testAgents(t *testing.T, s auth.Store) {
	ctx := t.Context()
	a := auth.Agent{ID: "agt_1", Owner: "u1", Name: "Claude Code", Scopes: []string{"read"}, CreatedAt: base}
	if err := s.InsertAgent(ctx, a, 0, event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Agent(ctx, a.ID)
	if err != nil || got.Owner != "u1" || got.Name != a.Name || len(got.Scopes) != 1 || !got.DisabledAt.IsZero() {
		t.Fatalf("Agent = %+v, %v", got, err)
	}
	if _, err := s.Agent(ctx, "agt_missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing agent err = %v, want ErrNotFound", err)
	}
	if _, err := s.RevokeAgent(ctx, "agt_missing", event(auth.EventAgentRevoked, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("RevokeAgent(missing) err = %v, want ErrNotFound", err)
	}
	if _, err := s.RevokeAgent(ctx, a.ID, event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Agent(ctx, a.ID); err != nil || !got.DisabledAt.Equal(base) {
		t.Fatalf("after RevokeAgent: DisabledAt = %v, err = %v; want %v, nil", got.DisabledAt, err, base)
	}
}

func testListSessions(t *testing.T, s auth.Store) {
	a := newRecord("u1", nil)
	mustInsert(t, s, &a)
	b := newRecord("u1", &a)
	mustInsert(t, s, &b)
	c := newRecord("u2", nil)
	mustInsert(t, s, &c)
	got, err := s.ListSessions(t.Context(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListSessions(u1) returned %d sessions, want 2", len(got))
	}
	for i := range got {
		if got[i].User != "u1" {
			t.Fatalf("ListSessions(u1) returned a session of %s", got[i].User)
		}
	}
}

func testDeleteExpired(t *testing.T, s auth.Store) {
	ctx := t.Context()
	old := newRecord("u1", nil)
	old.ExpiresAt = base.Add(time.Hour)
	mustInsert(t, s, &old)
	rotated := old.CurrentHash
	next := newHash()
	if err := s.SwapToken(ctx, old.ID, auth.Swap{Old: rotated, Next: next, GraceUntil: base}, event(auth.EventSessionRotated, base)); err != nil {
		t.Fatal(err)
	}
	live := newRecord("u1", nil)
	mustInsert(t, s, &live)
	n, err := s.DeleteExpired(ctx, base.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired = %d, %v; want 1, nil", n, err)
	}
	for _, h := range [][32]byte{rotated, next} {
		if _, _, err := s.SessionByHash(ctx, h); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("hash of deleted session still found: err = %v", err)
		}
	}
	mustFind(t, s, live.CurrentHash)
}

func allEvents(t *testing.T, s auth.Store) []auth.Event {
	t.Helper()
	evs, err := s.ListEvents(t.Context(), auth.EventFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	return evs
}

// recordOneOfEach performs one of every audited operation and returns the
// sessions and agent it used.
func recordOneOfEach(t *testing.T, s auth.Store) (root, child auth.SessionRecord, agent auth.Agent) {
	t.Helper()
	ctx := t.Context()
	agent = auth.Agent{ID: "agt_ev", Owner: "u1", Name: "bot", CreatedAt: base}
	if err := s.InsertAgent(ctx, agent, 0, auth.Event{Kind: auth.EventAgentCreated, At: base, User: "u1", Agent: agent.ID}); err != nil {
		t.Fatal(err)
	}
	root = newRecord("u1", nil)
	if err := s.InsertSession(ctx, root, auth.Event{Kind: auth.EventSessionStarted, At: base, User: "u1", Session: root.ID}); err != nil {
		t.Fatal(err)
	}
	child = newRecord("u1", &root)
	child.Agent = agent.ID
	childEv := auth.Event{Kind: auth.EventSessionDelegated, At: base, User: "u1", Agent: agent.ID, Session: child.ID, Parent: root.ID}
	if err := s.InsertSession(ctx, child, childEv); err != nil {
		t.Fatal(err)
	}
	if err := s.SwapToken(ctx, root.ID, auth.Swap{Old: root.CurrentHash, Next: newHash(), GraceUntil: base},
		auth.Event{Kind: auth.EventSessionRotated, At: base, User: "u1", Session: root.ID}); err != nil {
		t.Fatal(err)
	}
	// User is left empty: the store fills it from the root session.
	if _, err := s.RevokeTree(ctx, root.ID, auth.Event{Kind: auth.EventSessionRevoked, At: base, Session: root.ID}); err != nil {
		t.Fatal(err)
	}
	// User is left empty: the store fills it from the agent's owner.
	if _, err := s.RevokeAgent(ctx, agent.ID, auth.Event{Kind: auth.EventAgentRevoked, At: base, Agent: agent.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeUser(ctx, "u1", auth.Event{Kind: auth.EventUserRevoked, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	return root, child, agent
}

func testEventsRecorded(t *testing.T, s auth.Store) {
	root, child, agent := recordOneOfEach(t, s)
	evs := allEvents(t, s)
	want := []struct {
		kind  auth.EventKind
		count int
	}{
		{auth.EventAgentCreated, 0},
		{auth.EventSessionStarted, 0},
		{auth.EventSessionDelegated, 0},
		{auth.EventSessionRotated, 0},
		{auth.EventSessionRevoked, 2},
		{auth.EventAgentRevoked, 0},
		{auth.EventUserRevoked, 0},
	}
	if len(evs) != len(want) {
		t.Fatalf("recorded %d events, want %d: %+v", len(evs), len(want), evs)
	}
	for i, w := range want {
		e := evs[i]
		if e.Kind != w.kind || e.Count != w.count || e.User != "u1" || !e.At.Equal(base) {
			t.Errorf("event %d = %+v; want kind %s, count %d, user u1, at %v", i, e, w.kind, w.count, base)
		}
		if i > 0 && e.Seq <= evs[i-1].Seq {
			t.Errorf("event %d: Seq %d does not increase after %d", i, e.Seq, evs[i-1].Seq)
		}
	}
	if d := evs[2]; d.Agent != agent.ID || d.Session != child.ID || d.Parent != root.ID {
		t.Errorf("delegation event lost fields: %+v", d)
	}
}

func testFailedOperationsRecordNothing(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	mustInsert(t, s, &r)
	if _, err := s.RevokeTree(ctx, r.ID, event(auth.EventSessionRevoked, base)); err != nil {
		t.Fatal(err)
	}
	before := len(allEvents(t, s))

	failures := map[string]error{
		"insert under revoked parent": s.InsertSession(ctx, newRecord("u1", &r), event(auth.EventSessionDelegated, base)),
		"swap with stale hash":        s.SwapToken(ctx, r.ID, auth.Swap{Old: newHash(), Next: newHash(), GraceUntil: base}, event(auth.EventSessionRotated, base)),
	}
	_, failures["revoke missing session"] = s.RevokeTree(ctx, "ses_missing", event(auth.EventSessionRevoked, base))
	_, failures["revoke missing agent"] = s.RevokeAgent(ctx, "agt_missing", event(auth.EventAgentRevoked, base))
	for name, err := range failures {
		if err == nil {
			t.Fatalf("%s succeeded", name)
		}
	}
	if after := len(allEvents(t, s)); after != before {
		t.Fatalf("failed operations recorded %d events", after-before)
	}
}

func testListEventsPaging(t *testing.T, s auth.Store) {
	ctx := t.Context()
	for i := range 6 {
		user := auth.UserID("u1")
		if i%2 == 1 {
			user = "u2"
		}
		r := newRecord(user, nil)
		if err := s.InsertSession(ctx, r, auth.Event{Kind: auth.EventSessionStarted, At: base, User: user, Session: r.ID}); err != nil {
			t.Fatal(err)
		}
	}
	u1, err := s.ListEvents(ctx, auth.EventFilter{User: "u1", Limit: 1000})
	if err != nil || len(u1) != 3 {
		t.Fatalf("ListEvents(u1) = %d events, %v; want 3", len(u1), err)
	}
	for i := range u1 {
		if u1[i].User != "u1" {
			t.Fatalf("filter by u1 returned an event for %s", u1[i].User)
		}
	}
	var paged []auth.Event
	after := int64(0)
	for {
		page, err := s.ListEvents(ctx, auth.EventFilter{AfterSeq: after, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) > 2 {
			t.Fatalf("page of %d events exceeds Limit 2", len(page))
		}
		if len(page) == 0 {
			break
		}
		paged = append(paged, page...)
		after = page[len(page)-1].Seq
	}
	if len(paged) != 6 {
		t.Fatalf("paging returned %d events, want 6", len(paged))
	}
}

func testSwapCarriesStepUp(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	r.Methods = []auth.Method{auth.MethodRecovery}
	mustInsert(t, s, &r)
	if got, _ := mustFind(t, s, r.CurrentHash); len(got.Methods) != 1 || got.Methods[0] != auth.MethodRecovery {
		t.Fatalf("Methods round trip = %v, want [recovery]", got.Methods)
	}

	// A plain rotation keeps AuthenticatedAt and Methods.
	plain := newHash()
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: r.CurrentHash, Next: plain, GraceUntil: base},
		event(auth.EventSessionRotated, base)); err != nil {
		t.Fatal(err)
	}
	got, _ := mustFind(t, s, plain)
	if !got.AuthenticatedAt.Equal(base) || !got.PreviousAuthenticatedAt.Equal(base) || len(got.Methods) != 1 {
		t.Fatalf("plain rotation changed authentication: %+v", got)
	}

	// A step-up rotation sets both, and keeps the old time for the old token.
	later := base.Add(time.Hour)
	stepped := newHash()
	methods := []auth.Method{auth.MethodPasskey, auth.MethodRecovery}
	if err := s.SwapToken(ctx, r.ID, auth.Swap{
		Old: plain, Next: stepped, GraceUntil: base, AuthenticatedAt: later, Methods: methods,
	}, event(auth.EventSessionSteppedUp, later)); err != nil {
		t.Fatal(err)
	}
	got, m := mustFind(t, s, stepped)
	if m != auth.MatchCurrent || !got.AuthenticatedAt.Equal(later) || !got.PreviousAuthenticatedAt.Equal(base) ||
		len(got.Methods) != 2 || got.Methods[0] != auth.MethodPasskey {
		t.Fatalf("after step-up: match %v, record %+v", m, got)
	}
	if len(got.PreviousMethods) != 1 || got.PreviousMethods[0] != auth.MethodRecovery {
		t.Fatalf("after step-up: PreviousMethods = %v, want [recovery] for the old token", got.PreviousMethods)
	}
}

func testDeviceAndRotation(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	r.Device, r.UserAgent, r.RotatedAt = "Chrome on macOS", "Mozilla/5.0 (Macintosh) Chrome/140", base
	mustInsert(t, s, &r)
	got, _ := mustFind(t, s, r.CurrentHash)
	if got.Device != r.Device || got.UserAgent != r.UserAgent || !got.RotatedAt.Equal(base) {
		t.Fatalf("device round trip = %q, %q, %v", got.Device, got.UserAgent, got.RotatedAt)
	}
	later := base.Add(time.Hour)
	next := newHash()
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: r.CurrentHash, Next: next, GraceUntil: base, At: later},
		event(auth.EventSessionRotated, later)); err != nil {
		t.Fatal(err)
	}
	if got, _ = mustFind(t, s, next); !got.RotatedAt.Equal(later) || got.Device != r.Device {
		t.Fatalf("after a swap: RotatedAt %v, Device %q; want %v and the same device", got.RotatedAt, got.Device, later)
	}
	list, err := s.ListSessions(ctx, "u1")
	if err != nil || len(list) != 1 || list[0].UserAgent != r.UserAgent {
		t.Fatalf("ListSessions = %+v, %v", list, err)
	}
}

// testResourceRoundTrips checks that the resource (RFC 8707) of an OAuth
// token survives the store, through a lookup, a swap, and a listing
// (invariant 157).
func testResourceRoundTrips(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	r.Kind, r.Client, r.Resource = auth.SessionRefresh, "client-1", "https://mcp.example.com/mcp"
	mustInsert(t, s, &r)
	if got, _ := mustFind(t, s, r.CurrentHash); got.Resource != r.Resource {
		t.Fatalf("Resource after insert = %q, want %q", got.Resource, r.Resource)
	}
	next := newHash()
	if err := s.SwapToken(ctx, r.ID, auth.Swap{Old: r.CurrentHash, Next: next, GraceUntil: base, At: base},
		event(auth.EventSessionRotated, base)); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, next); got.Resource != r.Resource {
		t.Fatalf("Resource after a swap = %q, want %q", got.Resource, r.Resource)
	}
	plain := newRecord("u1", nil)
	mustInsert(t, s, &plain)
	list, err := s.ListSessions(ctx, "u1")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListSessions = %+v, %v", list, err)
	}
	for i := range list {
		want := ""
		if list[i].ID == r.ID {
			want = r.Resource
		}
		if list[i].Resource != want {
			t.Fatalf("listed session %s has Resource %q, want %q", list[i].ID, list[i].Resource, want)
		}
	}
}

func testEventFieldsAndKinds(t *testing.T, s auth.Store) {
	ctx := t.Context()
	r := newRecord("u1", nil)
	ev := auth.Event{
		Kind: auth.EventSessionStarted, At: base, User: "u1", Session: r.ID,
		Factor: "cred-1", Methods: []auth.Method{auth.MethodPasskey},
	}
	if err := s.InsertSession(ctx, r, ev); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeTree(ctx, r.ID, event(auth.EventSessionRevoked, base)); err != nil {
		t.Fatal(err)
	}
	started, err := s.ListEvents(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventSessionStarted}, Limit: 1000})
	if err != nil || len(started) != 1 {
		t.Fatalf("ListEvents(kind started) = %d events, %v; want 1", len(started), err)
	}
	if e := started[0]; e.Factor != "cred-1" || len(e.Methods) != 1 || e.Methods[0] != auth.MethodPasskey {
		t.Fatalf("event lost Factor or Methods: %+v", e)
	}
	both, err := s.ListEvents(ctx, auth.EventFilter{
		Kinds: []auth.EventKind{auth.EventSessionStarted, auth.EventSessionRevoked}, Limit: 1000,
	})
	if err != nil || len(both) != 2 {
		t.Fatalf("ListEvents(two kinds) = %d events, %v; want 2", len(both), err)
	}
}

func testRecordEvent(t *testing.T, s auth.Store) {
	ctx := t.Context()
	// A failure before sign-in has no user.
	anon := auth.Event{
		Kind: auth.EventFactorRejected, At: base, Action: "passkey.finish_login",
		Reason: "factor_unknown", Client: "203.0.113.7", Count: 3, Until: base.Add(30 * time.Second),
	}
	denied := auth.Event{
		Kind: auth.EventAccessDenied, At: base.Add(time.Second), User: "u1", Session: "s1",
		Action: "POST /repos", Reason: auth.ReasonScopeMissing, Client: "203.0.113.8",
		Source: "https://github.com/octo/repo/blob/0123abc/.env",
	}
	want := []auth.Event{anon, denied}
	for i := range want {
		if err := s.RecordEvent(ctx, want[i]); err != nil {
			t.Fatalf("RecordEvent(%s): %v", want[i].Kind, err)
		}
	}
	got, err := s.ListEvents(ctx, auth.EventFilter{Limit: 1000})
	if err != nil || len(got) != len(want) {
		t.Fatalf("ListEvents = %d events, %v; want %d", len(got), err, len(want))
	}
	for i := range want {
		if !sameEvent(&got[i], &want[i]) {
			t.Fatalf("event %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	mine, err := s.ListEvents(ctx, auth.EventFilter{User: "u1", Kinds: []auth.EventKind{auth.EventAccessDenied}, Limit: 1000})
	if err != nil || len(mine) != 1 || mine[0].Reason != auth.ReasonScopeMissing {
		t.Fatalf("ListEvents(u1, access_denied) = %+v, %v", mine, err)
	}
}

// testLeakSource checks that a token_leaked revocation cascades and keeps
// the source the secret scanner reported.
func testLeakSource(t *testing.T, s auth.Store) {
	ctx := t.Context()
	root := newRecord("u1", nil)
	mustInsert(t, s, &root)
	child := newRecord("u1", &root)
	mustInsert(t, s, &child)
	const src = "https://github.com/octo/repo/blob/0123abc/.env"
	ev := auth.Event{Kind: auth.EventTokenLeaked, At: base.Add(time.Minute), Session: root.ID, Source: src}
	n, err := s.RevokeTree(ctx, root.ID, ev)
	if err != nil || n != 2 {
		t.Fatalf("RevokeTree(token_leaked) = %d, %v; want 2, nil", n, err)
	}
	if got, _ := mustFind(t, s, child.CurrentHash); got.RevokedAt.IsZero() {
		t.Fatal("leak revocation didn't reach the delegated session")
	}
	got, err := s.ListEvents(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventTokenLeaked}, Limit: 1000})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListEvents(token_leaked) = %d events, %v; want 1", len(got), err)
	}
	if e := got[0]; e.Source != src || e.Count != 2 || e.User != "u1" || e.Session != root.ID {
		t.Fatalf("token_leaked event = %+v; want Source %q, Count 2, User u1, Session %s", e, src, root.ID)
	}
}

// sameEvent compares a stored event with the one recorded, ignoring the
// Seq the store assigns and the time zone it reads times back in.
func sameEvent(got, want *auth.Event) bool {
	g, w := *got, *want
	if g.Seq == 0 || !g.At.Equal(w.At) || !g.Until.Equal(w.Until) || len(g.Methods) != len(w.Methods) {
		return false
	}
	g.Seq, g.At, g.Until, g.Methods = 0, w.At, w.Until, w.Methods
	return reflect.DeepEqual(g, w)
}

// testLinks returns a seal function that links events after head with
// hashes derived from Seq, and records the heads it was given.
func testLinks(heads *[]auth.ChainHead) func(auth.ChainHead, []auth.Event) ([]auth.ChainLink, error) {
	return func(head auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error) {
		*heads = append(*heads, head)
		links := make([]auth.ChainLink, len(evs))
		for i := range evs {
			head.Pos++
			head.Hash = linkHash(head.Hash, evs[i].Seq)
			links[i] = auth.ChainLink{Seq: evs[i].Seq, Pos: head.Pos, Hash: head.Hash}
		}
		return links, nil
	}
}

// linkHash is the test chain's hash: the previous hash and the Seq.
func linkHash(prev [32]byte, seq int64) [32]byte {
	return sha256.Sum256(strconv.AppendInt(prev[:], seq, 10))
}

func recordN(t *testing.T, s auth.Store, n int) {
	t.Helper()
	for i := range n {
		ev := auth.Event{
			Kind: auth.EventFactorRejected, At: base.Add(time.Duration(i) * time.Second), Client: "c",
			Action: "a", Reason: "r", Count: 1, Methods: []auth.Method{auth.MethodPasskey},
		}
		if err := s.RecordEvent(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
}

func testSealEvents(t *testing.T, s auth.Store) {
	ctx := t.Context()
	recordN(t, s, 3)
	var heads []auth.ChainHead
	var sealed []auth.Event
	n, err := s.SealEvents(ctx, 10, func(h auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error) {
		sealed = append(sealed, evs...)
		return testLinks(&heads)(h, evs)
	})
	if err != nil || n != 3 || len(heads) != 1 || heads[0] != (auth.ChainHead{}) {
		t.Fatalf("first seal = %d, %v, heads %v; want 3 from the empty head", n, err, heads)
	}
	listed := checkSealedAsListed(t, s, sealed)
	// The next seal continues from the head; nothing to seal calls nothing.
	recordN(t, s, 1)
	// ListEvents shows an unsealed event with Pos 0, which
	// Service.UnsealedAudit counts.
	if all, lerr := s.ListEvents(ctx, auth.EventFilter{Limit: 1000}); lerr != nil || len(all) != 4 || all[3].Pos != 0 {
		t.Fatalf("ListEvents before the second seal = %+v, %v; want the 4th event unsealed", all, lerr)
	}
	if n, err = s.SealEvents(ctx, 10, testLinks(&heads)); err != nil || n != 1 || heads[1].Pos != 3 || heads[1].Hash != listed[2].Hash {
		t.Fatalf("second seal = %d, %v, head %+v; want 1 after position 3", n, err, heads[1])
	}
	if n, err = s.SealEvents(ctx, 10, testLinks(&heads)); err != nil || n != 0 || len(heads) != 2 {
		t.Fatalf("empty seal = %d, %v, %d calls", n, err, len(heads))
	}
	checkChainPage(t, s)
}

// checkChainPage checks that ChainEvents pages by position.
func checkChainPage(t *testing.T, s auth.Store) {
	t.Helper()
	chain, err := s.ChainEvents(t.Context(), 1, 2)
	if err != nil || len(chain) != 2 || chain[0].Pos != 2 || chain[1].Pos != 3 {
		t.Fatalf("ChainEvents(after 1, limit 2) = %+v, %v", chain, err)
	}
}

// checkSealedAsListed checks that the sealer saw events exactly as
// ListEvents returns them, and that each now has a position and hash.
func checkSealedAsListed(t *testing.T, s auth.Store, sealed []auth.Event) []auth.Event {
	t.Helper()
	listed, err := s.ListEvents(t.Context(), auth.EventFilter{Limit: 1000})
	if err != nil || len(listed) != len(sealed) {
		t.Fatalf("ListEvents = %d events, %v; want %d", len(listed), err, len(sealed))
	}
	for i := range listed {
		got := listed[i]
		if got.Pos != int64(i+1) || got.Hash == ([32]byte{}) {
			t.Fatalf("listed event %d has Pos %d and hash %x", i, got.Pos, got.Hash)
		}
		got.Pos, got.Hash = 0, [32]byte{}
		want := sealed[i]
		want.Seq = 0 // sameEvent ignores the Seq the store assigns
		if got.Seq != sealed[i].Seq || !sameEvent(&got, &want) {
			t.Fatalf("sealer saw %+v, ListEvents has %+v", sealed[i], listed[i])
		}
	}
	return listed
}

func testFailedSeal(t *testing.T, s auth.Store) {
	ctx := t.Context()
	recordN(t, s, 2)
	boom := errors.New("boom")
	if _, err := s.SealEvents(ctx, 10, func(auth.ChainHead, []auth.Event) ([]auth.ChainLink, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("SealEvents = %v, want the seal function's error", err)
	}
	if chain, err := s.ChainEvents(ctx, 0, 10); err != nil || len(chain) != 0 {
		t.Fatalf("after a failed seal, the chain has %d events (%v)", len(chain), err)
	}
}

func testConcurrentSeal(t *testing.T, s auth.Store) {
	ctx := t.Context()
	recordN(t, s, 20)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				var heads []auth.ChainHead
				n, err := s.SealEvents(ctx, 2, testLinks(&heads))
				if err != nil {
					t.Errorf("SealEvents: %v", err)
					return
				}
				if n == 0 {
					return
				}
			}
		})
	}
	wg.Wait()
	checkLinkedChain(t, s, 20)
}

// checkLinkedChain checks that the chain holds n events at positions 1 to
// n, each event once, each linked to the one before.
func checkLinkedChain(t *testing.T, s auth.Store, n int) {
	t.Helper()
	chain, err := s.ChainEvents(t.Context(), 0, n+10)
	if err != nil || len(chain) != n {
		t.Fatalf("chain has %d events (%v), want %d", len(chain), err, n)
	}
	seen := map[int64]bool{}
	var prev [32]byte
	for i := range chain {
		if chain[i].Pos != int64(i+1) || seen[chain[i].Seq] {
			t.Fatalf("chain position %d holds seq %d at Pos %d: positions must be 1 to %d, each event once",
				i+1, chain[i].Seq, chain[i].Pos, n)
		}
		seen[chain[i].Seq] = true
		if chain[i].Hash != linkHash(prev, chain[i].Seq) {
			t.Fatalf("position %d wasn't linked to position %d: two sealers saw the same head", i+1, i)
		}
		prev = chain[i].Hash
	}
}
