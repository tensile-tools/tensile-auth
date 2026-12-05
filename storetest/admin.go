package storetest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// testEventsRecordTheActor checks that every event-writing method stores
// the actor with the change.
func testEventsRecordTheActor(t *testing.T, s auth.Store) {
	ctx := t.Context()
	admin := auth.Actor{User: "admin", Agent: "agt_admin", Session: "ses_admin"}
	with := func(ev auth.Event) auth.Event { ev.Actor = admin; return ev }
	agent := auth.Agent{ID: "agt_act", Owner: "u1", Name: "bot", CreatedAt: base}
	if err := s.InsertAgent(ctx, agent, 0, with(event(auth.EventAgentCreated, base))); err != nil {
		t.Fatal(err)
	}
	root := newRecord("u1", nil)
	if err := s.InsertSession(ctx, root, with(event(auth.EventSessionStarted, base))); err != nil {
		t.Fatal(err)
	}
	if err := s.SwapToken(ctx, root.ID, auth.Swap{Old: root.CurrentHash, Next: newHash(), GraceUntil: base},
		with(event(auth.EventSessionRotated, base))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeTree(ctx, root.ID, with(event(auth.EventSessionRevoked, base))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeAgent(ctx, agent.ID, with(event(auth.EventAgentRevoked, base))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeUser(ctx, "u1", with(event(auth.EventUserRevoked, base))); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordEvent(ctx, with(event(auth.EventAccessDenied, base))); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordEvent(ctx, event(auth.EventAccessDenied, base)); err != nil {
		t.Fatal(err)
	}
	evs := allEvents(t, s)
	if len(evs) != 8 {
		t.Fatalf("recorded %d events, want 8", len(evs))
	}
	for i := range evs[:7] {
		if evs[i].Actor != admin {
			t.Errorf("%s event has actor %+v, want %+v", evs[i].Kind, evs[i].Actor, admin)
		}
	}
	if !evs[7].Actor.IsZero() {
		t.Errorf("event without an actor read back with %+v", evs[7].Actor)
	}
	byAdmin, err := s.ListEvents(ctx, auth.EventFilter{Actor: "admin", Limit: 1000})
	if err != nil || len(byAdmin) != 7 {
		t.Fatalf("ListEvents(Actor admin) = %d events, %v; want 7", len(byAdmin), err)
	}
	checkSealerSeesEverything(t, s)
}

// checkSealerSeesEverything seals every event and checks that the sealer
// saw each exactly as ListEvents returns it, actor included, because the
// chain hashes what the sealer sees.
func checkSealerSeesEverything(t *testing.T, s auth.Store) {
	t.Helper()
	var heads []auth.ChainHead
	var sealed []auth.Event
	if _, err := s.SealEvents(t.Context(), 100, func(h auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error) {
		sealed = append(sealed, evs...)
		return testLinks(&heads)(h, evs)
	}); err != nil {
		t.Fatal(err)
	}
	checkSealedAsListed(t, s, sealed)
}

// pageAll calls list with the cursor of the previous page until a page is
// empty, checks that no page exceeds limit, and returns every key.
func pageAll[T any, K comparable](t *testing.T, limit int, list func(after K) ([]T, error), key func(*T) K) []K {
	t.Helper()
	var out []K
	var after K
	for {
		page, err := list(after)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) > limit {
			t.Fatalf("page of %d items exceeds Limit %d", len(page), limit)
		}
		if len(page) == 0 {
			return out
		}
		for i := range page {
			out = append(out, key(&page[i]))
		}
		after = out[len(out)-1]
	}
}

// testListEventsNewestFirst checks Descending, BeforeSeq, and the Agent
// filter.
func testListEventsNewestFirst(t *testing.T, s auth.Store) {
	ctx := t.Context()
	for i := range 7 {
		ev := auth.Event{Kind: auth.EventAccessDenied, At: base, User: "u1"}
		if i%3 == 0 {
			ev.Agent = "agt_x"
		}
		if err := s.RecordEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	seqs := pageAll(t, 3, func(before int64) ([]auth.Event, error) {
		return s.ListEvents(ctx, auth.EventFilter{Descending: true, BeforeSeq: before, Limit: 3})
	}, func(e *auth.Event) int64 { return e.Seq })
	ascending := slices.Clone(seqs)
	slices.Reverse(ascending)
	if len(seqs) != 7 || !slices.IsSorted(ascending) || len(slices.Compact(ascending)) != 7 {
		t.Fatalf("newest-first paging returned Seqs %v, want 7 distinct in descending order", seqs)
	}
	bounded, err := s.ListEvents(ctx, auth.EventFilter{AfterSeq: seqs[5], BeforeSeq: seqs[1], Limit: 1000})
	if err != nil || len(bounded) != 3 || bounded[0].Seq != seqs[4] || bounded[2].Seq != seqs[2] {
		t.Fatalf("ListEvents between %d and %d = %+v, %v; want Seqs %v ascending", seqs[5], seqs[1], bounded, err, seqs[2:5])
	}
	checkAgentFilter(t, s)
}

// checkAgentFilter checks that the three events about agt_x that
// testListEventsNewestFirst recorded come back newest first.
func checkAgentFilter(t *testing.T, s auth.Store) {
	t.Helper()
	agents, err := s.ListEvents(t.Context(), auth.EventFilter{Agent: "agt_x", Descending: true, Limit: 1000})
	if err != nil || len(agents) != 3 {
		t.Fatalf("ListEvents(Agent agt_x) = %d events, %v; want 3", len(agents), err)
	}
	for i := range agents {
		if agents[i].Agent != "agt_x" || (i > 0 && agents[i].Seq >= agents[i-1].Seq) {
			t.Fatalf("ListEvents(Agent agt_x, Descending) = %+v", agents)
		}
	}
}

// testListUsers checks that users come from sessions and agent owners,
// with counts, in ID order, paged.
func testListUsers(t *testing.T, s auth.Store) {
	ctx := t.Context()
	now := base.Add(time.Hour)
	// u1: a live session, a revoked one, an expired one, and two agents,
	// one disabled. u2: only an agent. u3: only a session.
	live := newRecord("u1", nil)
	live.LastSeenAt = base.Add(30 * time.Minute)
	mustInsert(t, s, &live)
	revoked := newRecord("u1", nil)
	mustInsert(t, s, &revoked)
	if _, err := s.RevokeTree(ctx, revoked.ID, event(auth.EventSessionRevoked, base)); err != nil {
		t.Fatal(err)
	}
	expired := newRecord("u1", nil)
	expired.ExpiresAt = now
	mustInsert(t, s, &expired)
	for i, owner := range []auth.UserID{"u1", "u1", "u2"} {
		a := auth.Agent{ID: auth.AgentID(fmt.Sprint("agt_u", i)), Owner: owner, Name: "bot", CreatedAt: base}
		if err := s.InsertAgent(ctx, a, 0, event(auth.EventAgentCreated, base)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.RevokeAgent(ctx, "agt_u1", event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	u3 := newRecord("u3", nil)
	mustInsert(t, s, &u3)

	got, err := s.ListUsers(ctx, auth.UserFilter{Limit: 1000}, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []auth.UserSummary{
		{User: "u1", LiveSessions: 1, Agents: 1, LastSeenAt: live.LastSeenAt},
		{User: "u2", Agents: 1},
		{User: "u3", LiveSessions: 1, LastSeenAt: u3.LastSeenAt},
	}
	if len(got) != len(want) {
		t.Fatalf("ListUsers = %+v, want %+v", got, want)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.User != w.User || g.LiveSessions != w.LiveSessions || g.Agents != w.Agents || !g.LastSeenAt.Equal(w.LastSeenAt) {
			t.Errorf("user %d = %+v, want %+v", i, g, w)
		}
	}
	paged := pageAll(t, 2, func(after auth.UserID) ([]auth.UserSummary, error) {
		return s.ListUsers(ctx, auth.UserFilter{After: after, Limit: 2}, now)
	}, func(u *auth.UserSummary) auth.UserID { return u.User })
	if !slices.Equal(paged, []auth.UserID{"u1", "u2", "u3"}) {
		t.Fatalf("paging users returned %v", paged)
	}
}

// testListAgents checks ID order, paging, and the owner filter.
func testListAgents(t *testing.T, s auth.Store) {
	ctx := t.Context()
	for i, owner := range []auth.UserID{"u2", "u1", "u2", "u1", "u2"} {
		a := auth.Agent{
			ID: auth.AgentID(fmt.Sprint("agt_l", 5-i)), Owner: owner, Name: fmt.Sprint("bot ", i),
			Scopes: []string{"read"}, CreatedAt: base,
		}
		if err := s.InsertAgent(ctx, a, 0, event(auth.EventAgentCreated, base)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.RevokeAgent(ctx, "agt_l1", event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	ids := pageAll(t, 2, func(after auth.AgentID) ([]auth.Agent, error) {
		return s.ListAgents(ctx, auth.AgentFilter{After: after, Limit: 2})
	}, func(a *auth.Agent) auth.AgentID { return a.ID })
	if !slices.Equal(ids, []auth.AgentID{"agt_l1", "agt_l2", "agt_l3", "agt_l4", "agt_l5"}) {
		t.Fatalf("paging agents returned %v", ids)
	}
	mine, err := s.ListAgents(ctx, auth.AgentFilter{Owner: "u2", Limit: 1000})
	if err != nil || len(mine) != 3 {
		t.Fatalf("ListAgents(Owner u2) = %+v, %v; want 3 agents", mine, err)
	}
	for i := range mine {
		a := mine[i]
		if a.Owner != "u2" || a.Name == "" || !slices.Equal(a.Scopes, []string{"read"}) || !a.CreatedAt.Equal(base) {
			t.Fatalf("ListAgents(Owner u2) returned %+v", a)
		}
		if (a.ID == "agt_l1") == a.DisabledAt.IsZero() {
			t.Fatalf("agent %s has DisabledAt %v", a.ID, a.DisabledAt)
		}
	}
	checkDisabledAgents(t, s, "agt_l1")
}

// checkDisabledAgents checks that ListAgents with Disabled returns only
// the agent want.
func checkDisabledAgents(t *testing.T, s auth.Store, want auth.AgentID) {
	t.Helper()
	disabled, err := s.ListAgents(t.Context(), auth.AgentFilter{Disabled: true, Limit: 1000})
	if err != nil || len(disabled) != 1 || disabled[0].ID != want {
		t.Fatalf("ListAgents(Disabled) = %+v, %v; want only %s", disabled, err, want)
	}
}

// testListUnclaimedAgents checks that ListAgents returns unclaimed agents
// with their signup fields and filters on them, and that ListUsers never
// lists the empty user that unclaimed agents and their sessions have.
func testListUnclaimedAgents(t *testing.T, s SignupStore) {
	ctx := t.Context()
	su := insertSignup(t, s, 10)
	owned := auth.Agent{ID: "agt_owned", Owner: "u1", Name: "bot", CreatedAt: base}
	if err := s.InsertAgent(ctx, owned, 0, event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListAgents(ctx, auth.AgentFilter{Limit: 1000})
	if err != nil || len(all) != 2 {
		t.Fatalf("ListAgents = %+v, %v; want 2 agents", all, err)
	}
	unclaimed, err := s.ListAgents(ctx, auth.AgentFilter{Unclaimed: true, Limit: 1000})
	if err != nil || len(unclaimed) != 1 {
		t.Fatalf("ListAgents(Unclaimed) = %+v, %v; want 1 agent", unclaimed, err)
	}
	if a, want := unclaimed[0], su.agent; a.ID != want.ID || a.Owner != "" || a.ClaimedType != want.ClaimedType ||
		a.TypeVerified != want.TypeVerified || !a.ClaimBy.Equal(want.ClaimBy) || !a.ClaimedAt.IsZero() {
		t.Fatalf("ListAgents(Unclaimed) = %+v, want %+v", a, want)
	}
	users, err := s.ListUsers(ctx, auth.UserFilter{Limit: 1000}, base)
	if err != nil || len(users) != 1 || users[0].User != "u1" {
		t.Fatalf("ListUsers = %+v, %v; want only u1", users, err)
	}

	checkCounts(t, s, owned.ID)
}

// checkCounts checks Counts after the agent owned, the only owned agent,
// is revoked. The store also holds one unclaimed agent.
func checkCounts(t *testing.T, s SignupStore, owned auth.AgentID) {
	t.Helper()
	ctx := t.Context()
	// Counts never count an unclaimed agent's user, and split agents by
	// state.
	if _, err := s.RevokeAgent(ctx, owned, event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	c, err := s.Counts(ctx, base, base)
	want := auth.Counts{Users: 1, LiveSessions: 1, UnclaimedAgents: 1, DisabledAgents: 1, EventsSince: 3}
	if err != nil || c != want {
		t.Fatalf("Counts = %+v, %v; want %+v", c, err, want)
	}
	if c, err = s.Counts(ctx, deadline, base.Add(time.Hour)); err != nil || c.LiveSessions != 0 || c.EventsSince != 0 {
		t.Fatalf("Counts later = %+v, %v; want no live sessions and no events", c, err)
	}
}
