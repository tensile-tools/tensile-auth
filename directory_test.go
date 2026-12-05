package auth_test

import (
	"errors"
	"testing"

	auth "tensile.tools/auth"
)

func TestWithActorRecordsTheActorOnChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, admin := f.human(t, "admin", "read")
	_, target := f.human(t, "u1", "read")
	ctx := auth.WithActor(t.Context(), admin)
	if err := f.svc.Revoke(ctx, target.Session); err != nil {
		t.Fatal(err)
	}
	f.svc.RecordAccessDenied(ctx, target, "test", auth.ReasonScopeMissing)
	want := auth.Actor{User: "admin", Session: admin.Session}
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].Kind != auth.EventSessionRevoked || evs[1].Kind != auth.EventAccessDenied {
		t.Fatalf("events by admin = %+v, want session_revoked and access_denied", evs)
	}
	for i := range evs {
		if evs[i].Actor != want {
			t.Fatalf("event %s has actor %+v, want %+v", evs[i].Kind, evs[i].Actor, want)
		}
	}
	if got := auth.ActorFrom(t.Context()); !got.IsZero() {
		t.Fatalf("ActorFrom without WithActor = %+v", got)
	}
}

func TestUsersAndAgents(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, u1 := f.human(t, "u1", "read")
	_, u2 := f.human(t, "u2", "read")
	a := f.agent(t, u1, "read")
	f.agent(t, u2, "read")
	if err := f.svc.Revoke(t.Context(), u2.Session); err != nil {
		t.Fatal(err)
	}
	users, err := f.svc.Users(t.Context(), auth.UserFilter{})
	if err != nil || len(users) != 2 {
		t.Fatalf("Users = %+v, %v", users, err)
	}
	if users[0].User != "u1" || users[0].LiveSessions != 1 || users[0].Agents != 1 || users[1].LiveSessions != 0 {
		t.Fatalf("Users = %+v", users)
	}
	one, err := f.svc.User(t.Context(), "u1")
	if err != nil || one != users[0] {
		t.Fatalf("User(u1) = %+v, %v; want %+v", one, err, users[0])
	}
	if _, missing := f.svc.User(t.Context(), "nobody"); !errors.Is(missing, auth.ErrNotFound) {
		t.Fatalf("User(nobody) err = %v, want ErrNotFound", missing)
	}
	agents, err := f.svc.Agents(t.Context(), auth.AgentFilter{Owner: "u1"})
	if err != nil || len(agents) != 1 || agents[0].ID != a.ID {
		t.Fatalf("Agents(u1) = %+v, %v", agents, err)
	}
	if got, err := f.svc.Agent(t.Context(), a.ID); err != nil || got.Owner != "u1" {
		t.Fatalf("Agent = %+v, %v", got, err)
	}
	for _, bad := range []error{
		func() error { _, err := f.svc.Users(t.Context(), auth.UserFilter{Limit: -1}); return err }(),
		func() error { _, err := f.svc.Agents(t.Context(), auth.AgentFilter{Limit: -1}); return err }(),
		func() error { _, err := f.svc.Events(t.Context(), auth.EventFilter{BeforeSeq: -1}); return err }(),
	} {
		if !errors.Is(bad, auth.ErrInvalidInput) {
			t.Fatalf("negative limit or cursor err = %v, want ErrInvalidInput", bad)
		}
	}
}

func TestSessionInfoState(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, p := f.human(t, "u1")
	state := func() auth.SessionState {
		t.Helper()
		infos, err := f.svc.Sessions(t.Context(), "u1")
		if err != nil || len(infos) != 1 {
			t.Fatalf("Sessions = %+v, %v", infos, err)
		}
		if infos[0].IdleTimeout != auth.DefaultPolicy().HumanIdle || !infos[0].AuthenticatedAt.Equal(t0) {
			t.Fatalf("SessionInfo lost IdleTimeout or AuthenticatedAt: %+v", infos[0])
		}
		return infos[0].State(f.clock.Now())
	}
	if got := state(); got != auth.SessionLive {
		t.Fatalf("new session state = %s, want live", got)
	}
	f.clock.Advance(auth.DefaultPolicy().HumanIdle)
	if got := state(); got != auth.SessionIdle {
		t.Fatalf("unused session state = %s, want idle", got)
	}
	f.clock.Advance(auth.DefaultPolicy().HumanMax)
	if got := state(); got != auth.SessionExpired {
		t.Fatalf("old session state = %s, want expired", got)
	}
	if err := f.svc.Revoke(t.Context(), p.Session); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != auth.SessionRevoked {
		t.Fatalf("revoked session state = %s, want revoked", got)
	}
}
