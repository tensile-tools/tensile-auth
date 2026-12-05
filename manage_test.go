package auth_test

import (
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestRevokeOwnNeverTouchesAnotherAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, alice := f.human(t, "alice")
	bobTok, bob := f.human(t, "bob")
	if err := f.svc.RevokeOwn(ctx, alice, bob.Session); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("alice revoking bob's session: err = %v, want ErrNotFound", err)
	}
	f.mustAuth(t, bobTok)
	a := f.agent(t, bob)
	if err := f.svc.RevokeOwnAgent(ctx, alice, a.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("alice revoking bob's agent: err = %v, want ErrNotFound", err)
	}
	other, _ := f.human(t, "alice")
	if err := f.svc.RevokeOwn(ctx, alice, f.mustAuth(t, other).Session); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, other, auth.ReasonRevoked)
	mine := f.agent(t, alice)
	if err := f.svc.RevokeOwnAgent(ctx, alice, mine.ID); err != nil {
		t.Fatal(err)
	}
	_, agentP := f.delegate(t, bob, auth.DelegateSpec{Agent: a.ID})
	if err := f.svc.RevokeOwn(ctx, agentP, bob.Session); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("an agent revoking its human's session: err = %v, want a human_required refusal", err)
	}
}

func TestRevokeOthersKeepsTheCallerAndRefusesRecovery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	keepTok, keep := f.human(t, "alice", "repo")
	a := f.agent(t, keep, "repo")
	agentTok, _ := f.delegate(t, keep, auth.DelegateSpec{Agent: a.ID})
	otherTok, _ := f.human(t, "alice", "repo")
	patTok, _, err := f.svc.CreatePAT(ctx, keep, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: t0}
	_, recovering, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.RevokeOthers(ctx, recovering); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("RevokeOthers from recovery mode: err = %v", err)
	}
	n, err := f.svc.RevokeOthers(ctx, keep)
	if err != nil || n != 3 {
		t.Fatalf("RevokeOthers = %d, %v; want 3 (a session, a PAT, and the recovery session)", n, err)
	}
	f.mustAuth(t, keepTok)
	f.mustAuth(t, agentTok)
	f.mustReject(t, otherTok, auth.ReasonRevoked)
	f.mustReject(t, patTok, auth.ReasonRevoked)
	f.clock.Advance(11 * time.Minute)
	if _, err := f.svc.RevokeOthers(ctx, keep); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("RevokeOthers from a stale session: err = %v", err)
	}
}

func TestListSessionsFilters(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, p := f.human(t, "alice", "repo")
	a := f.agent(t, p, "repo")
	f.delegate(t, p, auth.DelegateSpec{Agent: a.ID})
	gone, _ := f.human(t, "alice")
	if err := f.svc.Revoke(ctx, f.mustAuth(t, gone).Session); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		f    auth.SessionFilter
		want int
	}{
		"all":         {auth.SessionFilter{}, 3},
		"live":        {auth.SessionFilter{Live: true}, 2},
		"agent":       {auth.SessionFilter{Agent: a.ID}, 1},
		"human, live": {auth.SessionFilter{Kinds: []auth.SessionKind{auth.SessionHuman}, Live: true}, 1},
	} {
		got, err := f.svc.ListSessions(ctx, "alice", tc.f)
		if err != nil || len(got) != tc.want {
			t.Errorf("%s: %d sessions, %v; want %d", name, len(got), err, tc.want)
		}
	}
}

func TestRecoveryModeCantRevokeTheOwnersOtherSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	ownerTok, owner := f.human(t, "alice")
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: t0}
	recTok, recovering, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	// A stolen recovery code can't sign the owner out of the devices that
	// could undo the recovery.
	if err = f.svc.RevokeOwn(ctx, recovering, owner.Session); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("recovery mode revoking the owner's session: err = %v, want ErrStrongerFactorRequired", err)
	}
	f.mustAuth(t, ownerTok)
	// It can still end itself, and the owner can end it.
	if err = f.svc.RevokeOwn(ctx, recovering, recovering.Session); err != nil {
		t.Fatalf("recovery mode revoking itself: %v", err)
	}
	f.mustReject(t, recTok, auth.ReasonRevoked)
	_, again, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.svc.RevokeOwn(ctx, owner, again.Session); err != nil {
		t.Fatalf("the owner revoking the recovery session: %v", err)
	}
}
