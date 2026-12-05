package auth_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func passkeyProof(user auth.UserID, at time.Time) auth.Proof {
	return auth.Proof{User: user, Method: auth.MethodPasskey, Factor: "cred-1", At: at, UserVerified: true}
}

func TestSessionsRecordHowTheyStarted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, p, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{
		Proofs: []auth.Proof{passkeyProof("alice", t0.Add(-time.Minute))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.AuthenticatedAt.Equal(t0.Add(-time.Minute)) || fmt.Sprint(p.Methods) != "[passkey]" || !p.MultiFactor() {
		t.Fatalf("principal = %+v, MultiFactor %v", p, p.MultiFactor())
	}
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventSessionStarted}})
	if err != nil || len(evs) != 1 || evs[0].Factor != "cred-1" || fmt.Sprint(evs[0].Methods) != "[passkey]" {
		t.Fatalf("start event = %+v, %v", evs, err)
	}
}

func TestProofMustMatchUserAndBeFresh(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cases := map[string]auth.StartOptions{
		"other user":  {Proofs: []auth.Proof{passkeyProof("bob", t0)}},
		"too old":     {Proofs: []auth.Proof{passkeyProof("alice", t0.Add(-auth.MaxProofAge-time.Second))}},
		"from future": {Proofs: []auth.Proof{passkeyProof("alice", t0.Add(time.Second))}},
		"no method":   {Proofs: []auth.Proof{{User: "alice", At: t0}}},
		"both set":    {Proofs: []auth.Proof{passkeyProof("alice", t0)}, AuthenticatedAt: t0},
	}
	for name, o := range cases {
		if _, _, err := f.svc.StartSession(t.Context(), "alice", o); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
	tok, _ := f.human(t, "alice")
	if _, _, err := f.svc.StepUp(t.Context(), tok.Reveal()); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("StepUp with no proofs: err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := f.svc.StepUp(t.Context(), tok.Reveal(), passkeyProof("bob", t0)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("StepUp with another user's proof: err = %v, want ErrInvalidInput", err)
	}
}

func TestStepUpRotatesAndElevatesOnlyTheNewToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, At: t0}
	oldTok, start, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if start.MultiFactor() {
		t.Fatal("a recovery code alone counts as multi-factor")
	}
	a := f.agent(t, start)
	agentTok, _ := f.delegate(t, start, auth.DelegateSpec{Agent: a.ID})

	// 11 minutes: past a 10-minute freshness window, inside the agent's
	// 15-minute idle timeout.
	f.clock.Advance(11 * time.Minute)
	if f.mustAuth(t, oldTok).Fresh(f.clock.Now(), 10*time.Minute) {
		t.Fatal("an 11-minute-old session is fresh within 10 minutes")
	}
	newTok, p, err := f.svc.StepUp(ctx, oldTok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatalf("StepUp: %v", err)
	}
	if fmt.Sprint(p.Methods) != "[passkey recovery]" || !p.MultiFactor() || !p.Fresh(f.clock.Now(), time.Minute) {
		t.Fatalf("stepped-up principal = %+v", p)
	}
	if got := f.mustAuth(t, newTok); !got.Fresh(f.clock.Now(), time.Minute) || fmt.Sprint(got.Methods) != "[passkey recovery]" {
		t.Fatalf("new token not elevated: %+v", got)
	}
	// The old token still works during the grace window, but isn't elevated.
	if got := f.mustAuth(t, oldTok); got.Fresh(f.clock.Now(), 10*time.Minute) || got.MultiFactor() ||
		fmt.Sprint(got.Methods) != "[recovery]" {
		t.Fatalf("rotated-out token was elevated: AuthenticatedAt %v, Methods %v", got.AuthenticatedAt, got.Methods)
	}
	// Agents delegated earlier aren't elevated, and agents are never fresh.
	if got := f.mustAuth(t, agentTok); got.Fresh(f.clock.Now(), 24*time.Hour) {
		t.Fatal("agent session is fresh")
	}
	if _, _, err = f.svc.StepUp(ctx, oldTok.Reveal(), passkeyProof("alice", f.clock.Now())); !errors.Is(err, auth.ErrRotateConflict) {
		t.Fatalf("StepUp with the rotated-out token: err = %v, want ErrRotateConflict", err)
	}
	evs, err := f.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventSessionSteppedUp}})
	if err != nil || len(evs) != 1 || fmt.Sprint(evs[0].Methods) != "[passkey]" {
		t.Fatalf("step-up event = %+v, %v", evs, err)
	}
}

func TestAgentsAreNeverFresh(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice")
	a := f.agent(t, human)
	agentTok, ap := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	if !human.Fresh(t0, time.Minute) {
		t.Fatal("a session that just started is not fresh")
	}
	if ap.Fresh(t0, time.Hour) {
		t.Fatal("an agent delegated right after sign-in is fresh")
	}
	if _, _, err := f.svc.StepUp(t.Context(), agentTok.Reveal(), passkeyProof("alice", t0)); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("StepUp on an agent session: err = %v, want ErrNotRotatable", err)
	}
}

func federatedProof(at time.Time) auth.Proof {
	return auth.Proof{User: "alice", Method: auth.MethodFederated, Factor: "federated:google:00", At: at}
}

// A sign-in through an identity provider is one factor the library can't
// inspect: it never makes a session fresh or multi-factor, can't step a
// session up, and can't extend another factor's freshness.
func TestFederatedSessionsAreNeverFresh(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, p, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{
		Scopes: []string{"read"}, Proofs: []auth.Proof{federatedProof(t0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Fresh(t0, time.Hour) || p.MultiFactor() || fmt.Sprint(p.Methods) != "[federated]" {
		t.Fatalf("federated principal = %+v, Fresh %v, MultiFactor %v", p, p.Fresh(t0, time.Hour), p.MultiFactor())
	}
	if got := f.mustAuth(t, tok); got.Fresh(t0, time.Hour) {
		t.Fatal("an authenticated federated session is fresh")
	}
	if _, _, perr := f.svc.CreatePAT(ctx, p, auth.PATSpec{Name: "ci", Scopes: []string{"read"}}); !errors.Is(perr, auth.ErrStepUpRequired) {
		t.Fatalf("CreatePAT from a federated session: err = %v, want ErrStepUpRequired", perr)
	}
	// Another federated sign-in can't step it up, even mixed with a passkey.
	for name, proofs := range map[string][]auth.Proof{
		"federated":             {federatedProof(t0)},
		"federated and passkey": {federatedProof(t0), passkeyProof("alice", t0)},
	} {
		if _, _, serr := f.svc.StepUp(ctx, tok.Reveal(), proofs...); !errors.Is(serr, auth.ErrInvalidInput) {
			t.Errorf("StepUp with %s: err = %v, want ErrInvalidInput", name, serr)
		}
	}
	// A passkey step-up makes it fresh and multi-factor.
	_, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", t0))
	if err != nil {
		t.Fatal(err)
	}
	if !stepped.Fresh(t0, time.Minute) || !stepped.MultiFactor() || fmt.Sprint(stepped.Methods) != "[federated passkey]" {
		t.Fatalf("stepped-up principal = %+v", stepped)
	}
	// A federated proof started together with an older passkey proof
	// doesn't move AuthenticatedAt past the passkey.
	f.clock.Advance(4 * time.Minute)
	_, mixed, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{
		Proofs: []auth.Proof{passkeyProof("alice", t0), federatedProof(f.clock.Now())},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !mixed.AuthenticatedAt.Equal(t0) {
		t.Fatalf("AuthenticatedAt = %v, want the passkey's %v", mixed.AuthenticatedAt, t0)
	}
}
