package auth_test

import (
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestElevationCountsOnlyForItsPurpose(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, p := f.human(t, "alice")
	f.clock.Advance(time.Hour)
	prod := auth.For("secrets.edit", "repo:acme/api:prod")
	editProd := auth.Need{Action: "secrets.edit", Assurance: auth.AssuranceMulti, Human: true, Purpose: prod}
	deleteOrg := auth.Need{Action: "org.delete", Assurance: auth.AssuranceMulti, Within: 10 * time.Minute, Human: true}

	// A plain step-up doesn't satisfy a need with a purpose.
	_, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	err = f.svc.Require(ctx, stepped, editProd)
	if pr := auth.Describe(err); !errors.Is(err, auth.ErrStepUpRequired) || pr.Challenge == nil || pr.Challenge.Purpose == nil || *pr.Challenge.Purpose != prod {
		t.Fatalf("plain step-up for a purpose need: err = %v, problem %+v", err, pr)
	}

	// An elevation satisfies only its own purpose, and doesn't make the
	// session fresh for anything else.
	if _, err = f.svc.Elevate(ctx, p, prod, passkeyProof("alice", f.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if err = f.svc.Require(ctx, p, editProd); err != nil {
		t.Fatalf("the elevated purpose: %v", err)
	}
	staging := editProd
	staging.Purpose = auth.For("secrets.edit", "repo:acme/api:staging")
	if err = f.svc.Require(ctx, p, staging); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("another resource: err = %v, want a step-up", err)
	}
	if err = f.svc.Require(ctx, f.mustAuth(t, tok), deleteOrg); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("an unrelated need after elevation: err = %v, want a step-up", err)
	}
	f.clock.Advance(time.Minute)
	if _, err = f.svc.Elevate(ctx, p, prod, passkeyProof("alice", f.clock.Now())); err != nil {
		t.Fatalf("elevating again for the same purpose: %v", err)
	}
	if at, eerr := f.svc.Elevation(ctx, p, prod); eerr != nil || !at.Equal(f.clock.Now()) {
		t.Fatalf("Elevation = %v, %v", at, eerr)
	}

	// It lapses after the need's window.
	f.clock.Advance(11 * time.Minute)
	if err = f.svc.Require(ctx, p, editProd); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("an 11-minute-old elevation: err = %v, want a step-up", err)
	}
	if evs := f.stored(t, auth.EventSessionElevated); len(evs) != 2 || evs[0].Session != p.Session {
		t.Fatalf("session_elevated events = %+v", evs)
	}
}

func TestOnlyHumansWithRealProofsElevate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, p := f.human(t, "alice")
	a := f.agent(t, p)
	_, agent := f.delegate(t, p, auth.DelegateSpec{Agent: a.ID})
	purpose := auth.For("secrets.edit", "x")
	if _, err := f.svc.Elevate(ctx, agent, purpose, passkeyProof("alice", t0)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("an agent elevating: err = %v", err)
	}
	if _, err := f.svc.Elevate(ctx, p, purpose, passkeyProof("bob", t0)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("elevating with another user's proof: err = %v", err)
	}
	fed := auth.Proof{User: "alice", Method: auth.MethodFederated, At: t0}
	if _, err := f.svc.Elevate(ctx, p, purpose, fed); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("elevating with a federated sign-in: err = %v", err)
	}
	if _, err := f.svc.Elevate(ctx, p, auth.Purpose{}, passkeyProof("alice", t0)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("elevating for no purpose: err = %v", err)
	}
	// A principal built by hand, or a revoked session, can't be elevated.
	forged := p
	forged.Session = "ses_made_up"
	if _, err := f.svc.Elevate(ctx, forged, purpose, passkeyProof("alice", t0)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("elevating a made-up session: err = %v", err)
	}
	_, bob := f.human(t, "bob")
	stolen := p
	stolen.Session = bob.Session
	if _, err := f.svc.Elevate(ctx, stolen, purpose, passkeyProof("alice", t0)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("elevating another user's session: err = %v", err)
	}
	if err := f.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Elevate(ctx, p, purpose, passkeyProof("alice", t0)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("elevating a revoked session: err = %v", err)
	}
}
