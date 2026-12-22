package auth_test

import (
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// A password can't elevate an account with a passkey, and neither can a
// federated proof. Both together can't either.
func TestFederatedProofCantHideAPasswordInAnElevation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.addPasskey(t, "alice")
	_, p, serr := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", f.clock.Now())}})
	if serr != nil {
		t.Fatal(serr)
	}
	f.clock.Advance(30 * time.Minute)
	purpose := auth.For("secrets.edit", "x")
	need := auth.Need{Action: "secrets.edit", Human: true, Assurance: auth.AssuranceMulti, Within: 5 * time.Minute, Purpose: purpose}
	now := f.clock.Now()
	pw := passwordProof("alice", now)
	fed := auth.Proof{User: "alice", Method: auth.MethodFederated, At: now}
	_, alone := f.svc.Elevate(ctx, p, purpose, pw)
	if alone == nil {
		t.Fatal("setup: password alone should be refused")
	}
	if err := f.svc.Require(ctx, p, need); err == nil {
		t.Fatal("setup: need should be refused before elevation")
	}
	_, err := f.svc.Elevate(ctx, p, purpose, pw, fed)
	if err == nil {
		t.Errorf("password + federated elevated a strong account; Require(multi, 5 min) = %v", f.svc.Require(ctx, p, need))
	}
}
