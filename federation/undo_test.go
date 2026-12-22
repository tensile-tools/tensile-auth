package federation_test

import (
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// Undoing a recovery unlinks an identity linked since, and keeps one
// linked before.
func TestUndoRecoveryUnlinksIdentitiesLinkedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withoutSignUp())
	ctx := t.Context()
	f.addPasskey(t, "alice")
	oldTok, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{
		User: "alice", Method: auth.MethodPasskey, Factor: "passkey:01", At: f.clock.Now(), UserVerified: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	_, linker, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{
		User: "alice", Method: auth.MethodPasskey, Factor: "passkey:01", At: f.clock.Now(), UserVerified: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.linkGoogle(t, linker, "alice-google"); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	// Attacker: stolen recovery code, then a passkey of their own, which is
	// the step-up that recovery mode allows, then their own Google account.
	recTok, rec, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{
		User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: f.clock.Now(),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	ev := auth.Event{Kind: auth.EventPasskeyAdded, At: f.clock.Now(), User: "alice"}
	if err = f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("mallory"), User: "alice", CreatedAt: f.clock.Now(), Data: []byte("{}")}, false, ev); err != nil {
		t.Fatal(err)
	}
	_, stepped, err := f.svc.StepUp(ctx, recTok.Reveal(), auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "passkey:02", At: f.clock.Now(), UserVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.linkGoogle(t, stepped, "mallory"); err != nil {
		t.Fatalf("link during the recovery hold: %v", err)
	}
	// Alice presses "That wasn't me".
	f.clock.Advance(time.Minute)
	_, old, err := f.svc.StepUp(ctx, oldTok.Reveal(), auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "passkey:01", At: f.clock.Now(), UserVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.svc.UndoRecovery(ctx, old, rec.Session)
	if err != nil {
		t.Fatal(err)
	}
	if left := f.identities(t, "alice"); res.Identities != 1 || len(left) != 1 || left[0].Subject != "alice-google" {
		t.Errorf("UndoRecovery = %+v, identities left %+v; want 1 unlinked and alice-google left", res, left)
	}
	in, err := f.signInGoogle(t, "mallory", "mallory@example.com")
	if err != nil {
		return // refused: fixed
	}
	tok, p, err := f.svc.StartSession(ctx, in.Proof.User, auth.StartOptions{Proofs: []auth.Proof{in.Proof}})
	if err == nil && tok.Reveal() != "" {
		t.Fatalf("attacker signs in again after the undo as %q, assurance %v", p.User, p.Assurance())
	}
}
