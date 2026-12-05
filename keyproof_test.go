package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	auth "tensile.tools/auth"
)

// Key thumbprints: 43 base64url characters, as RFC 7638 produces.
const (
	keyA = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	keyB = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
)

// spentIDs is a replay check that remembers every proof ID.
type spentIDs struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (s *spentIDs) spender(id string) func(context.Context) error {
	return func(context.Context) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.seen == nil {
			s.seen = map[string]bool{}
		}
		if s.seen[id] {
			return auth.ErrProofReplayed
		}
		s.seen[id] = true
		return nil
	}
}

// proofCtx returns a context carrying a valid proof by key jkt for tok.
func proofCtx(ctx context.Context, ids *spentIDs, id, jkt string, tok auth.Token) context.Context {
	return auth.WithKeyProof(ctx, auth.KeyProof{
		Thumbprint: jkt, TokenHash: auth.TokenHash(tok.Reveal()), Spend: ids.spender(id),
	})
}

// boundAgent returns a session of a new agent of alice bound to keyA.
func boundAgent(t *testing.T, f *fixture) (auth.Token, auth.Principal) {
	t.Helper()
	_, human := f.human(t, "alice", "read", "write")
	a := f.agent(t, human, "read", "write")
	return f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read"}, KeyThumbprint: keyA})
}

func TestBoundTokensNeedAProofFromTheirKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, p := boundAgent(t, f)
	if p.KeyThumbprint != keyA {
		t.Fatalf("KeyThumbprint = %q, want %q", p.KeyThumbprint, keyA)
	}
	ids := &spentIDs{}
	ctx := t.Context()

	// A stolen bound token sent as a Bearer token, without a proof.
	f.mustReject(t, tok, auth.ReasonKeyRequired)

	// The token with a proof from the thief's own key.
	_, err := f.svc.Authenticate(proofCtx(ctx, ids, "1", keyB, tok), tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonKeyMismatch)

	// A proof from the right key for a different token.
	other := auth.WithKeyProof(ctx, auth.KeyProof{Thumbprint: keyA, TokenHash: auth.TokenHash("x"), Spend: ids.spender("2")})
	_, err = f.svc.Authenticate(other, tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonProofTokenMismatch)

	// A proof that failed its own checks keeps its reason.
	failed := auth.WithKeyProof(ctx, auth.KeyProof{Thumbprint: keyA, Failure: "proof_signature", Spend: ids.spender("3")})
	_, err = f.svc.Authenticate(failed, tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, "proof_signature")

	// A proof without a replay check.
	unchecked := auth.WithKeyProof(ctx, auth.KeyProof{Thumbprint: keyA, TokenHash: auth.TokenHash(tok.Reveal())})
	_, err = f.svc.Authenticate(unchecked, tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonProofReplayed)

	// A valid proof works once.
	good := proofCtx(ctx, ids, "4", keyA, tok)
	got, err := f.svc.Authenticate(good, tok.Reveal())
	if err != nil || got.Session != p.Session || got.KeyThumbprint != keyA {
		t.Fatalf("Authenticate with a valid proof = %+v, %v", got, err)
	}
	_, err = f.svc.Authenticate(good, tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonProofReplayed)

	// Every rejection is recorded against the session, with its reason.
	want := []auth.Reason{
		auth.ReasonKeyRequired, auth.ReasonKeyMismatch, auth.ReasonProofTokenMismatch,
		"proof_signature", auth.ReasonProofReplayed, auth.ReasonProofReplayed,
	}
	rejected := f.stored(t, auth.EventTokenRejected)
	if len(rejected) != len(want) {
		t.Fatalf("token_rejected events = %+v, want %d", rejected, len(want))
	}
	for i, ev := range rejected {
		if ev.Reason != want[i] || ev.Session != p.Session || ev.Agent != p.Agent {
			t.Errorf("event %d = %+v, want reason %q for session %s", i, ev, want[i], p.Session)
		}
	}

	// Introspection sees the binding without a proof.
	if in, err := f.svc.Inspect(ctx, tok.Reveal()); err != nil || in.KeyThumbprint != keyA {
		t.Fatalf("Inspect = %+v, %v", in, err)
	}
}

func TestProofsWithUnboundTokensAreRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice", "read")
	ids := &spentIDs{}
	_, err := f.svc.Authenticate(proofCtx(t.Context(), ids, "1", keyA, tok), tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonNotKeyBound)

	// At a token endpoint, a proof may bind a token being issued.
	binding := auth.WithKeyProof(t.Context(), auth.KeyProof{Thumbprint: keyA, AllowUnbound: true, Spend: ids.spender("2")})
	if _, err := f.svc.Authenticate(binding, tok.Reveal()); err != nil {
		t.Fatalf("AllowUnbound: %v", err)
	}
	if _, err := f.svc.Authenticate(binding, tok.Reveal()); auth.ReasonOf(err) != auth.ReasonProofReplayed {
		t.Fatalf("a replayed binding proof: %v (reason %q)", err, auth.ReasonOf(err))
	}
	// An unbound token without a proof keeps working as a Bearer token.
	f.mustAuth(t, tok)
}

func TestReplayCheckOutageIsNotRejection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := boundAgent(t, f)
	down := auth.WithKeyProof(t.Context(), auth.KeyProof{
		Thumbprint: keyA, TokenHash: auth.TokenHash(tok.Reveal()),
		Spend: func(context.Context) error { return errors.New("replay store down") },
	})
	_, err := f.svc.Authenticate(down, tok.Reveal())
	if err == nil || errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("err = %v, want a server error", err)
	}
}

func TestChildInheritsTheKeyBinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "read", "write")
	a := f.agent(t, human, "read", "write")
	ctx := t.Context()
	ids := &spentIDs{}

	// An unbound parent produces an unbound child by default.
	_, unbound := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read"}})
	if unbound.KeyThumbprint != "" {
		t.Fatalf("unbound child KeyThumbprint = %q", unbound.KeyThumbprint)
	}

	tok, bound := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read", "write"}, KeyThumbprint: keyA})
	parent, err := f.svc.Authenticate(proofCtx(ctx, ids, "1", keyA, tok), tok.Reveal())
	if err != nil || parent.Session != bound.Session {
		t.Fatalf("Authenticate parent: %+v, %v", parent, err)
	}

	// A child of a bound session inherits the binding.
	childTok, child := f.delegate(t, parent, auth.DelegateSpec{Scopes: []string{"read"}})
	if child.KeyThumbprint != keyA {
		t.Fatalf("child KeyThumbprint = %q, want the parent's %q", child.KeyThumbprint, keyA)
	}
	f.mustReject(t, childTok, auth.ReasonKeyRequired)
	if _, err = f.svc.Authenticate(proofCtx(ctx, ids, "2", keyA, childTok), childTok.Reveal()); err != nil {
		t.Fatalf("child with the parent's key: %v", err)
	}

	// Or binds to its own key, and then the parent's key doesn't work.
	ownTok, own := f.delegate(t, parent, auth.DelegateSpec{Scopes: []string{"read"}, KeyThumbprint: keyB})
	if own.KeyThumbprint != keyB {
		t.Fatalf("own-key child KeyThumbprint = %q, want %q", own.KeyThumbprint, keyB)
	}
	_, err = f.svc.Authenticate(proofCtx(ctx, ids, "3", keyA, ownTok), ownTok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonKeyMismatch)

	// A grandchild of a bound session is bound too.
	if _, g := f.delegate(t, child, auth.DelegateSpec{Scopes: []string{"read"}}); g.KeyThumbprint != keyA {
		t.Fatalf("grandchild KeyThumbprint = %q, want %q", g.KeyThumbprint, keyA)
	}

	// Thumbprints must be RFC 7638 SHA-256 thumbprints.
	for _, bad := range []string{"short", keyA + "A", "NzbLsXh8uDCcd+6MNwXF4W/7noWXFZAfHkxZsRGC9Xs", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9X="} {
		if _, _, err := f.svc.Delegate(ctx, parent, auth.DelegateSpec{Scopes: []string{"read"}, KeyThumbprint: bad}); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("thumbprint %q: err = %v, want ErrInvalidInput", bad, err)
		}
	}
}

func TestRequireAgentKeysRefusesUnboundSessions(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy(), auth.RequireAgentKeys())
	ctx := t.Context()
	_, human := f.freshHuman(t, "alice", "read", "write")
	a := f.agent(t, human, "read")

	if _, _, err := f.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read"}}); !errors.Is(err, auth.ErrKeyRequired) {
		t.Fatalf("Delegate without a key: err = %v, want ErrKeyRequired", err)
	}
	tok, bound := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read"}, KeyThumbprint: keyA})
	parent, err := f.svc.Authenticate(proofCtx(ctx, &spentIDs{}, "1", keyA, tok), tok.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	// A bound parent names the key for its children.
	if _, child := f.delegate(t, parent, auth.DelegateSpec{Scopes: []string{"read"}}); child.KeyThumbprint != bound.KeyThumbprint {
		t.Fatalf("child KeyThumbprint = %q", child.KeyThumbprint)
	}

	// Signup and claim need a key too.
	if _, err = f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "claude-code"}); !errors.Is(err, auth.ErrKeyRequired) {
		t.Fatalf("RegisterAgent without a key: err = %v, want ErrKeyRequired", err)
	}
	reg, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "claude-code", KeyThumbprint: keyB})
	if err != nil || reg.Principal.KeyThumbprint != keyB {
		t.Fatalf("RegisterAgent with a key = %+v, %v", reg.Principal, err)
	}
	f.mustReject(t, reg.Token, auth.ReasonKeyRequired)
	if _, err = f.svc.ClaimAgent(ctx, human, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); !errors.Is(err, auth.ErrKeyRequired) {
		t.Fatalf("ClaimAgent without a key: err = %v, want ErrKeyRequired", err)
	}
	if _, err = f.svc.ClaimAgent(ctx, human, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}, KeyThumbprint: keyB}); err != nil {
		t.Fatalf("ClaimAgent with a key: %v", err)
	}
	collected, cp, err := f.svc.CollectClaim(proofCtx(ctx, &spentIDs{}, "c", keyB, reg.Token), reg.Token.Reveal())
	if err != nil || cp.KeyThumbprint != keyB {
		t.Fatalf("CollectClaim = %+v, %v", cp, err)
	}
	f.mustReject(t, collected, auth.ReasonKeyRequired)

	// Human sessions are never bound.
	f.human(t, "bob", "read")
}

func TestClaimDoesNotInheritTheClaimersKey(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	_, human := f.freshHuman(t, "alice", "read")
	reg, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	// A claimer bound to another agent's key must not pass that key to
	// the claimed agent, which doesn't hold it.
	claimer := human
	claimer.KeyThumbprint = keyB
	if _, err = f.svc.ClaimAgent(ctx, claimer, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	_, cp, err := f.svc.CollectClaim(ctx, reg.Token.Reveal())
	if err != nil || cp.KeyThumbprint != "" {
		t.Fatalf("CollectClaim = %+v, %v; want an unbound session", cp, err)
	}
}

func TestCollectingABoundSignupNeedsItsKey(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	_, human := f.freshHuman(t, "alice", "read")
	reg, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "claude-code", KeyThumbprint: keyA})
	if err != nil {
		t.Fatal(err)
	}
	// The claimer names no key, so the claimed session is unbound.
	if _, err = f.svc.ClaimAgent(ctx, human, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	ids := &spentIDs{}

	// A thief holding the bound signup token, without the key.
	_, _, err = f.svc.CollectClaim(ctx, reg.Token.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonKeyRequired)
	_, _, err = f.svc.CollectClaim(proofCtx(ctx, ids, "1", keyB, reg.Token), reg.Token.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonKeyMismatch)

	// The agent, with a proof from its signup key, still collects.
	if _, _, err = f.svc.CollectClaim(proofCtx(ctx, ids, "2", keyA, reg.Token), reg.Token.Reveal()); err != nil {
		t.Fatalf("CollectClaim with the signup key: %v", err)
	}
}
