package auth_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/recovery"
)

// recoveryFixture gives alice a set of recovery codes and returns them.
func recoveryFixture(t *testing.T, totp bool, opts ...auth.Option) (*fixture, *recovery.Codes, []string) {
	t.Helper()
	f := newFixture(t, opts...)
	codes, err := recovery.New(f.svc, f.store)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", t0)}})
	if err != nil {
		t.Fatal(err)
	}
	list, err := codes.Generate(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if totp {
		if err := f.store.PutTOTP(t.Context(), auth.TOTPRecord{User: "alice", Sealed: []byte("x"), CreatedAt: t0, ConfirmedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	return f, codes, list
}

func (f *fixture) codesLeft(t *testing.T) int {
	t.Helper()
	n, err := f.store.CountRecoveryCodes(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRecoveryCodeIsSpentOnlyWhenSignInCompletes(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, true)
	ctx := t.Context()
	proof, err := codes.Check(ctx, list[0])
	if err != nil {
		t.Fatal(err)
	}
	pending, err := f.svc.BeginSignIn(ctx, proof, auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pending.Needs, []auth.Method{auth.MethodTOTP}) || pending.User != "alice" {
		t.Fatalf("pending = %+v, want alice needing totp", pending)
	}
	if _, err = f.svc.Authenticate(ctx, pending.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("a pending token authenticated: err = %v", err)
	}
	// Leaving at the TOTP prompt, or finishing without TOTP, keeps the code.
	if _, _, err = f.svc.CompleteSignIn(ctx, pending.Token); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("completing without TOTP: err = %v, want ErrSignInIncomplete", err)
	}
	if n := f.codesLeft(t); n != recovery.Count {
		t.Fatalf("codes left after an incomplete sign-in = %d, want %d", n, recovery.Count)
	}

	again, err := f.svc.BeginSignIn(ctx, proof, auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(2 * time.Minute)
	totp := auth.Proof{User: "alice", Method: auth.MethodTOTP, Factor: "totp", At: f.clock.Now()}
	_, p, err := f.svc.CompleteSignIn(ctx, again.Token, totp)
	if err != nil {
		t.Fatal(err)
	}
	if !p.MultiFactor() || p.RecoveryOnly() {
		t.Fatalf("recovery code and TOTP: principal %+v, want multi-factor", p)
	}
	if n := f.codesLeft(t); n != recovery.Count-1 {
		t.Fatalf("codes left = %d, want %d", n, recovery.Count-1)
	}
	if _, _, err = f.svc.CompleteSignIn(ctx, again.Token, totp); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("a pending token worked twice: err = %v", err)
	}
}

func TestReservedCodeWorksOnce(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, false)
	ctx := t.Context()
	proof, err := codes.Check(ctx, list[0])
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.svc.BeginSignIn(ctx, proof, auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.svc.BeginSignIn(ctx, proof, auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Needs) != 0 {
		t.Fatalf("an account without TOTP needs %v", a.Needs)
	}
	if _, p, cerr := f.svc.CompleteSignIn(ctx, a.Token); cerr != nil || !p.RecoveryOnly() {
		t.Fatalf("first sign-in with the code: %+v, %v", p, cerr)
	}
	if _, _, err = f.svc.CompleteSignIn(ctx, b.Token); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("second sign-in with the same code: err = %v, want ErrFactorRejected", err)
	}
	if _, _, err = f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{proof}}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("StartSession with a spent reservation: err = %v, want ErrFactorRejected", err)
	}
	// A checked proof passed straight to StartSession spends its code.
	other, err := codes.Check(ctx, list[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{other}}); err != nil {
		t.Fatal(err)
	}
	if _, err = codes.Check(ctx, list[1]); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("checking a spent code: err = %v, want ErrFactorRejected", err)
	}
}

func TestExpiredPendingSignInReleasesTheCode(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, true)
	ctx := t.Context()
	proof, err := codes.Check(ctx, list[0])
	if err != nil {
		t.Fatal(err)
	}
	pending, err := f.svc.BeginSignIn(ctx, proof, auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(auth.PendingTTL + time.Second)
	totp := auth.Proof{User: "alice", Method: auth.MethodTOTP, Factor: "totp", At: f.clock.Now()}
	if _, _, err = f.svc.CompleteSignIn(ctx, pending.Token, totp); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("an expired pending sign-in: err = %v, want ErrSignInIncomplete", err)
	}
	if n := f.codesLeft(t); n != recovery.Count {
		t.Fatalf("codes left after expiry = %d, want %d", n, recovery.Count)
	}
	if _, _, err = f.svc.CompleteSignIn(ctx, "tsp_not_pending"); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("a session token as a pending token: err = %v", err)
	}
	if p := auth.Describe(auth.ErrSignInIncomplete); p.Status != 401 || p.Code != "sign_in_incomplete" {
		t.Fatalf("Describe(ErrSignInIncomplete) = %+v", p)
	}
}

func TestPasskeySignInNeedsNothingMore(t *testing.T) {
	t.Parallel()
	f, _, _ := recoveryFixture(t, true)
	pending, err := f.svc.BeginSignIn(t.Context(), passkeyProof("alice", t0), auth.StartOptions{Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending.Needs) != 0 {
		t.Fatalf("a passkey sign-in needs %v", pending.Needs)
	}
	if _, p, err := f.svc.CompleteSignIn(t.Context(), pending.Token); err != nil || !p.Has("repo") {
		t.Fatalf("CompleteSignIn: %+v, %v", p, err)
	}
}

func TestPendingTokensAreTheirOwnKind(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pending, err := f.svc.BeginSignIn(t.Context(), passkeyProof("alice", t0), auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending.Token) < 4 || pending.Token[:4] != "tsi_" {
		t.Fatalf("pending token %q doesn't start with tsi_", pending.Token[:4])
	}
	tok, _ := f.human(t, "alice")
	if _, _, err = f.svc.CompleteSignIn(t.Context(), tok.Reveal()); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("a session token as a pending token: err = %v", err)
	}
}
