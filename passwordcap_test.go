package auth_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
)

func passwordProof(user auth.UserID, at time.Time) auth.Proof {
	return auth.Proof{User: user, Method: auth.MethodPassword, Factor: "password", At: at}
}

func totpProof(user auth.UserID, at time.Time) auth.Proof {
	return auth.Proof{User: user, Method: auth.MethodTOTP, Factor: "totp", At: at}
}

// passwordSession starts a session for alice with a password proof.
func (f *fixture) passwordSession(t *testing.T, extra ...auth.Proof) (auth.Token, auth.Principal) {
	t.Helper()
	proofs := append([]auth.Proof{passwordProof("alice", f.clock.Now())}, extra...)
	tok, p, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: proofs})
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	return tok, p
}

func (f *fixture) addPasskey(t *testing.T, user auth.UserID) {
	t.Helper()
	ev := auth.Event{Kind: auth.EventPasskeyAdded, At: f.clock.Now(), User: user}
	if err := f.store.InsertCredential(t.Context(), auth.CredentialRecord{ID: []byte("cred-" + user), User: user, CreatedAt: f.clock.Now()}, false, ev); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) addTOTP(t *testing.T, locked bool) {
	t.Helper()
	r := auth.TOTPRecord{User: "alice", Sealed: []byte("x"), CreatedAt: f.clock.Now(), ConfirmedAt: f.clock.Now()}
	if locked {
		r.DisabledAt = f.clock.Now()
	}
	if err := f.store.PutTOTP(t.Context(), r); err != nil {
		t.Fatal(err)
	}
}

var freshNeed = auth.Need{Action: "change.factor", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true}

func TestPasswordAloneIsSingleFactor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, p := f.passwordSession(t)
	if p.MultiFactor() || p.Assurance() != auth.AssuranceSingle || p.RecoveryOnly() {
		t.Fatalf("a password session: MultiFactor %v, Assurance %v, RecoveryOnly %v", p.MultiFactor(), p.Assurance(), p.RecoveryOnly())
	}
	if err := f.svc.Require(t.Context(), p, freshNeed); err != nil {
		t.Fatalf("a fresh password session on an account that isn't strong: %v", err)
	}
	multi := auth.Need{Action: "admin", Assurance: auth.AssuranceMulti, Human: true}
	var r *auth.Refusal
	if err := f.svc.Require(t.Context(), p, multi); !errors.As(err, &r) || r.Code != auth.CodeStrongerFactorRequired {
		t.Fatalf("a password session meeting AssuranceMulti: err = %v", err)
	}
	if _, _, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{passwordProof("bob", f.clock.Now())}}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a session from another user's password: err = %v, want ErrInvalidInput", err)
	}
	// A password together with a recovery code is no longer recovery only.
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, At: f.clock.Now()}
	_, both := f.passwordSession(t, recovery)
	if both.RecoveryOnly() {
		t.Fatal("a password with a recovery code is recovery only")
	}
}

func TestPasswordWithTOTPIsMultiFactor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addTOTP(t, false)
	_, p := f.passwordSession(t, totpProof("alice", f.clock.Now()))
	if !p.MultiFactor() || p.Assurance() != auth.AssuranceMulti {
		t.Fatalf("a password with TOTP: MultiFactor %v, Assurance %v", p.MultiFactor(), p.Assurance())
	}
	need := freshNeed
	need.Assurance = auth.AssuranceMulti
	if err := f.svc.Require(t.Context(), p, need); err != nil {
		t.Fatalf("a password with TOTP on a strong account: %v", err)
	}
}

func TestPasswordNeverStandsInForAStrongerFactor(t *testing.T) {
	t.Parallel()
	for name, strengthen := range map[string]func(*testing.T, *fixture){
		"passkey":     func(t *testing.T, f *fixture) { f.addPasskey(t, "alice") },
		"totp":        func(t *testing.T, f *fixture) { f.addTOTP(t, false) },
		"locked totp": func(t *testing.T, f *fixture) { f.addTOTP(t, true) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			ctx := t.Context()
			_, p := f.passwordSession(t)
			strengthen(t, f)
			var r *auth.Refusal
			if err := f.svc.Require(ctx, p, freshNeed); !errors.As(err, &r) || r.Code != auth.CodeStepUpRequired {
				t.Fatalf("a fresh password session on a strong account: err = %v, want step_up_required", err)
			}
			if slices.Contains(r.SatisfyWith, auth.MethodPassword) {
				t.Fatalf("SatisfyWith = %v lists the password", r.SatisfyWith)
			}
			if f.svc.Meets(ctx, p, freshNeed) {
				t.Fatal("Meets is true for a need with Within")
			}
			anyAge := auth.Need{Action: "end.session", Human: true}
			if err := f.svc.Require(ctx, p, anyAge); err != nil {
				t.Fatalf("a need without Within: %v", err)
			}
			// A recovery code proved in the same session keeps its own
			// freshness.
			recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, At: f.clock.Now()}
			_, rp := f.passwordSession(t, recovery)
			recovering := auth.Need{Action: "add.passkey", Assurance: auth.AssuranceRecovering, Within: 10 * time.Minute, Human: true}
			if err := f.svc.Require(ctx, rp, recovering); err != nil {
				t.Fatalf("a recovery code with a password: %v", err)
			}
		})
	}
}

// The password cap applies behind cachestore too: the cache passes the
// factor store through, so the service sees the account's passkey.
func TestPasswordCapAppliesThroughTheCache(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	svc, err := auth.New(cachestore.New(f.store), auth.WithClock(f.clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	_, p := f.passwordSession(t)
	f.addPasskey(t, "alice")
	var r *auth.Refusal
	if err := f.svc.Require(t.Context(), p, freshNeed); !errors.As(err, &r) || r.Code != auth.CodeStepUpRequired {
		t.Fatalf("a fresh password session on a strong account behind the cache: err = %v, want step_up_required", err)
	}
	if !slices.Contains(r.SatisfyWith, auth.MethodPasskey) {
		t.Fatalf("SatisfyWith = %v, want the passkey", r.SatisfyWith)
	}
}

func TestPasswordCantStepUpAStrongAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, p := f.passwordSession(t)
	f.addPasskey(t, "alice")
	_, _, err := f.svc.StepUp(ctx, tok.Reveal(), passwordProof("alice", f.clock.Now()))
	var r *auth.Refusal
	if !errors.As(err, &r) || r.Code != auth.CodeStrongerFactorRequired || !slices.Equal(r.SatisfyWith, []auth.Method{auth.MethodPasskey}) {
		t.Fatalf("StepUp with a password on a strong account: err = %v (%+v)", err, r)
	}
	if !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("err = %v, want it to match ErrStrongerFactorRequired", err)
	}
	if _, err = f.svc.Elevate(ctx, p, auth.For("secrets.edit", "x"), passwordProof("alice", f.clock.Now())); !errors.As(err, &r) ||
		r.Code != auth.CodeStrongerFactorRequired {
		t.Fatalf("Elevate with a password on a strong account: err = %v", err)
	}
	f.svc.FlushFailures(ctx)
	evs, err := f.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for i := range evs {
		if evs[i].Reason == auth.ReasonWeakFactor {
			actions = append(actions, evs[i].Action)
		}
	}
	if !slices.Equal(actions, []string{"step_up", "elevate"}) {
		t.Fatalf("access_denied for weak factors = %v, want step_up and elevate", actions)
	}
	// The password next to a passkey proof is fine.
	if _, _, err = f.svc.StepUp(ctx, tok.Reveal(), passwordProof("alice", f.clock.Now()), passkeyProof("alice", f.clock.Now())); err != nil {
		t.Fatalf("StepUp with a password and a passkey: %v", err)
	}
}

func TestPasswordStepsUpAnAccountThatIsntStrong(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, p := f.passwordSession(t)
	f.clock.Advance(11 * time.Minute)
	if f.svc.Meets(ctx, f.mustAuth(t, tok), freshNeed) {
		t.Fatal("an 11-minute-old password session meets a 10-minute need")
	}
	_, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passwordProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatalf("StepUp: %v", err)
	}
	if err = f.svc.Require(ctx, stepped, freshNeed); err != nil {
		t.Fatalf("after a password step-up: %v", err)
	}
	purpose := auth.For("secrets.edit", "x")
	if _, err = f.svc.Elevate(ctx, p, purpose, passwordProof("alice", f.clock.Now())); err != nil {
		t.Fatalf("Elevate: %v", err)
	}
	if err = f.svc.Require(ctx, p, auth.Need{Action: "secrets.edit", Human: true, Purpose: purpose}); err != nil {
		t.Fatalf("a need with the elevated purpose: %v", err)
	}
}

// brokenFactors fails every factor read.
type brokenFactors struct{ *memstore.Store }

var errBroken = errors.New("store unavailable")

func (brokenFactors) ListCredentials(context.Context, auth.UserID) ([]auth.CredentialRecord, error) {
	return nil, errBroken
}

func (brokenFactors) TOTP(context.Context, auth.UserID) (auth.TOTPRecord, error) {
	return auth.TOTPRecord{}, errBroken
}

func TestPasswordCapFailsClosed(t *testing.T) {
	t.Parallel()
	st := brokenFactors{memstore.New()}
	svc, err := auth.New(st)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now()
	tok, p, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passwordProof("alice", now)}})
	if err != nil {
		t.Fatal(err)
	}
	var r *auth.Refusal
	if err = svc.Require(ctx, p, freshNeed); err == nil || errors.As(err, &r) || !errors.Is(err, errBroken) {
		t.Fatalf("Require with a broken store: err = %v, want the store error", err)
	}
	if svc.Meets(ctx, p, freshNeed) {
		t.Fatal("Meets is true with a broken store")
	}
	if _, _, err = svc.StepUp(ctx, tok.Reveal(), passwordProof("alice", time.Now())); !errors.Is(err, errBroken) {
		t.Fatalf("StepUp with a broken store: err = %v, want the store error", err)
	}
	// A passkey session needs no read, so it isn't affected.
	_, pk, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", time.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Require(ctx, pk, freshNeed); err != nil {
		t.Fatalf("a passkey session with a broken store: %v", err)
	}
}

func TestPasswordSignInNeedsTOTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	pending, err := f.svc.BeginSignIn(ctx, passwordProof("alice", f.clock.Now()), auth.StartOptions{})
	if err != nil || len(pending.Needs) != 0 {
		t.Fatalf("BeginSignIn without TOTP: %+v, %v", pending, err)
	}
	f.addTOTP(t, false)
	pending, err = f.svc.BeginSignIn(ctx, passwordProof("alice", f.clock.Now()), auth.StartOptions{})
	if err != nil || !slices.Equal(pending.Needs, []auth.Method{auth.MethodTOTP}) {
		t.Fatalf("BeginSignIn with TOTP: Needs %v, %v; want [totp]", pending.Needs, err)
	}
	if _, _, err = f.svc.CompleteSignIn(ctx, pending.Token); err == nil {
		t.Fatal("CompleteSignIn without the TOTP proof succeeded")
	}
}

func TestPasswordCantClaimOrApprove(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, p := f.passwordSession(t)
	for _, n := range []auth.Need{auth.NeedClaimAgent, auth.NeedSignupOverride} {
		var r *auth.Refusal
		if err := f.svc.Require(ctx, p, n); !errors.As(err, &r) || r.Code != auth.CodeStrongerFactorRequired {
			t.Fatalf("%s with a password session: err = %v, want stronger_factor_required", n.Action, err)
		}
	}
	human, _, req, err := approvalFixture(t, f, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	proof := passwordProof("alice", f.clock.Now())
	proof.Receipt = &auth.Receipt{Approval: req.ID, Digest: req.Digest}
	if err = f.svc.Approve(ctx, human, req.ID, proof); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("approving with a password: err = %v, want ErrFactorRejected", err)
	}
}
