package auth_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestAssuranceLevels(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		p    auth.Principal
		want auth.Assurance
	}{
		"passkey":           {auth.Principal{Kind: auth.SessionHuman, Methods: []auth.Method{auth.MethodPasskey}}, auth.AssuranceMulti},
		"TOTP and recovery": {auth.Principal{Kind: auth.SessionHuman, Methods: []auth.Method{auth.MethodRecovery, auth.MethodTOTP}}, auth.AssuranceMulti},
		"federated":         {auth.Principal{Kind: auth.SessionHuman, Methods: []auth.Method{auth.MethodFederated}}, auth.AssuranceSingle},
		"no proofs":         {auth.Principal{Kind: auth.SessionHuman}, auth.AssuranceSingle},
		"recovery":          {auth.Principal{Kind: auth.SessionHuman, Methods: []auth.Method{auth.MethodRecovery}}, auth.AssuranceRecovering},
		"agent":             {auth.Principal{Kind: auth.SessionAgent, Agent: "agt_1", Methods: []auth.Method{auth.MethodPasskey}}, auth.AssuranceNone},
		"PAT":               {auth.Principal{Kind: auth.SessionPAT, Methods: []auth.Method{auth.MethodPasskey}}, auth.AssuranceNone},
	} {
		if got := tc.p.Assurance(); got != tc.want {
			t.Errorf("%s: Assurance = %v, want %v", name, got, tc.want)
		}
	}
	for _, a := range []auth.Assurance{auth.AssuranceNone, auth.AssuranceRecovering, auth.AssuranceSingle, auth.AssuranceMulti} {
		b, err := a.MarshalText()
		var back auth.Assurance
		if err != nil || back.UnmarshalText(b) != nil || back != a {
			t.Errorf("%v doesn't round-trip: %q, %v", a, b, err)
		}
	}
}

func TestRequireChecksInOrder(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	_, agent := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: t0}
	_, recovering, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	need := auth.Need{Action: "repo.delete", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true, Scopes: []string{"repo"}}
	for name, tc := range map[string]struct {
		p      auth.Principal
		n      auth.Need
		code   auth.ProblemCode
		reason auth.Reason
		is     error
	}{
		"agent":         {agent, need, auth.CodeHumanRequired, auth.ReasonNotHuman, auth.ErrStepUpRequired},
		"missing scope": {human, auth.Need{Action: "admin", Scopes: []string{"admin"}}, auth.CodeScopeMissing, auth.ReasonScopeMissing, auth.ErrScopeMissing},
		"recovery code": {recovering, need, auth.CodeStrongerFactorRequired, auth.ReasonRecoveryOnly, auth.ErrStrongerFactorRequired},
		"single factor": {human, auth.Need{Action: "x", Assurance: auth.AssuranceMulti}, auth.CodeStrongerFactorRequired, auth.ReasonWeakFactor, auth.ErrStepUpRequired},
	} {
		err := f.svc.Require(ctx, tc.p, tc.n)
		var r *auth.Refusal
		if !errors.As(err, &r) || r.Code != tc.code || !errors.Is(err, tc.is) {
			t.Errorf("%s: err = %v, want a %s refusal matching %v", name, err, tc.code, tc.is)
			continue
		}
		denied := f.stored(t, auth.EventAccessDenied)
		if last := denied[len(denied)-1]; last.Reason != tc.reason || last.Action != tc.n.Action {
			t.Errorf("%s: recorded %s for %q, want %s for %q", name, last.Reason, last.Action, tc.reason, tc.n.Action)
		}
	}
	if err := f.svc.Require(ctx, human, need); err != nil {
		t.Fatalf("a fresh human with the scope: %v", err)
	}
	f.clock.Advance(11 * time.Minute)
	if err := f.svc.Require(ctx, human, need); !errors.Is(err, auth.ErrStepUpRequired) || errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("a stale human: err = %v, want step_up_required", err)
	}
	if f.svc.Meets(ctx, human, need) {
		t.Fatal("Meets is true for a stale human")
	}
	if err := f.svc.Require(ctx, human, auth.Need{}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a need without an action: err = %v, want ErrInvalidInput", err)
	}
}

func TestWithNeedsOnlyTightens(t *testing.T) {
	t.Parallel()
	f := newFixture(t, auth.WithNeeds(
		auth.Need{Action: auth.ActionCreatePAT, Assurance: auth.AssuranceMulti},
		// Trying to loosen the claim need changes nothing.
		auth.Need{Action: auth.ActionClaimAgent, Assurance: auth.AssuranceNone, Within: time.Hour},
	))
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	if _, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("CreatePAT from a single-factor session after tightening: err = %v", err)
	}
	if got := f.svc.Need(auth.NeedClaimAgent); got.Assurance != auth.AssuranceMulti || got.Within != auth.ClaimFreshFor {
		t.Fatalf("claim need after a loosening attempt = %+v, want multi within %v", got, auth.ClaimFreshFor)
	}
	_, strong, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{passkeyProof("alice", t0)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.CreatePAT(ctx, strong, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); err != nil {
		t.Fatalf("CreatePAT with a passkey: %v", err)
	}
	if _, err := auth.New(f.store, auth.WithNeeds(auth.Need{})); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("New with a need without an action: err = %v", err)
	}
}

func TestChallengeListsOnlyFactorsTheAccountHas(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: t0}
	_, p, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	need := auth.Need{Action: "x", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true}
	satisfy := func() []auth.Method {
		t.Helper()
		var r *auth.Refusal
		if err := f.svc.Require(ctx, p, need); !errors.As(err, &r) {
			t.Fatalf("Require: err = %v, want a refusal", err)
		}
		return r.SatisfyWith
	}
	if got := satisfy(); len(got) != 0 {
		t.Fatalf("an account with no other factor: SatisfyWith = %v, want none", got)
	}
	if d := auth.Describe(f.svc.Require(ctx, p, need)); !strings.Contains(d.Fix, "Add a passkey") {
		t.Fatalf("fix with nothing to step up with = %q, want it to name adding a passkey", d.Fix)
	}
	// A password counts while the account isn't strong.
	email := auth.EmailRecord{Key: "alice@example.com", Address: "alice@example.com", User: "alice", CreatedAt: t0}
	if err := f.store.ClaimEmail(ctx, auth.EmailClaim{Record: email, Hash: "$argon2id$x", At: t0}); err != nil {
		t.Fatal(err)
	}
	if got := satisfy(); !slices.Equal(got, []auth.Method{auth.MethodPassword}) {
		t.Fatalf("with a password: SatisfyWith = %v, want [password]", got)
	}
	if d := auth.Describe(f.svc.Require(ctx, p, need)); d.Fix != "Confirm it's you with your password, then try again." {
		t.Fatalf("fix with a password = %q", d.Fix)
	}
	// A password doesn't count for a need above AssuranceSingle.
	multi := need
	multi.Assurance = auth.AssuranceMulti
	var r *auth.Refusal
	if err := f.svc.Require(ctx, p, multi); !errors.As(err, &r) || slices.Contains(r.SatisfyWith, auth.MethodPassword) {
		t.Fatalf("a multi-factor need: err = %v, SatisfyWith lists the password", err)
	}
	// Once the account is strong, the password is never offered.
	if err := f.store.PutTOTP(ctx, auth.TOTPRecord{User: "alice", Sealed: []byte("x"), CreatedAt: t0, ConfirmedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if got := satisfy(); !slices.Equal(got, []auth.Method{auth.MethodTOTP}) {
		t.Fatalf("with TOTP: SatisfyWith = %v, want [totp]", got)
	}
	ev := auth.Event{Kind: auth.EventPasskeyAdded, At: t0, User: "alice"}
	if err := f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("cred"), User: "alice", CreatedAt: t0}, false, ev); err != nil {
		t.Fatal(err)
	}
	if got := satisfy(); !slices.Equal(got, []auth.Method{auth.MethodPasskey, auth.MethodTOTP}) {
		t.Fatalf("with a passkey and TOTP: SatisfyWith = %v, want [passkey totp]", got)
	}
	d := auth.Describe(f.svc.Require(ctx, p, need))
	if d.Fix != "Confirm it's you with a passkey or an authenticator app, then try again." {
		t.Fatalf("fix = %q", d.Fix)
	}
}

func TestDescribeCoversEveryError(t *testing.T) {
	t.Parallel()
	errs := []error{
		auth.ErrUnauthenticated, auth.ErrTokenReused, auth.ErrScopeExceeded, auth.ErrExpiryExceeded,
		auth.ErrDepthExceeded, auth.ErrParentInactive, auth.ErrAgentInactive, auth.ErrNotAgentOwner,
		auth.ErrInvalidInput, auth.ErrNotFound, auth.ErrNotRotatable, auth.ErrRotateConflict,
		auth.ErrFactorExists, auth.ErrConflict, auth.ErrStepUpRequired, auth.ErrStrongerFactorRequired,
		auth.ErrScopeMissing, auth.ErrKeyRequired, auth.ErrProofReplayed, auth.ErrThrottled,
		auth.ErrFactorRejected, auth.ErrQuotaExceeded, auth.ErrQuotaUnavailable, auth.ErrSignupRejected,
		auth.ErrClaimInvalid, auth.ErrNotClaimed, auth.ErrOverridesOff, auth.ErrWidens,
	}
	for _, err := range errs {
		p := auth.Describe(fmt.Errorf("wrapped: %w", err))
		if p.Code == auth.CodeInternal || p.Status < 400 || p.Title == "" || p.Fix == "" ||
			p.Type != auth.ProblemTypePrefix+string(p.Code) {
			t.Errorf("Describe(%v) = %+v", err, p)
		}
	}
	p := auth.Describe(errors.New("pq: connection refused at 10.0.0.5"))
	if p.Status != 500 || p.Code != auth.CodeInternal || strings.Contains(p.Detail+p.Fix+p.Title, "10.0.0.5") {
		t.Fatalf("an unknown error = %+v, want a 500 that hides the message", p)
	}
	if (auth.Describe(nil) != auth.Problem{}) {
		t.Fatal("Describe(nil) isn't the zero Problem")
	}
	custom := auth.NewError("passkey: x", auth.Problem{Status: 409, Code: "last_factor", Title: "t", Fix: "f"})
	if p := auth.Describe(fmt.Errorf("op: %w", custom)); p.Code != "last_factor" || p.Type != auth.ProblemTypePrefix+"last_factor" {
		t.Fatalf("Describe(NewError) = %+v", p)
	}
}

func TestProblemsBeforeIdentificationAreGeneric(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, err1 := f.svc.Authenticate(t.Context(), "tss_nonsense")
	tok, _ := f.human(t, "alice")
	if err := f.svc.Revoke(t.Context(), f.mustAuth(t, tok).Session); err != nil {
		t.Fatal(err)
	}
	_, err2 := f.svc.Authenticate(t.Context(), tok.Reveal())
	a, errA := json.Marshal(auth.Describe(err1))
	b, errB := json.Marshal(auth.Describe(err2))
	if errA != nil || errB != nil || !bytes.Equal(a, b) {
		t.Fatalf("an unknown token and a revoked one describe differently:\n%s\n%s", a, b)
	}
	c, errC := json.Marshal(auth.Describe(auth.RejectFactor(auth.ReasonFactorUnknown)))
	d, errD := json.Marshal(auth.Describe(auth.RejectFactor(auth.ReasonFactorInvalid)))
	if errC != nil || errD != nil || !bytes.Equal(c, d) {
		t.Fatalf("an unknown factor and a wrong one describe differently:\n%s\n%s", c, d)
	}
}
