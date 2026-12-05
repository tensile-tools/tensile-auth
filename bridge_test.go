package auth_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// bridged starts a bridged session for user that signed in to the
// application at authAt.
func (f *fixture) bridged(t *testing.T, authAt time.Time, proofs ...auth.Proof) (auth.Token, auth.Principal) {
	t.Helper()
	o := auth.StartOptions{Scopes: []string{"read"}, Bridged: true, Proofs: proofs}
	if len(proofs) == 0 {
		o.AuthenticatedAt = authAt
	}
	tok, p, err := f.svc.StartSession(t.Context(), "alice", o)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	return tok, p
}

// A bridged session keeps the application's sign-in time, never now,
// and records how it began (invariant 169).
func TestBridgedSessionsKeepTheAppsTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signedIn := t0.Add(-3 * time.Hour)
	tok, p := f.bridged(t, signedIn)
	if !p.AuthenticatedAt.Equal(signedIn) || fmt.Sprint(p.Methods) != "[bridged]" || !p.BridgedOnly() {
		t.Fatalf("bridged principal = %+v", p)
	}
	if got := f.mustAuth(t, tok); !got.AuthenticatedAt.Equal(signedIn) || !got.BridgedOnly() {
		t.Fatalf("authenticated bridged principal = %+v", got)
	}
	if p.Fresh(t0, time.Hour) {
		t.Fatal("a bridged session from a sign-in 3 hours ago is fresh")
	}
	evs, err := f.svc.Events(ctx, auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventSessionStarted}})
	if err != nil || len(evs) != 1 || fmt.Sprint(evs[0].Methods) != "[bridged]" {
		t.Fatalf("session_started events = %+v, %v", evs, err)
	}
	// Without a time from the application, the bridge can't start one.
	if _, _, serr := f.svc.StartSession(ctx, "alice", auth.StartOptions{Bridged: true}); !errors.Is(serr, auth.ErrInvalidInput) {
		t.Fatalf("a bridged session without AuthenticatedAt: err = %v, want ErrInvalidInput", serr)
	}
	// An old sign-in can't approve a grant; a recent one can.
	if _, gerr := f.svc.Grant(ctx, p, auth.GrantSpec{Client: "c", Scopes: []string{"read"}}); !errors.Is(gerr, auth.ErrStepUpRequired) {
		t.Fatalf("Grant from a 3-hour-old bridged sign-in: err = %v, want ErrStepUpRequired", gerr)
	}
	_, recent := f.bridged(t, t0.Add(-time.Minute))
	if _, gerr := f.svc.Grant(ctx, recent, auth.GrantSpec{Client: "c", Scopes: []string{"read"}}); gerr != nil {
		t.Fatalf("Grant from a recent bridged sign-in: %v", gerr)
	}
	// MaxAge shortens the session.
	_, short, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Bridged: true, AuthenticatedAt: t0, MaxAge: time.Hour})
	if err != nil || !short.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("MaxAge: expires %v, %v; want %v", short.ExpiresAt, err, t0.Add(time.Hour))
	}
	if _, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{AuthenticatedAt: t0, MaxAge: -time.Second}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("negative MaxAge: err = %v", err)
	}
}

// A bridged session meets only needs that set Bridged: it approves OAuth
// grants, but can't create a PAT, claim or create an agent, delegate, or
// make admin or factor changes; no proof carries the bridged method; a
// real factor lifts the restriction (invariant 169).
func TestBridgedSessionsMeetOnlyBridgedNeeds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, p := f.bridged(t, t0)
	_, plain := f.human(t, "alice", "read")
	agent := f.agent(t, plain, "read")

	if _, _, err := f.svc.CreatePAT(ctx, p, auth.PATSpec{Name: "ci", Scopes: []string{"read"}}); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Errorf("CreatePAT: err = %v, want ErrStrongerFactorRequired", err)
	}
	if _, err := f.svc.CreateAgent(ctx, p, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}}); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Errorf("CreateAgent: err = %v, want ErrStrongerFactorRequired", err)
	}
	if _, _, err := f.svc.Delegate(ctx, p, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"read"}}); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Errorf("Delegate: err = %v, want ErrStrongerFactorRequired", err)
	}
	for _, n := range []auth.Need{
		auth.NeedClaimAgent,
		{Action: "admin.change", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true},
		{Action: "passkey.add", Assurance: auth.AssuranceRecovering, Within: 10 * time.Minute, Human: true},
		{Action: "federation.link", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true},
		{Action: "totp.enroll", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true},
	} {
		if err := f.svc.Require(ctx, p, n); !errors.Is(err, auth.ErrStrongerFactorRequired) {
			t.Errorf("Require(%s): err = %v, want ErrStrongerFactorRequired", n.Action, err)
		}
	}
	// The grant need and a need that sets Bridged pass; a need without an
	// assurance passes too.
	for _, n := range []auth.Need{
		auth.NeedGrant,
		{Action: "app.bridged", Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true, Bridged: true},
		{Action: "app.human", Human: true},
	} {
		if err := f.svc.Require(ctx, p, n); err != nil {
			t.Errorf("Require(%s): %v", n.Action, err)
		}
	}
	// Every refusal is recorded with the bridged reason.
	evs, err := f.svc.Events(ctx, auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil {
		t.Fatal(err)
	}
	bridged := 0
	for _, e := range evs {
		if e.Reason == auth.ReasonBridged {
			bridged++
		}
	}
	// The claim need asks for more than any single factor, so it refuses
	// with weak_factor first.
	if bridged != 7 {
		t.Errorf("access_denied events with reason bridged = %d, want 7: %+v", bridged, evs)
	}
	// WithNeeds can't add Bridged to a need that lacks it.
	strict := newFixture(t, auth.WithNeeds(auth.Need{Action: auth.ActionGrant, Within: time.Minute}))
	_, sp := strict.bridged(t, t0)
	if rerr := strict.svc.Require(ctx, sp, auth.NeedGrant); !errors.Is(rerr, auth.ErrStrongerFactorRequired) {
		t.Errorf("a tightened grant need: err = %v, want ErrStrongerFactorRequired", rerr)
	}
	// A federated proof keeps it bridged; a proof with the bridged method
	// is refused everywhere.
	_, fed := f.bridged(t, time.Time{}, federatedProof(t0))
	if !fed.BridgedOnly() || fmt.Sprint(fed.Methods) != "[bridged federated]" {
		t.Errorf("bridged with a federated proof = %+v", fed)
	}
	forged := auth.Proof{User: "alice", Method: auth.MethodBridged, At: t0}
	if _, _, serr := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{forged}}); !errors.Is(serr, auth.ErrInvalidInput) {
		t.Errorf("StartSession with a bridged proof: err = %v", serr)
	}
	if _, _, serr := f.svc.StepUp(ctx, tok.Reveal(), forged); !errors.Is(serr, auth.ErrInvalidInput) {
		t.Errorf("StepUp with a bridged proof: err = %v", serr)
	}
	// Stepping up with a passkey lifts the restriction.
	_, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", t0))
	if err != nil {
		t.Fatal(err)
	}
	if stepped.BridgedOnly() || fmt.Sprint(stepped.Methods) != "[bridged passkey]" {
		t.Fatalf("stepped-up principal = %+v", stepped)
	}
	if _, _, err := f.svc.CreatePAT(ctx, stepped, auth.PATSpec{Name: "ci", Scopes: []string{"read"}}); err != nil {
		t.Fatalf("CreatePAT after a passkey step-up: %v", err)
	}
	// A recovery code with a bridged sign-in is still recovery-only.
	_, rec := f.bridged(t, time.Time{}, auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "rc", At: t0})
	if !rec.RecoveryOnly() || rec.BridgedOnly() {
		t.Fatalf("bridged with a recovery code = %+v", rec)
	}
}
