package auth_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

var sandbox = []string{"repo:own:read", "repo:own:write"}

func signupPolicy() auth.SignupPolicy { return auth.SignupPolicy{Scopes: sandbox} }

func newSignupFixture(t *testing.T, p auth.SignupPolicy, opts ...auth.Option) *fixture {
	t.Helper()
	return newFixture(t, append(opts, auth.WithSignup(p))...)
}

// withSignup returns another service on the same store and clock, with
// signup set as given.
func (f *fixture) withSignup(t *testing.T, opts ...auth.Option) *auth.Service {
	t.Helper()
	svc, err := auth.New(f.store, append([]auth.Option{auth.WithClock(f.clock.Now)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func (f *fixture) register(t *testing.T) auth.Registration {
	t.Helper()
	reg, err := f.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Claude Code", Type: "claude-code"})
	if err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	return reg
}

// freshHuman starts a session for user that just signed in with a passkey.
func (f *fixture) freshHuman(t *testing.T, user auth.UserID, scopes ...string) (auth.Token, auth.Principal) {
	t.Helper()
	tok, p, err := f.svc.StartSession(t.Context(), user, auth.StartOptions{
		Scopes: scopes, Proofs: []auth.Proof{passkeyProof(user, f.clock.Now())},
	})
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	return tok, p
}

func (f *fixture) claim(t *testing.T, claimer auth.Principal, reg *auth.Registration, scopes ...string) auth.Agent {
	t.Helper()
	a, err := f.svc.ClaimAgent(t.Context(), claimer, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: scopes})
	if err != nil {
		t.Fatalf("ClaimAgent: %v", err)
	}
	return a
}

func wantReason(t *testing.T, err, target error, reason auth.Reason) {
	t.Helper()
	if !errors.Is(err, target) || auth.ReasonOf(err) != reason {
		t.Fatalf("err = %v (reason %q), want %v with reason %q", err, auth.ReasonOf(err), target, reason)
	}
}

// signupOnly is a store that doesn't implement SignupStore.
type signupOnly struct{ auth.Store }

func TestSignupIsOffByDefault(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, rerr := f.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "bot", Type: "bot"})
	wantReason(t, rerr, auth.ErrSignupRejected, auth.ReasonSignupDisabled)
	if denied := f.stored(t, auth.EventAccessDenied); len(denied) != 1 || denied[0].Reason != auth.ReasonSignupDisabled {
		t.Fatalf("access_denied events = %+v", denied)
	}

	// An unclaimed agent registered while signup was on can't authenticate
	// once it is off.
	on := f.withSignup(t, auth.WithSignup(signupPolicy()))
	reg, rerr := on.RegisterAgent(t.Context(), auth.SignupRequest{Name: "bot", Type: "bot"})
	if rerr != nil {
		t.Fatal(rerr)
	}
	if _, err := on.Authenticate(t.Context(), reg.Token.Reveal()); err != nil {
		t.Fatalf("with signup on: %v", err)
	}
	_, rerr = f.svc.Authenticate(t.Context(), reg.Token.Reveal())
	wantReason(t, rerr, auth.ErrUnauthenticated, auth.ReasonSignupDisabled)

	if _, err := auth.New(signupOnly{memstore.New()}, auth.WithSignup(signupPolicy())); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("signup on a store without SignupStore: err = %v, want ErrInvalidInput", err)
	}
}

func TestSignupPolicyIsValidated(t *testing.T) {
	t.Parallel()
	bad := map[string]auth.SignupPolicy{
		"long window":     {ClaimWindow: 31 * 24 * time.Hour},
		"idle > window":   {ClaimWindow: time.Hour, SessionIdle: 2 * time.Hour},
		"negative quota":  {MaxUnclaimed: -1},
		"bad scope":       {Scopes: []string{"has space"}},
		"bad listed type": {DenyTypes: []string{"no spaces"}},
	}
	for name, p := range bad {
		if _, err := auth.New(memstore.New(), auth.WithSignup(p)); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestSignupPolicyDefaults(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithSignup(auth.SignupPolicy{Scopes: sandbox, ClaimWindow: time.Hour}))
	if err != nil {
		t.Fatalf("a claim window under 24 hours with no SessionIdle: %v", err)
	}
	if got := svc.SignupSettings(t.Context()).SessionIdle; got != time.Hour {
		t.Fatalf("SessionIdle = %v, want the 1-hour claim window", got)
	}
	f := newSignupFixture(t, signupPolicy())
	reg, err := f.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "a"})
	if err != nil || reg.Agent.ClaimedType != "unknown" {
		t.Fatalf("RegisterAgent with no type = %+v, %v; want type unknown", reg.Agent, err)
	}
}

func TestUnclaimedAgentCantEscapeTheSandbox(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	reg := f.register(t)
	p, aerr := f.svc.Authenticate(ctx, reg.Token.Reveal())
	if aerr != nil {
		t.Fatal(aerr)
	}
	if !p.Unclaimed() || p.User != "" || !slices.Equal(p.Scopes, sandbox) || p.Fresh(t0, time.Hour) || !reg.Agent.Unclaimed() {
		t.Fatalf("signup principal = %+v", p)
	}
	if _, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "x", Type: "x", Scopes: []string{"repo:all"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("signup asking for more than the sandbox: err = %v, want ErrScopeExceeded", err)
	}

	// Delegation stays within the sandbox and the agent itself.
	if _, _, err := f.svc.Delegate(ctx, p, auth.DelegateSpec{Scopes: []string{"repo:all"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("delegating beyond the sandbox: err = %v, want ErrScopeExceeded", err)
	}
	_, child := f.delegate(t, p, auth.DelegateSpec{Scopes: []string{"repo:own:read"}})
	if !child.Unclaimed() || child.Agent != reg.Agent.ID || child.Depth != 2 {
		t.Fatalf("sandbox child = %+v", child)
	}
	other := f.register(t)
	if _, _, err := f.svc.Delegate(ctx, p, auth.DelegateSpec{Agent: other.Agent.ID}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("delegating to another agent: err = %v, want ErrInvalidInput", err)
	}

	// No human operation works for it.
	_, human := f.freshHuman(t, "alice", sandbox...)
	if _, _, err := f.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: reg.Agent.ID}); !errors.Is(err, auth.ErrNotAgentOwner) {
		t.Fatalf("a human delegating to an unclaimed agent: err = %v, want ErrNotAgentOwner", err)
	}
	if _, err := f.svc.CreateAgent(ctx, p, auth.AgentSpec{Name: "sub"}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("CreateAgent from the sandbox: err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := f.svc.StepUp(ctx, reg.Token.Reveal(), passkeyProof("alice", t0)); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("StepUp from the sandbox: err = %v, want ErrNotRotatable", err)
	}
	if _, err := f.svc.ClaimAgent(ctx, p, other.ClaimCode.Reveal(), auth.ClaimSpec{}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("an unclaimed agent claiming another: err = %v, want ErrInvalidInput", err)
	}
	if _, err := f.svc.Sessions(ctx, p.User); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("Sessions for an empty user: err = %v, want ErrInvalidInput", err)
	}

	// Narrowing the sandbox takes effect at once, for tokens and for
	// principals held from before.
	narrow := f.withSignup(t, auth.WithSignup(auth.SignupPolicy{Scopes: []string{"repo:own:read"}}))
	got, aerr := narrow.Authenticate(ctx, reg.Token.Reveal())
	if aerr != nil || !slices.Equal(got.Scopes, []string{"repo:own:read"}) {
		t.Fatalf("after narrowing: scopes = %v, err = %v", got.Scopes, aerr)
	}
	if _, _, err := narrow.Delegate(ctx, p, auth.DelegateSpec{Scopes: []string{"repo:own:write"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("delegating a scope removed from the sandbox: err = %v, want ErrScopeExceeded", err)
	}
}

func TestClaimNeedsAFreshMultiFactorHuman(t *testing.T) {
	t.Parallel()
	// The recovery-code session below would start the hold after a
	// recovery, which has its own tests.
	f := newSignupFixture(t, signupPolicy(), auth.WithRecoveryHold(0))
	ctx := t.Context()
	reg := f.register(t)
	_, stale := f.freshHuman(t, "alice", "read")
	f.clock.Advance(auth.ClaimFreshFor + time.Second)
	// Fresh, but with one factor or none.
	_, plain := f.human(t, "alice", "read")
	_, recovery, serr := f.svc.StartSession(ctx, "alice", auth.StartOptions{
		Scopes: []string{"read"}, Proofs: []auth.Proof{{User: "alice", Method: auth.MethodRecovery, At: f.clock.Now()}},
	})
	if serr != nil {
		t.Fatal(serr)
	}
	_, federated, serr := f.svc.StartSession(ctx, "alice", auth.StartOptions{
		Scopes: []string{"read"}, Proofs: []auth.Proof{{User: "alice", Method: auth.MethodFederated, At: f.clock.Now()}},
	})
	if serr != nil {
		t.Fatal(serr)
	}
	for name, claimer := range map[string]auth.Principal{
		"no proofs": plain, "recovery code only": recovery, "stale": stale, "federated sign-in only": federated,
	} {
		if _, err := f.svc.ClaimAgent(ctx, claimer, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("%s: err = %v, want ErrStepUpRequired", name, err)
		}
	}
	tok, fresh := f.freshHuman(t, "alice", "read")
	if _, err := f.svc.ClaimAgent(ctx, fresh, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read", "admin"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("claiming with more scopes than the claimer: err = %v, want ErrScopeExceeded", err)
	}
	// A stepped-up session can claim, and failed attempts didn't use the
	// code up.
	_, stepped, serr := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if serr != nil {
		t.Fatal(serr)
	}
	a := f.claim(t, stepped, &reg, "read")
	if a.Owner != "alice" || !slices.Equal(a.Scopes, []string{"read"}) || !a.ClaimedAt.Equal(f.clock.Now()) {
		t.Fatalf("claimed agent = %+v", a)
	}
}

func TestClaimCodeWorksOnce(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	reg := f.register(t)
	_, alice := f.freshHuman(t, "alice", "read")
	_, mallory := f.freshHuman(t, "mallory", "read")
	f.claim(t, alice, &reg, "read")
	_, cerr := f.svc.ClaimAgent(ctx, mallory, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}})
	wantReason(t, cerr, auth.ErrClaimInvalid, auth.ReasonClaimInvalid)
	for name, code := range map[string]string{
		"garbage":       "tsk_nope",
		"session token": reg.Token.Reveal(),
		"unknown code":  strings.Replace(f.register(t).Token.Reveal(), "tsa_", "tsk_", 1),
	} {
		_, err := f.svc.ClaimAgent(ctx, mallory, code, auth.ClaimSpec{})
		if !errors.Is(err, auth.ErrClaimInvalid) {
			t.Errorf("%s: err = %v, want ErrClaimInvalid", name, err)
		}
	}
	denied := f.stored(t, auth.EventAccessDenied)
	if len(denied) != 4 || denied[0].User != "mallory" || denied[0].Action != "agent.claim" {
		t.Fatalf("access_denied events = %+v", denied)
	}

	// A code stops working at the deadline, before any sweep.
	late := f.register(t)
	f.clock.Advance(7 * 24 * time.Hour)
	_, alice = f.freshHuman(t, "alice", "read")
	_, cerr = f.svc.ClaimAgent(ctx, alice, late.ClaimCode.Reveal(), auth.ClaimSpec{})
	wantReason(t, cerr, auth.ErrClaimInvalid, auth.ReasonClaimInvalid)
}

func TestClaimRotatesTheAgentsToken(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	reg := f.register(t)
	childTok, _ := f.delegate(t, reg.Principal, auth.DelegateSpec{})
	if _, _, err := f.svc.CollectClaim(ctx, reg.Token.Reveal()); !errors.Is(err, auth.ErrNotClaimed) {
		t.Fatalf("collecting before the claim: err = %v, want ErrNotClaimed", err)
	}
	_, alice := f.freshHuman(t, "alice", "read", "write")
	f.claim(t, alice, &reg, "read")

	// The sandbox tokens stop working at once.
	for _, tok := range []auth.Token{reg.Token, childTok} {
		_, err := f.svc.Authenticate(ctx, tok.Reveal())
		wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonRevoked)
	}
	tok, p, err := f.svc.CollectClaim(ctx, reg.Token.Reveal())
	if err != nil {
		t.Fatalf("CollectClaim: %v", err)
	}
	got, err := f.svc.Authenticate(ctx, tok.Reveal())
	if err != nil {
		t.Fatalf("Authenticate with the collected token: %v", err)
	}
	if got.Unclaimed() || got.User != "alice" || got.Agent != reg.Agent.ID || got.Parent != alice.Session ||
		!slices.Equal(got.Scopes, []string{"read"}) || got.Session != p.Session || !strings.HasPrefix(tok.String(), "tsa_") {
		t.Fatalf("claimed principal = %+v", got)
	}
	if tok.Reveal() == reg.Token.Reveal() {
		t.Fatal("the agent's token didn't rotate")
	}

	// A second collection is reuse: it revokes what the first one got.
	_, _, err = f.svc.CollectClaim(ctx, reg.Token.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonReused)
	_, err = f.svc.Authenticate(ctx, tok.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonRevoked)

	claimed := f.stored(t, auth.EventAgentClaimed)
	if len(claimed) != 1 || claimed[0].Count != 2 || claimed[0].User != "alice" || claimed[0].Agent != reg.Agent.ID {
		t.Fatalf("agent_claimed events = %+v", claimed)
	}
	for _, kind := range []auth.EventKind{auth.EventAgentRegistered, auth.EventAgentClaimed, auth.EventSessionRotated, auth.EventTokenReused} {
		if !slices.Contains(f.events.kinds(), kind) {
			t.Errorf("observer never saw %s", kind)
		}
	}
}

func TestClaimedSessionFollowsItsClaimer(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()

	// The pickup window is Policy.AgentIdle from the claim.
	slow := f.register(t)
	_, alice := f.freshHuman(t, "alice", "read")
	f.claim(t, alice, &slow, "read")
	f.clock.Advance(auth.DefaultPolicy().AgentIdle)
	_, _, cerr := f.svc.CollectClaim(ctx, slow.Token.Reveal())
	wantReason(t, cerr, auth.ErrUnauthenticated, auth.ReasonIdle)

	// Revoking the claimer's session revokes the agent's.
	reg := f.register(t)
	_, alice = f.freshHuman(t, "alice", "read")
	f.claim(t, alice, &reg, "read")
	tok, _, cerr := f.svc.CollectClaim(ctx, reg.Token.Reveal())
	if cerr != nil {
		t.Fatal(cerr)
	}
	if err := f.svc.Revoke(ctx, alice.Session); err != nil {
		t.Fatal(err)
	}
	_, cerr = f.svc.Authenticate(ctx, tok.Reveal())
	wantReason(t, cerr, auth.ErrUnauthenticated, auth.ReasonRevoked)
}

func TestExpiryRevokesEverything(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	due := f.register(t)
	childTok, _ := f.delegate(t, due.Principal, auth.DelegateSpec{})
	kept := f.register(t)
	_, alice := f.freshHuman(t, "alice", "read")
	f.claim(t, alice, &kept, "read")

	f.clock.Advance(7 * 24 * time.Hour)
	// At the deadline the tokens already fail, before the sweep.
	_, err := f.svc.Authenticate(ctx, due.Token.Reveal())
	wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonExpired)

	n, err := f.svc.ExpireUnclaimed(ctx)
	if err != nil || n != 1 {
		t.Fatalf("ExpireUnclaimed = %d, %v; want 1", n, err)
	}
	for _, tok := range []auth.Token{due.Token, childTok} {
		_, err := f.svc.Authenticate(ctx, tok.Reveal())
		wantReason(t, err, auth.ErrUnauthenticated, auth.ReasonUnknown)
	}
	if _, err := f.store.Agent(ctx, due.Agent.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired agent still stored: %v", err)
	}
	if _, err := f.store.Agent(ctx, kept.Agent.ID); err != nil {
		t.Fatalf("claimed agent was expired: %v", err)
	}
	expired := f.stored(t, auth.EventAgentExpired)
	if len(expired) != 1 || expired[0].Agent != due.Agent.ID || expired[0].Count != 2 {
		t.Fatalf("agent_expired events = %+v", expired)
	}
	if n, err := f.svc.ExpireUnclaimed(ctx); err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0", n, err)
	}
}

func TestRunExpiresUnclaimedAgents(t *testing.T) {
	t.Parallel()
	limits := auth.DefaultFailureLimits()
	limits.Window = 10 * time.Millisecond
	store := memstore.New()
	svc, err := auth.New(store, auth.WithFailureLimits(limits), auth.WithSignup(auth.SignupPolicy{
		ClaimWindow: 20 * time.Millisecond, SessionIdle: 20 * time.Millisecond,
	}))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "bot", Type: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := store.Agent(t.Context(), reg.Agent.ID); errors.Is(err, auth.ErrNotFound) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Run didn't expire the unclaimed agent")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSignupIsThrottledFirst(t *testing.T) {
	t.Parallel()
	var hooks atomic.Int32
	p := signupPolicy()
	p.CheckWork = func(context.Context, auth.SignupRequest) error { hooks.Add(1); return nil }
	p.Admit = func(context.Context, auth.SignupRequest) error { hooks.Add(1); return nil }
	l := &fakeLimiter{wait: 3 * time.Second}
	f := newSignupFixture(t, p, auth.WithLimiter(l))
	ctx := auth.WithClient(t.Context(), "198.51.100.4")
	_, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "bot"})
	if !errors.Is(err, auth.ErrThrottled) || auth.RetryAfter(err) != 3*time.Second {
		t.Fatalf("err = %v, want ErrThrottled after 3s", err)
	}
	if hooks.Load() != 0 {
		t.Fatal("a throttled signup ran the policy hooks")
	}
	if len(l.allowed) != 1 || l.allowed[0] != (auth.Attempt{Action: "agent.register", Client: "198.51.100.4"}) {
		t.Fatalf("limiter saw %+v", l.allowed)
	}
	l.wait, l.err = 0, errors.New("limiter down")
	if _, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "bot"}); err == nil ||
		errors.Is(err, auth.ErrSignupRejected) || errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("limiter outage: err = %v, want a server error", err)
	}
}

func TestSignupQuotaIsEnforced(t *testing.T) {
	t.Parallel()
	p := signupPolicy()
	p.MaxUnclaimed = 2
	f := newSignupFixture(t, p)
	first := f.register(t)
	f.register(t)
	_, err := f.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "bot", Type: "bot"})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonQuotaExceeded)
	// Claiming one makes room.
	_, alice := f.freshHuman(t, "alice")
	f.claim(t, alice, &first)
	f.register(t)
}

func TestSignupPolicyHooksRunInOrder(t *testing.T) {
	t.Parallel()
	var order []string
	var mu sync.Mutex
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	p := signupPolicy()
	p.DenyTypes = []string{"evil-bot"}
	p.AllowTypes = []string{"claude-code", "hermes", "evil-bot"}
	p.CheckWork = func(_ context.Context, r auth.SignupRequest) error {
		note("work")
		if r.Work != "ok" {
			return errors.New("no work")
		}
		return nil
	}
	p.Admit = func(_ context.Context, r auth.SignupRequest) error {
		note("admit")
		if r.Name == "rejected" {
			return errors.New("no")
		}
		return nil
	}
	f := newSignupFixture(t, p)
	ctx := t.Context()
	cases := []struct {
		req    auth.SignupRequest
		reason auth.Reason
	}{
		{auth.SignupRequest{Name: "a", Type: "evil-bot", Work: "bad"}, auth.ReasonWorkRejected},
		{auth.SignupRequest{Name: "a", Type: "Evil-Bot", Work: "ok"}, auth.ReasonTypeDenied},
		{auth.SignupRequest{Name: "a", Type: "other", Work: "ok"}, auth.ReasonTypeDenied},
		{auth.SignupRequest{Name: "rejected", Type: "hermes", Work: "ok"}, auth.ReasonNotAdmitted},
	}
	for _, c := range cases {
		_, err := f.svc.RegisterAgent(ctx, c.req)
		wantReason(t, err, auth.ErrSignupRejected, c.reason)
	}
	if got := fmt.Sprint(order); got != "[work work work work admit]" {
		t.Fatalf("hooks ran %s", got)
	}
	reg, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "a", Type: "Claude-Code", Work: "ok"})
	if err != nil || reg.Agent.ClaimedType != "claude-code" {
		t.Fatalf("RegisterAgent = %+v, %v", reg.Agent, err)
	}
	for _, typ := range []string{"has space", "ünicode", strings.Repeat("a", 65)} {
		if _, err := f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "a", Type: typ, Work: "ok"}); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("type %q: err = %v, want ErrInvalidInput", typ, err)
		}
	}
}

type fakeVerifier struct {
	ok  bool
	err error
}

func (v fakeVerifier) VerifyType(_ context.Context, agentType string, attestation []byte) (bool, error) {
	return v.ok && agentType == "claude-code" && string(attestation) == "signed", v.err
}

func TestTypeIsUnverifiedWithoutAVerifier(t *testing.T) {
	t.Parallel()
	req := auth.SignupRequest{Name: "a", Type: "claude-code", Attestation: []byte("signed")}
	verified := func(p auth.SignupPolicy) (bool, error) {
		f := newSignupFixture(t, p)
		reg, err := f.svc.RegisterAgent(t.Context(), req)
		return reg.Agent.TypeVerified, err
	}
	if v, err := verified(signupPolicy()); err != nil || v {
		t.Fatalf("no verifier: verified = %v, %v; want false", v, err)
	}
	if v, err := verified(auth.SignupPolicy{Verifier: fakeVerifier{ok: false}}); err != nil || v {
		t.Fatalf("verifier says no: verified = %v, %v; want false", v, err)
	}
	if v, err := verified(auth.SignupPolicy{Verifier: fakeVerifier{ok: true}}); err != nil || !v {
		t.Fatalf("verifier says yes: verified = %v, %v; want true", v, err)
	}
	_, err := verified(auth.SignupPolicy{RequireVerifiedType: true})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonTypeUnverified)
	if _, err := verified(auth.SignupPolicy{Verifier: fakeVerifier{err: errors.New("down")}}); err == nil ||
		errors.Is(err, auth.ErrSignupRejected) {
		t.Fatalf("verifier outage: err = %v, want a server error", err)
	}
}

// secretStore records every signup argument a store receives.
type secretStore struct {
	*memstore.Store
	mu  sync.Mutex
	log strings.Builder
}

func (s *secretStore) record(args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(&s.log, "%+v %x\n", args, args)
}

func (s *secretStore) InsertSignup(ctx context.Context, a auth.Agent, c auth.SignupClaim, rec auth.SessionRecord, maxUnclaimed int, ev auth.Event) error {
	s.record(a, c, rec, ev)
	return s.Store.InsertSignup(ctx, a, c, rec, maxUnclaimed, ev)
}

func (s *secretStore) ClaimAgent(ctx context.Context, code [32]byte, c auth.Claim, rec auth.SessionRecord, ev auth.Event) (auth.Agent, int, error) {
	s.record(code, c, rec, ev)
	return s.Store.ClaimAgent(ctx, code, c, rec, ev)
}

func (s *secretStore) SwapToken(ctx context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	s.record(id, sw, ev)
	return s.Store.SwapToken(ctx, id, sw, ev)
}

func TestSignupSecretsNeverReachTheStore(t *testing.T) {
	t.Parallel()
	store := &secretStore{Store: memstore.New()}
	events := &eventLog{}
	svc, err := auth.New(store, auth.WithSignup(signupPolicy()), auth.WithObserver(events.observe))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	reg, err := svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	_, alice, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", time.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ClaimAgent(ctx, alice, reg.ClaimCode.Reveal(), auth.ClaimSpec{}); err != nil {
		t.Fatal(err)
	}
	collected, _, err := svc.CollectClaim(ctx, reg.Token.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	stored := store.log.String()
	store.mu.Unlock()
	events.mu.Lock()
	seen := fmt.Sprintf("%+v %+v", events.all, reg)
	events.mu.Unlock()
	for _, secret := range []string{reg.Token.Reveal(), reg.ClaimCode.Reveal(), collected.Reveal()} {
		body := secret[4:]
		hexBody := fmt.Sprintf("%x", body)
		if strings.Contains(stored, body) || strings.Contains(stored, hexBody) || strings.Contains(seen, body) {
			t.Fatalf("a raw secret reached the store, an event, or a printed registration")
		}
	}
}
