package auth_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// fakeQuota returns err for every action in deny, and records every
// request it sees.
type fakeQuota struct {
	mu   sync.Mutex
	err  error
	deny map[string]bool
	seen []auth.QuotaRequest
}

func (q *fakeQuota) Check(_ context.Context, r auth.QuotaRequest) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.seen = append(q.seen, r)
	if q.deny[r.Action] {
		return q.err
	}
	return nil
}

func (q *fakeQuota) set(err error, actions ...string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.err, q.deny = err, map[string]bool{}
	for _, a := range actions {
		q.deny[a] = true
	}
}

func (q *fakeQuota) last() auth.QuotaRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.seen[len(q.seen)-1]
}

// quotaCallSites runs every action that a quota checks, from scratch, and
// returns each one's error. It sets up what each action needs while the
// quota allows everything.
func quotaCallSites(t *testing.T, f *fixture, q *fakeQuota, err error) map[string]error {
	t.Helper()
	ctx := auth.WithClient(t.Context(), "203.0.113.9")
	q.set(nil)
	_, alice := f.freshHuman(t, "alice", "read")
	agent := f.agent(t, alice, "read")
	reg := f.register(t)
	actions := []string{
		auth.ActionCreateAgent, auth.ActionRegisterAgent, auth.ActionClaimAgent,
		auth.ActionDelegate, auth.ActionCreatePAT,
	}
	q.set(err, actions...)
	out := map[string]error{}
	_, out[auth.ActionCreateAgent] = f.svc.CreateAgent(ctx, alice, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}})
	_, out[auth.ActionRegisterAgent] = f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "bot", Type: "bot"})
	_, out[auth.ActionClaimAgent] = f.svc.ClaimAgent(ctx, alice, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}})
	_, _, out[auth.ActionDelegate] = f.svc.Delegate(ctx, alice, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"read"}})
	if got := q.last(); got.User != "alice" || got.Agent != agent.ID || got.Client != "203.0.113.9" {
		t.Errorf("delegate quota request = %+v", got)
	}
	_, _, out[auth.ActionCreatePAT] = f.svc.CreatePAT(ctx, alice, auth.PATSpec{Name: "CI", Scopes: []string{"read"}})
	// Nothing was created: alice still owns one agent with no sessions,
	// and the claim code still works.
	if agents, aerr := f.svc.Agents(t.Context(), auth.AgentFilter{Owner: "alice"}); aerr != nil || len(agents) != 1 {
		t.Errorf("alice owns %d agents (err %v), want 1", len(agents), aerr)
	}
	sessions, serr := f.svc.Sessions(t.Context(), "alice")
	if serr != nil || len(sessions) != 1 {
		t.Errorf("alice holds %d sessions (err %v), want only her own", len(sessions), serr)
	}
	q.set(nil)
	f.claim(t, alice, &reg, "read")
	return out
}

// wantDenied checks that one access_denied event with reason was stored
// for each action.
func wantDenied(t *testing.T, f *fixture, reason auth.Reason) {
	t.Helper()
	got := map[string]auth.Event{}
	denied := f.stored(t, auth.EventAccessDenied)
	for i := range denied {
		if denied[i].Reason == reason {
			got[denied[i].Action] = denied[i]
		}
	}
	for _, action := range []string{
		auth.ActionCreateAgent, auth.ActionRegisterAgent, auth.ActionClaimAgent,
		auth.ActionDelegate, auth.ActionCreatePAT,
	} {
		ev, ok := got[action]
		switch {
		case !ok:
			t.Errorf("%s: no access_denied event with reason %q", action, reason)
		case ev.Client != "203.0.113.9":
			t.Errorf("%s: event client = %q", action, ev.Client)
		case action != auth.ActionRegisterAgent && ev.User != "alice":
			t.Errorf("%s: event user = %q, want alice", action, ev.User)
		}
	}
}

func TestEveryQuotaCallSiteRefusesOverQuota(t *testing.T) {
	t.Parallel()
	q := &fakeQuota{}
	f := newSignupFixture(t, auth.SignupPolicy{Scopes: []string{"read"}}, auth.WithQuota(q))
	errs := quotaCallSites(t, f, q, auth.ErrQuotaExceeded)
	for action, err := range errs {
		if !errors.Is(err, auth.ErrQuotaExceeded) || auth.ReasonOf(err) != auth.ReasonQuotaExceeded {
			t.Errorf("%s: err = %v (reason %q), want ErrQuotaExceeded", action, err, auth.ReasonOf(err))
		}
	}
	if err := errs[auth.ActionRegisterAgent]; !errors.Is(err, auth.ErrSignupRejected) {
		t.Errorf("register over quota: err = %v, want ErrSignupRejected too", err)
	}
	wantDenied(t, f, auth.ReasonQuotaExceeded)
}

func TestQuotaErrorsFailClosed(t *testing.T) {
	t.Parallel()
	q := &fakeQuota{}
	f := newSignupFixture(t, auth.SignupPolicy{Scopes: []string{"read"}}, auth.WithQuota(q))
	down := errors.New("quota backend down")
	for action, err := range quotaCallSites(t, f, q, down) {
		if !errors.Is(err, auth.ErrQuotaUnavailable) || !errors.Is(err, down) || errors.Is(err, auth.ErrQuotaExceeded) {
			t.Errorf("%s: err = %v, want ErrQuotaUnavailable wrapping the quota's error", action, err)
		}
	}
	wantDenied(t, f, auth.ReasonQuotaUnavailable)
}

func TestQuotaRunsAfterPermissionChecks(t *testing.T) {
	t.Parallel()
	q := &fakeQuota{}
	f := newFixture(t, auth.WithQuota(q))
	_, alice := f.human(t, "alice", "read")
	if _, err := f.svc.CreateAgent(t.Context(), alice, auth.AgentSpec{Name: "bot", Scopes: []string{"write"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatal(err)
	}
	f.clock.Advance(auth.PATFreshFor + time.Second)
	if _, _, err := f.svc.CreatePAT(t.Context(), alice, auth.PATSpec{Name: "CI"}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatal(err)
	}
	if len(q.seen) != 0 {
		t.Fatalf("quota saw refused requests: %+v", q.seen)
	}
}

func TestCapsCountAgentsAndSessions(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, auth.SignupPolicy{Scopes: []string{"read"}},
		auth.WithQuota(auth.Caps{AgentsPerUser: 2, SessionsPerAgent: 2}))
	ctx := t.Context()
	_, alice := f.freshHuman(t, "alice", "read")
	first := f.agent(t, alice, "read")
	second := f.agent(t, alice, "read")
	if _, err := f.svc.CreateAgent(ctx, alice, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}}); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("third agent: err = %v, want ErrQuotaExceeded", err)
	}
	// Another human has their own count.
	_, bob := f.freshHuman(t, "bob", "read")
	f.agent(t, bob, "read")
	// A claim counts as gaining an agent.
	reg := f.register(t)
	if _, err := f.svc.ClaimAgent(ctx, alice, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("claim over the cap: err = %v, want ErrQuotaExceeded", err)
	}
	// A disabled agent doesn't count.
	if err := f.svc.RevokeAgent(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	f.claim(t, alice, &reg, "read")

	// Sessions: two live ones per agent.
	spec := auth.DelegateSpec{Agent: second.ID, Scopes: []string{"read"}}
	_, s1 := f.delegate(t, alice, spec)
	_, s2 := f.delegate(t, alice, spec)
	if _, _, err := f.svc.Delegate(ctx, alice, spec); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("third session: err = %v, want ErrQuotaExceeded", err)
	}
	// A sub-session of the agent counts against the same agent.
	if _, _, err := f.svc.Delegate(ctx, s1, auth.DelegateSpec{Scopes: []string{"read"}}); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("sub-session over the cap: err = %v, want ErrQuotaExceeded", err)
	}
	// A revoked session doesn't count.
	if err := f.svc.Revoke(ctx, s2.Session); err != nil {
		t.Fatal(err)
	}
	f.delegate(t, alice, spec)
	// Expired sessions don't count.
	f.clock.Advance(8*time.Hour + time.Second)
	_, alice = f.freshHuman(t, "alice", "read")
	f.delegate(t, alice, spec)
	f.delegate(t, alice, spec)
	// PATs aren't capped by Caps.
	for range 3 {
		f.pat(t, alice, "read")
	}
}

func TestCapsCountTheSessionsOfAnUnclaimedAgent(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, auth.SignupPolicy{Scopes: []string{"read"}},
		auth.WithQuota(auth.Caps{SessionsPerAgent: 2}))
	// Another unclaimed agent's sessions, listed with the same empty user,
	// don't count.
	other := f.register(t)
	if _, _, err := f.svc.Delegate(t.Context(), other.Principal, auth.DelegateSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	reg := f.register(t)
	spec := auth.DelegateSpec{Scopes: []string{"read"}}
	if _, _, err := f.svc.Delegate(t.Context(), reg.Principal, spec); err != nil {
		t.Fatalf("second session: %v", err)
	}
	if _, _, err := f.svc.Delegate(t.Context(), reg.Principal, spec); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("third session: err = %v, want ErrQuotaExceeded", err)
	}
}

func TestCapsAgentLimitHoldsUnderConcurrency(t *testing.T) {
	t.Parallel()
	for name, caps := range map[string]auth.Quota{
		"value":   auth.Caps{AgentsPerUser: 3},
		"pointer": &auth.Caps{AgentsPerUser: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const n, limit = 10, 3
			// The barrier holds every create and claim until all of them
			// have passed the cap's own count, so only the store's count
			// in the insert transaction can hold the cap.
			gate := &barrierQuota{actions: []string{auth.ActionCreateAgent, auth.ActionClaimAgent}}
			f := newSignupFixture(t, auth.SignupPolicy{Scopes: []string{"read"}}, auth.WithQuota(caps, gate))
			_, alice := f.freshHuman(t, "alice", "read")
			regs := make([]auth.Registration, n/2)
			for i := range regs {
				regs[i] = f.register(t)
			}
			var arrived sync.WaitGroup
			arrived.Add(n)
			gate.gate.Store(&arrived)
			var wins, refused atomic.Int32
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					var err error
					if i%2 == 0 {
						_, err = f.svc.CreateAgent(context.Background(), alice, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}})
					} else {
						_, err = f.svc.ClaimAgent(context.Background(), alice, regs[i/2].ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}})
					}
					switch {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, auth.ErrQuotaExceeded):
						refused.Add(1)
					default:
						t.Errorf("create or claim: %v", err)
					}
				})
			}
			wg.Wait()
			if wins.Load() != limit || refused.Load() != n-limit {
				t.Fatalf("wins = %d, refused = %d; want %d and %d", wins.Load(), refused.Load(), limit, n-limit)
			}
			if agents, err := f.svc.Agents(t.Context(), auth.AgentFilter{Owner: "alice"}); err != nil || len(agents) != limit {
				t.Fatalf("alice owns %d agents (err %v), want %d", len(agents), err, limit)
			}
		})
	}
}

// barrierQuota holds every request for one of its actions, once armed,
// until all the armed ones have passed its inner quota, if it has one, so
// they all count the same agents or sessions.
type barrierQuota struct {
	inner   auth.Quota
	actions []string
	gate    atomic.Pointer[sync.WaitGroup]
}

func (q *barrierQuota) Check(ctx context.Context, r auth.QuotaRequest) error {
	var err error
	if q.inner != nil {
		err = q.inner.Check(ctx, r)
	}
	if wg := q.gate.Load(); wg != nil && slices.Contains(q.actions, r.Action) {
		wg.Done()
		wg.Wait()
	}
	return err
}

func TestCapsSessionLimitIsSoftByTheConcurrentDelegations(t *testing.T) {
	t.Parallel()
	const n, limit = 5, 2
	q := &barrierQuota{inner: auth.Caps{SessionsPerAgent: limit}, actions: []string{auth.ActionDelegate}}
	f := newFixture(t, auth.WithQuota(q))
	_, alice := f.human(t, "alice", "read")
	agent := f.agent(t, alice, "read")
	spec := auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"read"}}
	f.delegate(t, alice, spec)
	// With one session live, n concurrent delegations all count one and
	// pass: the worst case the design allows.
	var gate sync.WaitGroup
	gate.Add(n)
	q.gate.Store(&gate)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if _, _, err := f.svc.Delegate(context.Background(), alice, spec); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	q.gate.Store(nil)
	sessions, err := f.svc.Sessions(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	live := 0
	for i := range sessions {
		if sessions[i].Agent == agent.ID {
			live++
		}
	}
	// The documented bound: SessionsPerAgent plus the concurrent
	// delegations, minus one.
	if bound := limit + n - 1; live != bound || int(wins.Load()) != n {
		t.Fatalf("live sessions = %d, wins = %d; want %d and %d", live, wins.Load(), bound, n)
	}
	if _, _, err := f.svc.Delegate(t.Context(), alice, spec); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("a later delegation: err = %v, want ErrQuotaExceeded", err)
	}
}
