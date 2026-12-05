package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

var t0 = time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fixture struct {
	svc    *auth.Service
	store  *memstore.Store
	clock  *clock
	events *eventLog
}

type eventLog struct {
	mu  sync.Mutex
	all []auth.Event
}

func (l *eventLog) observe(_ context.Context, e auth.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, e)
}

func (l *eventLog) kinds() []auth.EventKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]auth.EventKind, 0, len(l.all))
	for i := range l.all {
		out = append(out, l.all[i].Kind)
	}
	return out
}

func newFixture(t *testing.T, opts ...auth.Option) *fixture {
	t.Helper()
	f := &fixture{store: memstore.New(), clock: &clock{now: t0}, events: &eventLog{}}
	opts = append([]auth.Option{auth.WithClock(f.clock.Now), auth.WithObserver(f.events.observe)}, opts...)
	svc, err := auth.New(f.store, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.svc = svc
	return f
}

func (f *fixture) human(t *testing.T, user auth.UserID, scopes ...string) (auth.Token, auth.Principal) {
	t.Helper()
	tok, p, err := f.svc.StartSession(t.Context(), user, auth.StartOptions{Scopes: scopes})
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	return tok, p
}

func (f *fixture) agent(t *testing.T, owner auth.Principal, scopes ...string) auth.Agent {
	t.Helper()
	a, err := f.svc.CreateAgent(t.Context(), owner, auth.AgentSpec{Name: "test agent", Scopes: scopes})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	return a
}

func (f *fixture) delegate(t *testing.T, parent auth.Principal, spec auth.DelegateSpec) (auth.Token, auth.Principal) {
	t.Helper()
	tok, p, err := f.svc.Delegate(t.Context(), parent, spec)
	if err != nil {
		t.Fatalf("Delegate: %v", err)
	}
	return tok, p
}

func (f *fixture) mustAuth(t *testing.T, tok auth.Token) auth.Principal {
	t.Helper()
	p, err := f.svc.Authenticate(t.Context(), tok.Reveal())
	if err != nil {
		t.Fatalf("Authenticate: %v (reason %q)", err, auth.ReasonOf(err))
	}
	return p
}

func (f *fixture) mustReject(t *testing.T, tok auth.Token, want auth.Reason) {
	t.Helper()
	_, err := f.svc.Authenticate(t.Context(), tok.Reveal())
	if !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("Authenticate err = %v, want ErrUnauthenticated", err)
	}
	if got := auth.ReasonOf(err); got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()
	bad := []struct {
		name  string
		store auth.Store
		opts  []auth.Option
	}{
		{"nil store", nil, nil},
		{"bad brand", memstore.New(), []auth.Option{auth.WithTokenBrand("X")}},
		{"zero policy", memstore.New(), []auth.Option{auth.WithPolicy(auth.Policy{})}},
		{"idle over max", memstore.New(), []auth.Option{auth.WithPolicy(func() auth.Policy {
			p := auth.DefaultPolicy()
			p.AgentIdle = p.AgentMax + time.Second
			return p
		}())}},
		{"depth zero", memstore.New(), []auth.Option{auth.WithPolicy(func() auth.Policy {
			p := auth.DefaultPolicy()
			p.MaxDepth = 0
			return p
		}())}},
		{"nil clock", memstore.New(), []auth.Option{auth.WithClock(nil)}},
	}
	for _, tt := range bad {
		if _, err := auth.New(tt.store, tt.opts...); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", tt.name, err)
		}
	}
}

func TestStartSessionAndAuthenticate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, p := f.human(t, "alice", "repo:write", "repo:read", "repo:read")
	if !strings.HasPrefix(tok.Reveal(), "tss_") {
		t.Fatalf("human token %q lacks tss_ prefix", tok.Reveal())
	}
	got := f.mustAuth(t, tok)
	if got.User != "alice" || got.IsAgent() || got.Session != p.Session || got.Depth != 0 {
		t.Fatalf("principal = %+v", got)
	}
	if want := []string{"repo:read", "repo:write"}; fmt.Sprint(got.Scopes) != fmt.Sprint(want) {
		t.Fatalf("scopes = %v, want sorted and deduplicated %v", got.Scopes, want)
	}
	if !got.Has("repo:read") || got.Has("admin") {
		t.Fatal("Has gives wrong answers")
	}
	if !got.ExpiresAt.Equal(t0.Add(auth.DefaultPolicy().HumanMax)) {
		t.Fatalf("ExpiresAt = %v", got.ExpiresAt)
	}
}

func TestStartSessionRejectsBadInput(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cases := map[string]struct {
		user auth.UserID
		o    auth.StartOptions
	}{
		"empty user":     {"", auth.StartOptions{}},
		"space in user":  {"a b", auth.StartOptions{}},
		"empty scope":    {"alice", auth.StartOptions{Scopes: []string{""}}},
		"control scope":  {"alice", auth.StartOptions{Scopes: []string{"a\x00"}}},
		"future authAt":  {"alice", auth.StartOptions{AuthenticatedAt: t0.Add(time.Hour)}},
		"too many scope": {"alice", auth.StartOptions{Scopes: make([]string, 65)}},
	}
	for name, c := range cases {
		if _, _, err := f.svc.StartSession(t.Context(), c.user, c.o); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestDelegationChainKeepsResponsibleHuman(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "read", "write")
	a := f.agent(t, human, "read", "write")
	tok1, p1 := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"read", "write"}})
	_, p2 := f.delegate(t, p1, auth.DelegateSpec{Scopes: []string{"read"}})

	if !strings.HasPrefix(tok1.Reveal(), "tsa_") {
		t.Fatalf("agent token %q lacks tsa_ prefix", tok1.Reveal())
	}
	for _, p := range []auth.Principal{p1, p2} {
		if p.User != "alice" || p.Agent != a.ID || !p.IsAgent() {
			t.Fatalf("delegated principal lost its human or agent: %+v", p)
		}
		if !p.AuthenticatedAt.Equal(human.AuthenticatedAt) {
			t.Fatal("AuthenticatedAt not inherited")
		}
	}
	if p1.Depth != 1 || p2.Depth != 2 || p2.Parent != p1.Session || p1.Parent != human.Session {
		t.Fatalf("chain shape wrong: p1 %+v, p2 %+v", p1, p2)
	}
}

func TestDelegationOnlyNarrows(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "read", "write")
	a := f.agent(t, human, "read")
	_, bob := f.human(t, "bob", "read")
	bobAgent := f.agent(t, bob, "read")

	cases := []struct {
		name   string
		parent auth.Principal
		spec   auth.DelegateSpec
		want   error
	}{
		{"scope beyond agent", human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"write"}}, auth.ErrScopeExceeded},
		{"scope beyond parent", human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"admin"}}, auth.ErrScopeExceeded},
		{"ttl beyond policy", human, auth.DelegateSpec{Agent: a.ID, TTL: 9 * time.Hour}, auth.ErrExpiryExceeded},
		{"negative ttl", human, auth.DelegateSpec{Agent: a.ID, TTL: -time.Second}, auth.ErrInvalidInput},
		{"someone else's agent", human, auth.DelegateSpec{Agent: bobAgent.ID}, auth.ErrNotAgentOwner},
		{"no agent for human parent", human, auth.DelegateSpec{}, auth.ErrInvalidInput},
		{"unknown agent", human, auth.DelegateSpec{Agent: "agt_nope"}, auth.ErrNotFound},
		{"zero principal", auth.Principal{}, auth.DelegateSpec{Agent: a.ID}, auth.ErrInvalidInput},
	}
	for _, c := range cases {
		if _, _, err := f.svc.Delegate(t.Context(), c.parent, c.spec); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}

	// A scope the parent holds but the agent isn't allowed names the
	// agent's allowed scopes as the limit, not the parent.
	_, _, err := f.svc.Delegate(t.Context(), human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"write"}})
	if msg := err.Error(); !strings.Contains(msg, "AgentSpec.Scopes") || strings.Contains(msg, "parent") {
		t.Errorf("scope beyond agent: err = %q, want it to name the agent's allowed scopes", msg)
	}
	if p := auth.Describe(err); p.Code != auth.CodeScopeExceeded || !strings.Contains(p.Fix, "agent") {
		t.Errorf("scope beyond agent: problem = %+v, want scope_exceeded naming the agent", p)
	}

	// A child never outlives its parent.
	_, p1 := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, TTL: time.Hour})
	f.clock.Advance(30 * time.Minute)
	if _, _, err := f.svc.Delegate(t.Context(), p1, auth.DelegateSpec{TTL: time.Hour}); !errors.Is(err, auth.ErrExpiryExceeded) {
		t.Fatalf("explicit TTL past parent: err = %v, want ErrExpiryExceeded", err)
	}
	_, p2 := f.delegate(t, p1, auth.DelegateSpec{})
	if !p2.ExpiresAt.Equal(p1.ExpiresAt) {
		t.Fatalf("default TTL not clamped to parent: child %v, parent %v", p2.ExpiresAt, p1.ExpiresAt)
	}
}

func TestAgentCanOnlyDelegateToItself(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "read")
	a := f.agent(t, human, "read")
	b := f.agent(t, human, "read")
	_, ap := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	if _, _, err := f.svc.Delegate(t.Context(), ap, auth.DelegateSpec{Agent: b.ID}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("agent delegating to another agent: err = %v, want ErrInvalidInput", err)
	}
	_, sub := f.delegate(t, ap, auth.DelegateSpec{Agent: a.ID})
	if sub.Agent != a.ID {
		t.Fatalf("sub-session agent = %s, want %s", sub.Agent, a.ID)
	}
}

func TestDelegationDepthIsCapped(t *testing.T) {
	t.Parallel()
	pol := auth.DefaultPolicy()
	pol.MaxDepth = 2
	f := newFixture(t, auth.WithPolicy(pol))
	_, human := f.human(t, "alice")
	a := f.agent(t, human)
	_, p1 := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	_, p2 := f.delegate(t, p1, auth.DelegateSpec{})
	if _, _, err := f.svc.Delegate(t.Context(), p2, auth.DelegateSpec{}); !errors.Is(err, auth.ErrDepthExceeded) {
		t.Fatalf("err = %v, want ErrDepthExceeded", err)
	}
}

func TestAgentsCannotCreateAgentsOrExceedOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "read")
	a := f.agent(t, human, "read")
	_, ap := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	if _, err := f.svc.CreateAgent(t.Context(), ap, auth.AgentSpec{Name: "x"}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("agent creating agent: err = %v", err)
	}
	if _, err := f.svc.CreateAgent(t.Context(), human, auth.AgentSpec{Name: "x", Scopes: []string{"write"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("agent scope beyond owner: err = %v", err)
	}
	for _, name := range []string{"", strings.Repeat("x", 101), "bad\nname"} {
		if _, err := f.svc.CreateAgent(t.Context(), human, auth.AgentSpec{Name: name}); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("name %q: err = %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestRevokeCascadesImmediately(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	humanTok, human := f.human(t, "alice")
	a := f.agent(t, human)
	tok1, p1 := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	tok2, _ := f.delegate(t, p1, auth.DelegateSpec{})

	if err := f.svc.Revoke(t.Context(), p1.Session); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, tok1, auth.ReasonRevoked)
	f.mustReject(t, tok2, auth.ReasonRevoked)
	f.mustAuth(t, humanTok)
	if _, _, err := f.svc.Delegate(t.Context(), p1, auth.DelegateSpec{}); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("delegating from revoked session: err = %v, want ErrParentInactive", err)
	}
	if err := f.svc.Revoke(t.Context(), "ses_missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("revoking unknown session: err = %v, want ErrNotFound", err)
	}
}

func TestRevokeUserAndAgent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	aliceTok, alice := f.human(t, "alice")
	bobTok, _ := f.human(t, "bob")
	a := f.agent(t, alice)
	agentTok, _ := f.delegate(t, alice, auth.DelegateSpec{Agent: a.ID})

	if err := f.svc.RevokeAgent(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, agentTok, auth.ReasonRevoked)
	f.mustAuth(t, aliceTok)
	if _, _, err := f.svc.Delegate(t.Context(), alice, auth.DelegateSpec{Agent: a.ID}); !errors.Is(err, auth.ErrAgentInactive) {
		t.Fatalf("delegating to revoked agent: err = %v, want ErrAgentInactive", err)
	}

	if err := f.svc.RevokeUser(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, aliceTok, auth.ReasonRevoked)
	f.mustAuth(t, bobTok)
	if err := f.svc.RevokeAgent(t.Context(), "agt_missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("revoking unknown agent: err = %v", err)
	}
}

func TestExpiryBoundaries(t *testing.T) {
	t.Parallel()
	pol := auth.DefaultPolicy()
	pol.HumanIdle, pol.HumanMax = time.Hour, 3*time.Hour
	f := newFixture(t, auth.WithPolicy(pol))

	idleTok, _ := f.human(t, "alice")
	f.clock.Advance(time.Hour - time.Nanosecond)
	f.mustAuth(t, idleTok) // just inside the idle window; this use resets it
	f.clock.Advance(time.Hour)
	f.mustReject(t, idleTok, auth.ReasonIdle)

	absTok, _ := f.human(t, "bob")
	for range 6 { // keep it busy: use every 30 minutes for 3 hours
		f.mustAuth(t, absTok)
		f.clock.Advance(30 * time.Minute)
	}
	f.mustReject(t, absTok, auth.ReasonExpired) // activity never extends the absolute maximum
}

func TestRotateGraceAndReuseDetection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	oldTok, human := f.human(t, "alice")
	a := f.agent(t, human)
	agentTok, _ := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})

	newTok, err := f.svc.Rotate(t.Context(), oldTok.Reveal())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	f.mustAuth(t, newTok)
	f.clock.Advance(5 * time.Second)
	f.mustAuth(t, oldTok) // in-flight requests inside the grace window still work
	if _, err = f.svc.Rotate(t.Context(), oldTok.Reveal()); !errors.Is(err, auth.ErrRotateConflict) {
		t.Fatalf("rotating the previous token: err = %v, want ErrRotateConflict", err)
	}

	f.clock.Advance(10 * time.Second)
	_, err = f.svc.Authenticate(t.Context(), oldTok.Reveal())
	if !errors.Is(err, auth.ErrTokenReused) || !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("reuse after grace: err = %v, want ErrTokenReused and ErrUnauthenticated", err)
	}
	f.mustReject(t, newTok, auth.ReasonRevoked)   // the whole tree is gone
	f.mustReject(t, agentTok, auth.ReasonRevoked) // including delegated agents
	// The reuse is recorded once, and each later rejected token on its own.
	k := f.events.kinds()
	if slices.Index(k, auth.EventTokenReused) < 0 || k[len(k)-1] != auth.EventTokenRejected ||
		k[len(k)-2] != auth.EventTokenRejected || k[len(k)-3] != auth.EventTokenReused {
		t.Fatalf("events = %v, want token_reused then two token_rejected", k)
	}
}

func TestConcurrentRotateHasOneWinner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice")
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := f.svc.Rotate(context.Background(), tok.Reveal())
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrRotateConflict):
				conflicts.Add(1)
			default:
				t.Errorf("Rotate: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("wins = %d, want exactly 1 (conflicts %d)", wins.Load(), conflicts.Load())
	}
	f.mustAuth(t, tok) // losers keep using the old token inside the grace window
}

func TestAgentSessionsDoNotRotate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice")
	a := f.agent(t, human)
	tok, _ := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	if _, err := f.svc.Rotate(t.Context(), tok.Reveal()); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("err = %v, want ErrNotRotatable", err)
	}
}

func TestFailuresAreIndistinguishable(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, p := f.human(t, "alice")
	if err := f.svc.Revoke(t.Context(), p.Session); err != nil {
		t.Fatal(err)
	}
	other := newFixture(t)
	foreign, _ := other.human(t, "bob")
	inputs := map[string]string{
		"empty": "", "garbage": "hello", "revoked": tok.Reveal(), "unknown": foreign.Reveal(),
		"wrong brand": "gh" + tok.Reveal()[2:],
	}
	msgs := map[string]bool{}
	for name, raw := range inputs {
		_, err := f.svc.Authenticate(t.Context(), raw)
		if !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("%s: err = %v, want ErrUnauthenticated", name, err)
		}
		msgs[err.Error()] = true
	}
	if len(msgs) != 1 {
		t.Fatalf("error messages differ between failure causes: %v", msgs)
	}
}

// kindFlipStore returns stored records with their kind flipped, simulating a
// token presented with the wrong kind prefix.
type kindFlipStore struct{ *memstore.Store }

func (s kindFlipStore) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	r, m, err := s.Store.SessionByHash(ctx, h)
	r.Kind = auth.SessionAgent
	return r, m, err
}

func TestTokenKindMustMatchSession(t *testing.T) {
	t.Parallel()
	store := kindFlipStore{memstore.New()}
	svc, err := auth.New(store)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Authenticate(t.Context(), tok.Reveal())
	if auth.ReasonOf(err) != auth.ReasonKindMismatch {
		t.Fatalf("reason = %q, want kind_mismatch", auth.ReasonOf(err))
	}
}

type failingStore struct{ *memstore.Store }

var errDiskOnFire = errors.New("disk on fire")

func (failingStore) SessionByHash(context.Context, [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	return auth.SessionRecord{}, 0, errDiskOnFire
}

func TestStoreFailureIsNotUnauthenticated(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(failingStore{memstore.New()})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Authenticate(t.Context(), tok.Reveal())
	if errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, errDiskOnFire) {
		t.Fatalf("err = %v; a store failure must be a server error, not a rejected token", err)
	}
}

// recordingStore captures every argument passed to the store.
type recordingStore struct {
	*memstore.Store
	mu  sync.Mutex
	log bytes.Buffer
}

func (s *recordingStore) record(args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(&s.log, "%+v\n", args)
}

func (s *recordingStore) InsertSession(ctx context.Context, r auth.SessionRecord, ev auth.Event) error {
	s.record(r, ev)
	return s.Store.InsertSession(ctx, r, ev)
}

func (s *recordingStore) SwapToken(ctx context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	s.record(id, sw, ev)
	return s.Store.SwapToken(ctx, id, sw, ev)
}

func (s *recordingStore) RevokeTree(ctx context.Context, root auth.SessionID, ev auth.Event) (int, error) {
	s.record(root, ev)
	return s.Store.RevokeTree(ctx, root, ev)
}

func (s *recordingStore) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	s.record(h)
	return s.Store.SessionByHash(ctx, h)
}

func TestRawTokensNeverLeaveTheService(t *testing.T) {
	t.Parallel()
	store := &recordingStore{Store: memstore.New()}
	var logs bytes.Buffer
	events := &eventLog{}
	c := &clock{now: t0}
	svc, err := auth.New(store,
		auth.WithClock(c.Now),
		auth.WithLogger(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
		auth.WithObserver(events.observe))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tok, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	agentTok, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := svc.Rotate(ctx, tok.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Minute)
	if _, err := svc.Authenticate(ctx, tok.Reveal()); !errors.Is(err, auth.ErrTokenReused) {
		t.Fatalf("reusing a rotated-out token after grace: err = %v, want ErrTokenReused", err)
	}

	events.mu.Lock()
	evs := fmt.Sprintf("%+v", events.all)
	events.mu.Unlock()
	store.mu.Lock()
	stored := store.log.String()
	store.mu.Unlock()
	for _, secret := range []string{tok.Reveal(), agentTok.Reveal(), rotated.Reveal()} {
		body := secret[4:]
		for where, text := range map[string]string{"store": stored, "logs": logs.String(), "events": evs} {
			if strings.Contains(text, body) {
				t.Fatalf("raw token reached %s", where)
			}
		}
	}
	if !strings.Contains(logs.String(), "reused") {
		t.Fatal("reuse was not logged")
	}
}

func TestTokenRedactsItself(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice")
	secret := tok.Reveal()[4:]
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("issued", slog.Any("token", tok))
	js, err := json.Marshal(map[string]any{"token": tok})
	if err != nil {
		t.Fatal(err)
	}
	text, err := tok.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{
		fmt.Sprintln(tok), fmt.Sprintf("%v %+v %s %q %#v", tok, tok, tok, tok, tok),
		fmt.Sprintf("%v|%+v", &tok, &tok), fmt.Sprintf("%+v", struct{ T auth.Token }{tok}),
		logs.String(), string(js), string(text),
	}
	for _, out := range outputs {
		if strings.Contains(out, secret) {
			t.Fatalf("token leaked in %q", out)
		}
	}
	if tok.String() != "tss_REDACTED" || tok.IsZero() || !(auth.Token{}).IsZero() {
		t.Fatalf("String() = %q", tok.String())
	}
}

func TestAuditTrailIsComplete(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	tok, human := f.human(t, "alice", "read")
	a := f.agent(t, human, "read")
	_, ap := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	f.delegate(t, ap, auth.DelegateSpec{})
	if _, err := f.svc.Rotate(ctx, tok.Reveal()); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	if _, err := f.svc.Authenticate(ctx, tok.Reveal()); !errors.Is(err, auth.ErrTokenReused) {
		t.Fatalf("reuse: err = %v", err)
	}
	if err := f.svc.RevokeAgent(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RevokeUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	f.human(t, "bob")

	evs, err := f.svc.Events(ctx, auth.EventFilter{User: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]auth.EventKind, 0, len(evs))
	for _, e := range evs {
		got = append(got, e.Kind)
	}
	want := []auth.EventKind{
		auth.EventSessionStarted, auth.EventAgentCreated, auth.EventSessionDelegated, auth.EventSessionDelegated,
		auth.EventSessionRotated, auth.EventTokenReused, auth.EventAgentRevoked, auth.EventUserRevoked,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit trail for alice:\n got  %v\n want %v", got, want)
	}
	if reused := evs[5]; reused.Count != 3 || reused.Session != human.Session {
		t.Fatalf("token_reused event = %+v; want Count 3 (the whole tree) for %s", reused, human.Session)
	}
	// The observer saw the same events, in the same order.
	if obs := f.events.kinds(); fmt.Sprint(obs[:len(want)]) != fmt.Sprint(want) {
		t.Fatalf("observer saw %v", obs)
	}
	if _, err := f.svc.Events(ctx, auth.EventFilter{Limit: -1}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("negative limit: err = %v", err)
	}
	if all, err := f.svc.Events(ctx, auth.EventFilter{}); err != nil || len(all) != len(want)+1 {
		t.Fatalf("Events(all) = %d, %v; want %d (alice's plus bob's start)", len(all), err, len(want)+1)
	}
}

func TestObserverPanicDoesNotFailOperation(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	svc, err := auth.New(memstore.New(),
		auth.WithObserver(func(context.Context, auth.Event) { panic("boom") }),
		auth.WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{}); err != nil {
		t.Fatalf("StartSession failed because the observer panicked: %v", err)
	}
	if !strings.Contains(logs.String(), "observer panicked") {
		t.Fatal("observer panic was not logged")
	}
}

func TestSessionsAndPrune(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice")
	a := f.agent(t, human)
	f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, TTL: time.Hour})
	f.human(t, "bob")

	list, err := f.svc.Sessions(t.Context(), "alice")
	if err != nil || len(list) != 2 {
		t.Fatalf("Sessions = %d, %v; want 2", len(list), err)
	}
	f.clock.Advance(2 * time.Hour)
	n, err := f.svc.Prune(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("Prune = %d, %v; want 1 (the expired agent session)", n, err)
	}
}

func TestRandomnessFailureIsReported(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	auth.SetRandForTest(f.svc, bytes.NewReader(nil))
	if _, _, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{}); err == nil {
		t.Fatal("StartSession succeeded without randomness")
	}
}

func TestContextRoundTrip(t *testing.T) {
	t.Parallel()
	if _, ok := auth.FromContext(t.Context()); ok {
		t.Fatal("empty context has a principal")
	}
	p := auth.Principal{User: "alice", Session: "ses_1"}
	got, ok := auth.FromContext(auth.WithPrincipal(t.Context(), p))
	if !ok || got.User != "alice" {
		t.Fatalf("FromContext = %+v, %v", got, ok)
	}
}

func FuzzAuthenticate(f *testing.F) {
	svc, err := auth.New(memstore.New())
	if err != nil {
		f.Fatal(err)
	}
	tok, _, err := svc.StartSession(context.Background(), "alice", auth.StartOptions{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(tok.Reveal())
	f.Add("")
	f.Add("tsa_" + strings.Repeat("0", 49))
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := svc.Authenticate(t.Context(), raw)
		if err == nil && raw != tok.Reveal() {
			t.Fatalf("Authenticate accepted %q as %+v", raw, p)
		}
		if err != nil && !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("unexpected error kind: %v", err)
		}
	})
}

func TestPruneDeletesExpiredCeremonies(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	expired := auth.Ceremony{ID: [32]byte{1}, Kind: "login", ExpiresAt: t0.Add(-time.Minute)}
	live := auth.Ceremony{ID: [32]byte{2}, Kind: "login", ExpiresAt: t0.Add(time.Minute)}
	for _, c := range []auth.Ceremony{expired, live} {
		if err := f.store.PutCeremony(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	// Consume with a time before the expiry, so only a real deletion explains ErrNotFound.
	if _, err := f.store.ConsumeCeremony(ctx, expired.ID, t0.Add(-time.Hour), expired.Kind); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired ceremony survived Prune: %v", err)
	}
	if _, err := f.store.ConsumeCeremony(ctx, live.ID, t0, live.Kind); err != nil {
		t.Fatalf("live ceremony was pruned: %v", err)
	}
}
