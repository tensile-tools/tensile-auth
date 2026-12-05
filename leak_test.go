package auth_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

const leakURL = "https://github.com/octo/repo/blob/0123abc/.env"

func (f *fixture) mustRevokeLeaked(t *testing.T, raw string, want bool) {
	t.Helper()
	got, err := f.svc.RevokeLeaked(auth.WithClient(t.Context(), "scanner"), raw, leakURL)
	if err != nil || got != want {
		t.Fatalf("RevokeLeaked = %v, %v; want %v, nil", got, err, want)
	}
}

func TestLeakedTokensRevokeTheirTree(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	humanTok, human := f.human(t, "alice", "read")
	a := f.agent(t, human, "read")
	agentTok, ap := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	subTok, _ := f.delegate(t, ap, auth.DelegateSpec{})
	otherTok, _ := f.human(t, "alice", "read")

	// A leaked agent token revokes its session and the one below it, not
	// its parent or the user's other sessions.
	f.mustRevokeLeaked(t, agentTok.Reveal(), true)
	if obs := f.events.all[len(f.events.all)-1]; obs.Kind != auth.EventTokenLeaked || obs.Count != 2 {
		t.Fatalf("observer saw %+v last, want token_leaked with Count 2", obs)
	}
	f.mustReject(t, agentTok, auth.ReasonRevoked)
	f.mustReject(t, subTok, auth.ReasonRevoked)
	f.mustAuth(t, humanTok)
	f.mustAuth(t, otherTok)

	leaks := f.stored(t, auth.EventTokenLeaked)
	if len(leaks) != 1 {
		t.Fatalf("token_leaked events = %d, want 1", len(leaks))
	}
	want := auth.Event{
		Kind: auth.EventTokenLeaked, User: "alice", Agent: a.ID, Session: ap.Session, Parent: human.Session,
		Count: 2, Source: leakURL, Client: "scanner",
	}
	if e := leaks[0]; e.Kind != want.Kind || e.User != want.User || e.Agent != want.Agent ||
		e.Session != want.Session || e.Parent != want.Parent || e.Count != want.Count ||
		e.Source != want.Source || e.Client != want.Client || !e.At.Equal(t0) {
		t.Fatalf("token_leaked = %+v\nwant %+v", e, want)
	}

	// A leaked human token revokes everything delegated from it.
	freshTok, _ := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID})
	f.mustRevokeLeaked(t, humanTok.Reveal(), true)
	f.mustReject(t, humanTok, auth.ReasonRevoked)
	f.mustReject(t, freshTok, auth.ReasonRevoked)
	f.mustAuth(t, otherTok)
}

func TestLeakedTokensAreRevokedInAnyState(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()

	// A rotated-out token still in its grace window.
	old, _ := f.human(t, "alice", "read")
	current, err := f.svc.Rotate(ctx, old.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	f.mustRevokeLeaked(t, old.Reveal(), true)
	f.mustReject(t, current, auth.ReasonRevoked)

	// A retired token: rotated out twice.
	first, _ := f.human(t, "bob", "read")
	second, err := f.svc.Rotate(ctx, first.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	third, err := f.svc.Rotate(ctx, second.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	f.mustRevokeLeaked(t, first.Reveal(), true)
	f.mustReject(t, third, auth.ReasonRevoked)

	// An idle parent whose delegated session is still live.
	p := auth.DefaultPolicy()
	p.HumanIdle = time.Hour
	g := newFixture(t, auth.WithPolicy(p))
	parentTok, parent := g.human(t, "carol", "read")
	a := g.agent(t, parent, "read")
	childTok, _ := g.delegate(t, parent, auth.DelegateSpec{Agent: a.ID})
	for range 7 {
		g.clock.Advance(10 * time.Minute)
		g.mustAuth(t, childTok)
	}
	g.mustReject(t, parentTok, auth.ReasonIdle)
	g.mustRevokeLeaked(t, parentTok.Reveal(), true)
	g.mustReject(t, childTok, auth.ReasonRevoked)

	// Already revoked: still ours, and recorded with nothing newly revoked.
	g.mustRevokeLeaked(t, parentTok.Reveal(), true)
	leaks := g.stored(t, auth.EventTokenLeaked)
	if last := leaks[len(leaks)-1]; last.Count != 0 || last.User != "carol" {
		t.Fatalf("second leak report = %+v; want Count 0 for carol", last)
	}
}

func TestLeakFalsePositivesChangeNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice", "read")
	raw := tok.Reveal()
	other := newFixture(t, auth.WithTokenBrand("zz"))
	foreign, _ := other.human(t, "mallory", "read")
	unknown, _ := newFixture(t).human(t, "nobody", "read")

	for _, candidate := range []string{
		"",
		raw[:len(raw)-1] + flip(raw[len(raw)-1]),
		foreign.Reveal(),
		unknown.Reveal(),
		strings.Replace(raw, "tss_", "tsa_", 1),
		raw + "x",
	} {
		f.mustRevokeLeaked(t, candidate, false)
	}
	f.mustAuth(t, tok)
	if n := len(f.stored(t, auth.EventTokenLeaked)); n != 0 {
		t.Fatalf("false positives recorded %d token_leaked events", n)
	}
	if n := len(f.stored(t, auth.EventTokenRejected)); n != 0 {
		t.Fatalf("false positives recorded %d token_rejected events", n)
	}
}

func TestLeakedClaimCodesDeleteTheUnclaimedAgent(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	reg := f.register(t)
	kept := f.register(t)

	f.mustRevokeLeaked(t, reg.ClaimCode.Reveal(), true)
	if _, err := f.svc.Agent(t.Context(), reg.Agent.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Agent after a leaked claim code = %v, want ErrNotFound", err)
	}
	f.mustReject(t, reg.Token, auth.ReasonUnknown)
	_, human := f.freshHuman(t, "alice", sandbox...)
	_, err := f.svc.ClaimAgent(t.Context(), human, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: sandbox})
	wantReason(t, err, auth.ErrClaimInvalid, auth.ReasonClaimInvalid)
	f.mustAuth(t, kept.Token)

	leaks := f.stored(t, auth.EventTokenLeaked)
	if len(leaks) != 1 || leaks[0].Agent != reg.Agent.ID || leaks[0].Count != 1 || leaks[0].Source != leakURL {
		t.Fatalf("token_leaked = %+v, want one for %s with Count 1", leaks, reg.Agent.ID)
	}

	// A used code, or one no agent holds, matches nothing.
	f.claim(t, human, &kept, sandbox...)
	f.mustRevokeLeaked(t, kept.ClaimCode.Reveal(), false)
	f.mustRevokeLeaked(t, auth.ClaimCodeForTest(f.svc), false)
	if n := len(f.stored(t, auth.EventTokenLeaked)); n != 1 {
		t.Fatalf("token_leaked events = %d, want 1", n)
	}
}

func TestLeakedClaimCodesNeedASignupStore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	code := auth.ClaimCodeForTest(f.svc)
	// A claim code authenticates no session, even one holding its hash.
	rec := auth.SessionRecord{
		ID: "ses_claim", Kind: auth.SessionHuman, User: "alice", CreatedAt: t0, AuthenticatedAt: t0,
		LastSeenAt: t0, IdleTimeout: time.Hour, ExpiresAt: t0.Add(time.Hour), CurrentHash: sha256.Sum256([]byte(code)),
	}
	if err := f.store.InsertSession(t.Context(), rec, auth.Event{Kind: auth.EventSessionStarted, At: t0}); err != nil {
		t.Fatal(err)
	}
	f.mustRevokeLeaked(t, code, false)
	if n := len(f.stored(t, auth.EventTokenLeaked)); n != 0 {
		t.Fatalf("a claim code recorded %d token_leaked events", n)
	}
}

func flip(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func TestLeakSourceIsCleaned(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice")
	src := "https://example.com/\x1b[31m\n" + strings.Repeat("é", 400) + "\xff"
	if ok, err := f.svc.RevokeLeaked(t.Context(), tok.Reveal(), src); !ok || err != nil {
		t.Fatalf("RevokeLeaked = %v, %v", ok, err)
	}
	got := f.stored(t, auth.EventTokenLeaked)[0].Source
	if len(got) > 512 || !utf8.ValidString(got) || strings.ContainsAny(got, "\x1b\n") ||
		!strings.HasPrefix(got, "https://example.com/?[31m?") {
		t.Fatalf("Source = %q (%d bytes); want cleaned and at most 512 bytes", got, len(got))
	}
}

func TestLeakStoreFailureIsAnError(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, _ := f.human(t, "alice")
	svc, err := auth.New(failingStore{f.store}, auth.WithClock(f.clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := svc.RevokeLeaked(t.Context(), tok.Reveal(), leakURL)
	if ok || err == nil || errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("RevokeLeaked on a failing store = %v, %v; want false and a server error", ok, err)
	}
}

// collidingStore answers every lookup with one stored session, as if its
// index matched a hash that the session doesn't hold.
type collidingStore struct {
	*memstore.Store
	hash [32]byte
}

func (s collidingStore) SessionByHash(ctx context.Context, _ [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	return s.Store.SessionByHash(ctx, s.hash)
}

func TestLeaksMustMatchTheSessionsHashAndKind(t *testing.T) {
	t.Parallel()
	mem := memstore.New()
	svc, err := auth.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	victim, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := svc.StartSession(t.Context(), "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, store := range map[string]auth.Store{
		"hash mismatch": collidingStore{mem, sha256.Sum256([]byte(victim.Reveal()))},
		"kind mismatch": kindFlipStore{mem},
	} {
		s, err := auth.New(store)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.RevokeLeaked(t.Context(), other.Reveal(), leakURL); ok || err != nil {
			t.Fatalf("%s: RevokeLeaked = %v, %v; want false, nil", name, ok, err)
		}
	}
	for _, tok := range []auth.Token{victim, other} {
		if _, err := svc.Authenticate(t.Context(), tok.Reveal()); err != nil {
			t.Fatalf("a mismatched leak report revoked a session: %v", err)
		}
	}
}
