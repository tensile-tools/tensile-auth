package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// SignupStore is a store that also persists self-signed-up agents.
type SignupStore interface {
	auth.Store
	auth.SignupStore
}

// SignupFactory returns a new, empty store.
type SignupFactory func(t *testing.T) SignupStore

// RunSignup runs every conformance test for [auth.SignupStore] against
// stores made by newStore.
func RunSignup(t *testing.T, newStore SignupFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, SignupStore)
	}{
		{"SignupRoundTrip", testSignupRoundTrip},
		{"SignupQuotaHolds", testSignupQuota},
		{"ConcurrentSignupQuotaHolds", testConcurrentSignupQuota},
		{"ClaimCodeWorksOnce", testClaimCodeWorksOnce},
		{"ClaimNeedsALiveUnexpiredAgent", testClaimNeedsLiveAgent},
		{"ClaimChecksTheParent", testClaimChecksParent},
		{"ConcurrentClaimHasOneWinner", testConcurrentClaim},
		{"ClaimRevokesTheSandbox", testClaimRevokesSandbox},
		{"ExpiryDeletesEverything", testExpiryDeletesEverything},
		{"ExpiryHonoursTheLimit", testExpiryLimit},
		{"ClaimRacingExpiryIsConsistent", testClaimRacingExpiry},
		{"ListUnclaimedAgents", testListUnclaimedAgents},
		{"DeleteSignupDeletesEverything", testDeleteSignup},
		{"SignupKeyBindingRoundTrips", testSignupKeyBinding},
		{"ClaimHonorsTheAgentCap", testClaimAgentCap},
		{"ConcurrentClaimsAndCreatesHoldTheCap", testConcurrentClaimsAndCreatesHoldTheCap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

// signup is an unclaimed agent with its claim state and signup session.
type signup struct {
	agent auth.Agent
	claim auth.SignupClaim
	rec   auth.SessionRecord
}

var deadline = base.Add(7 * 24 * time.Hour)

func newSignup() signup {
	n := seq.Add(1)
	a := auth.Agent{
		ID: auth.AgentID(fmt.Sprint("agt_s", n)), Name: "Claude Code", Scopes: []string{"repo:own"},
		CreatedAt: base, ClaimedType: "claude-code", TypeVerified: n%2 == 0, ClaimBy: deadline,
	}
	rec := auth.SessionRecord{
		ID: auth.SessionID(fmt.Sprint("ses_s", n)), Kind: auth.SessionAgent, Agent: a.ID, Depth: 1,
		Scopes: []string{"repo:own"}, CreatedAt: base, LastSeenAt: base, IdleTimeout: 24 * time.Hour,
		ExpiresAt: deadline, CurrentHash: newHash(),
	}
	return signup{agent: a, claim: auth.SignupClaim{CodeHash: newHash(), PickupHash: newHash()}, rec: rec}
}

func insertSignup(t *testing.T, s SignupStore, quota int) signup {
	t.Helper()
	su := newSignup()
	if err := s.InsertSignup(t.Context(), su.agent, su.claim, su.rec, quota, registered(&su)); err != nil {
		t.Fatalf("InsertSignup: %v", err)
	}
	return su
}

func registered(su *signup) auth.Event {
	return auth.Event{Kind: auth.EventAgentRegistered, At: base, Agent: su.agent.ID, Session: su.rec.ID}
}

// claimRecord returns the session a claim by owner from parent inserts.
func claimRecord(owner auth.UserID, parent *auth.SessionRecord) auth.SessionRecord {
	r := newRecord(owner, parent)
	r.Scopes = []string{"read"}
	r.CurrentHash = [32]byte{} // the store sets it to the pickup hash
	return r
}

func claimAt(owner auth.UserID, at time.Time) auth.Claim {
	return auth.Claim{Owner: owner, Scopes: []string{"read"}, At: at}
}

func claimed(at time.Time) auth.Event {
	return auth.Event{Kind: auth.EventAgentClaimed, At: at, User: "u1"}
}

func humanSession(t *testing.T, s auth.Store) auth.SessionRecord {
	t.Helper()
	h := newRecord("u1", nil)
	mustInsert(t, s, &h)
	return h
}

func testSignupRoundTrip(t *testing.T, s SignupStore) {
	su := insertSignup(t, s, 10)
	checkSignupAgent(t, s, &su)
	checkSignupSession(t, s, &su)
	checkOwnedAgentHasNoClaim(t, s)
	evs := allEvents(t, s)
	if len(evs) != 2 || evs[0].Kind != auth.EventAgentRegistered || evs[0].Agent != su.agent.ID ||
		evs[0].Session != su.rec.ID {
		t.Fatalf("events = %+v", evs)
	}
}

func checkSignupAgent(t *testing.T, s SignupStore, su *signup) {
	t.Helper()
	got, err := s.Agent(t.Context(), su.agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	ok := got.Unclaimed() && got.ClaimedType == "claude-code" && got.TypeVerified == su.agent.TypeVerified
	ok = ok && got.ClaimBy.Equal(deadline) && got.ClaimedAt.IsZero() && slices.Equal(got.Scopes, su.agent.Scopes)
	if !ok {
		t.Fatalf("Agent = %+v, want %+v", got, su.agent)
	}
}

func checkSignupSession(t *testing.T, s SignupStore, su *signup) {
	t.Helper()
	rec, m := mustFind(t, s, su.rec.CurrentHash)
	ok := m == auth.MatchCurrent && rec.User == "" && rec.Agent == su.agent.ID && rec.Kind == auth.SessionAgent
	ok = ok && rec.ExpiresAt.Equal(deadline) && rec.AuthenticatedAt.IsZero()
	if !ok {
		t.Fatalf("signup session = %+v (match %v)", rec, m)
	}
}

// checkOwnedAgentHasNoClaim checks that an agent created by a human has no
// claim fields.
func checkOwnedAgentHasNoClaim(t *testing.T, s SignupStore) {
	t.Helper()
	ctx := t.Context()
	a := auth.Agent{ID: "agt_owned", Owner: "u1", Name: "bot", CreatedAt: base}
	if err := s.InsertAgent(ctx, a, 0, event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Agent(ctx, a.ID)
	if err != nil || got.Unclaimed() || !got.ClaimBy.IsZero() || got.ClaimedType != "" || got.TypeVerified {
		t.Fatalf("owned agent = %+v, %v", got, err)
	}
}

func testSignupQuota(t *testing.T, s SignupStore) {
	ctx := t.Context()
	for range 3 {
		insertSignup(t, s, 3)
	}
	// Agents created by humans and claimed agents don't count.
	if err := s.InsertAgent(ctx, auth.Agent{ID: "agt_owned", Owner: "u1", Name: "bot", CreatedAt: base}, 0,
		event(auth.EventAgentCreated, base)); err != nil {
		t.Fatal(err)
	}
	before := len(allEvents(t, s))
	su := newSignup()
	if err := s.InsertSignup(ctx, su.agent, su.claim, su.rec, 3, registered(&su)); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("fourth signup: err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := s.Agent(ctx, su.agent.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rejected agent was stored: err = %v", err)
	}
	if _, _, err := s.SessionByHash(ctx, su.rec.CurrentHash); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rejected signup session was stored: err = %v", err)
	}
	if n := len(allEvents(t, s)); n != before {
		t.Fatalf("rejected signup recorded %d events", n-before)
	}
	if err := s.InsertSignup(ctx, su.agent, su.claim, su.rec, 4, registered(&su)); err != nil {
		t.Fatalf("signup under a larger quota: %v", err)
	}
}

func testConcurrentSignupQuota(t *testing.T, s SignupStore) {
	const n, quota = 20, 5
	var wins, rejected atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			su := newSignup()
			err := s.InsertSignup(context.Background(), su.agent, su.claim, su.rec, quota, registered(&su))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrQuotaExceeded):
				rejected.Add(1)
			default:
				t.Errorf("InsertSignup: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != quota || rejected.Load() != n-quota {
		t.Fatalf("wins = %d, rejected = %d; want %d and %d", wins.Load(), rejected.Load(), quota, n-quota)
	}
}

func testClaimCodeWorksOnce(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	su := insertSignup(t, s, 10)
	at := base.Add(time.Hour)
	if peek, err := s.AgentByClaimCode(ctx, su.claim.CodeHash); err != nil || peek.ID != su.agent.ID || peek.Owner != "" {
		t.Fatalf("AgentByClaimCode = %+v, %v; want the unclaimed agent", peek, err)
	}
	rec := claimRecord("u1", &h)
	a, n, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", at), rec, claimed(at))
	if err != nil {
		t.Fatalf("ClaimAgent: %v", err)
	}
	if n != 1 || a.ID != su.agent.ID {
		t.Fatalf("ClaimAgent = %+v, %d", a, n)
	}
	checkClaimed(t, &a, at)
	got, err := s.Agent(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	checkClaimed(t, &got, at)
	if _, err := s.AgentByClaimCode(ctx, su.claim.CodeHash); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("AgentByClaimCode after the claim: err = %v, want ErrNotFound", err)
	}
	before := len(allEvents(t, s))
	again := claimRecord("u2", &h)
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u2", at), again, claimed(at)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("second claim: err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.ClaimAgent(ctx, newHash(), claimAt("u2", at), again, claimed(at)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown code: err = %v, want ErrNotFound", err)
	}
	if n := len(allEvents(t, s)); n != before {
		t.Fatalf("failed claims recorded %d events", n-before)
	}
	if got, err := s.Agent(ctx, a.ID); err != nil || got.Owner != "u1" {
		t.Fatalf("after failed claims: owner = %q, err = %v", got.Owner, err)
	}
}

func checkClaimed(t *testing.T, a *auth.Agent, at time.Time) {
	t.Helper()
	ok := a.Owner == "u1" && !a.Unclaimed() && a.ClaimedAt.Equal(at) && slices.Equal(a.Scopes, []string{"read"})
	if !ok || a.ClaimedType != "claude-code" {
		t.Fatalf("claimed agent = %+v", a)
	}
}

func testClaimNeedsLiveAgent(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	expired := insertSignup(t, s, 10)
	rec := claimRecord("u1", &h)
	if _, _, err := s.ClaimAgent(ctx, expired.claim.CodeHash, claimAt("u1", deadline), rec, claimed(deadline)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("claim at the deadline: err = %v, want ErrNotFound", err)
	}
	disabled := insertSignup(t, s, 10)
	if _, err := s.RevokeAgent(ctx, disabled.agent.ID, event(auth.EventAgentRevoked, base)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ClaimAgent(ctx, disabled.claim.CodeHash, claimAt("u1", base), rec, claimed(base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("claim of a disabled agent: err = %v, want ErrNotFound", err)
	}
	just := deadline.Add(-time.Microsecond)
	if _, _, err := s.ClaimAgent(ctx, expired.claim.CodeHash, claimAt("u1", just), rec, claimed(just)); err != nil {
		t.Fatalf("claim just before the deadline: %v", err)
	}
}

func testClaimChecksParent(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	if _, err := s.RevokeTree(ctx, h.ID, event(auth.EventSessionRevoked, base)); err != nil {
		t.Fatal(err)
	}
	su := insertSignup(t, s, 10)
	before := len(allEvents(t, s))
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", base), claimRecord("u1", &h), claimed(base)); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("claim from a revoked session: err = %v, want ErrParentInactive", err)
	}
	if n := len(allEvents(t, s)); n != before {
		t.Fatalf("failed claim recorded %d events", n-before)
	}
	if got, _ := mustFind(t, s, su.rec.CurrentHash); !got.RevokedAt.IsZero() {
		t.Fatal("a failed claim revoked the sandbox session")
	}
	live := humanSession(t, s)
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", base), claimRecord("u1", &live), claimed(base)); err != nil {
		t.Fatalf("the code stopped working after a failed claim: %v", err)
	}
}

func testConcurrentClaim(t *testing.T, s SignupStore) {
	h := humanSession(t, s)
	su := insertSignup(t, s, 10)
	const n = 16
	var wins, losses atomic.Int32
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			owner := auth.UserID(fmt.Sprint("u", i))
			_, _, err := s.ClaimAgent(context.Background(), su.claim.CodeHash, claimAt(owner, base),
				claimRecord(owner, &h), claimed(base))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrNotFound):
				losses.Add(1)
			default:
				t.Errorf("ClaimAgent: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || losses.Load() != n-1 {
		t.Fatalf("wins = %d, losses = %d; want 1 and %d", wins.Load(), losses.Load(), n-1)
	}
	claims := 0
	for _, ev := range allEvents(t, s) { //nolint:gocritic // rangeValCopy: a test, run once
		if ev.Kind == auth.EventAgentClaimed {
			claims++
		}
	}
	if claims != 1 {
		t.Fatalf("recorded %d agent_claimed events, want 1", claims)
	}
}

func testClaimRevokesSandbox(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	su := insertSignup(t, s, 10)
	child := su.rec
	child.ID, child.Parent, child.Depth, child.CurrentHash = "ses_sandbox_child", su.rec.ID, 2, newHash()
	mustInsert(t, s, &child)
	// Read both first, so a caching store has them cached.
	mustFind(t, s, su.rec.CurrentHash)
	mustFind(t, s, child.CurrentHash)
	at := base.Add(time.Minute)
	rec := claimRecord("u1", &h)
	if _, n, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", at), rec, claimed(at)); err != nil || n != 2 {
		t.Fatalf("ClaimAgent revoked %d sessions, err %v; want 2", n, err)
	}
	for _, r := range []*auth.SessionRecord{&su.rec, &child} {
		if got, _ := mustFind(t, s, r.CurrentHash); !got.RevokedAt.Equal(at) {
			t.Fatalf("sandbox session %s: RevokedAt = %v, want %v", r.ID, got.RevokedAt, at)
		}
	}
	checkClaimedSession(t, s, &su, &rec, h.ID)
	evs := allEvents(t, s)
	if last := evs[len(evs)-1]; last.Kind != auth.EventAgentClaimed || last.Agent != su.agent.ID || last.Count != 2 {
		t.Fatalf("last event = %+v, want agent_claimed for %s with Count 2", last, su.agent.ID)
	}
	// The claimed agent belongs to its owner now: revoking the user stops
	// its session.
	if _, err := s.RevokeUser(ctx, "u1", event(auth.EventUserRevoked, at)); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, su.claim.PickupHash); got.RevokedAt.IsZero() {
		t.Fatal("RevokeUser left the claimed agent's session live")
	}
}

func checkClaimedSession(t *testing.T, s SignupStore, su *signup, want *auth.SessionRecord, parent auth.SessionID) {
	t.Helper()
	got, m := mustFind(t, s, su.claim.PickupHash)
	ok := m == auth.MatchCurrent && got.ID == want.ID && got.User == "u1" && got.Agent == su.agent.ID
	ok = ok && got.Parent == parent && got.RevokedAt.IsZero() && slices.Equal(got.Scopes, []string{"read"})
	if !ok {
		t.Fatalf("claimed session = %+v (match %v)", got, m)
	}
}

func testExpiryDeletesEverything(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	due := insertSignup(t, s, 10)
	child := due.rec
	child.ID, child.Parent, child.Depth, child.CurrentHash = "ses_due_child", due.rec.ID, 2, newHash()
	mustInsert(t, s, &child)
	mustFind(t, s, due.rec.CurrentHash) // cached, for a caching store
	mustFind(t, s, child.CurrentHash)
	later := newSignup()
	later.agent.ClaimBy, later.rec.ExpiresAt = deadline.Add(time.Hour), deadline.Add(time.Hour)
	if err := s.InsertSignup(ctx, later.agent, later.claim, later.rec, 10, registered(&later)); err != nil {
		t.Fatal(err)
	}
	won := insertSignup(t, s, 10)
	if _, _, err := s.ClaimAgent(ctx, won.claim.CodeHash, claimAt("u1", base), claimRecord("u1", &h), claimed(base)); err != nil {
		t.Fatal(err)
	}

	evs, err := s.ExpireUnclaimed(ctx, deadline, 100, event(auth.EventAgentExpired, deadline))
	if err != nil {
		t.Fatalf("ExpireUnclaimed: %v", err)
	}
	if len(evs) != 1 || !isExpiry(&evs[0], due.agent.ID, 2) {
		t.Fatalf("ExpireUnclaimed events = %+v, want one for %s with Count 2", evs, due.agent.ID)
	}
	checkGone(t, s, &h, &due, child.CurrentHash)
	for _, kept := range []auth.AgentID{later.agent.ID, won.agent.ID} {
		if _, err = s.Agent(ctx, kept); err != nil {
			t.Fatalf("agent %s was expired too early: %v", kept, err)
		}
	}
	all := allEvents(t, s)
	if last := all[len(all)-1]; !isExpiry(&last, due.agent.ID, 2) {
		t.Fatalf("stored event = %+v", last)
	}
	// A claimed agent never expires, however late it is.
	evs, err = s.ExpireUnclaimed(ctx, deadline.Add(48*time.Hour), 100, event(auth.EventAgentExpired, deadline))
	if err != nil || len(evs) != 1 || evs[0].Agent != later.agent.ID {
		t.Fatalf("second sweep = %+v, %v; want only %s", evs, err, later.agent.ID)
	}
	if _, err := s.Agent(ctx, won.agent.ID); err != nil {
		t.Fatalf("claimed agent was expired: %v", err)
	}
}

func isExpiry(ev *auth.Event, id auth.AgentID, count int) bool {
	return ev.Kind == auth.EventAgentExpired && ev.Agent == id && ev.Count == count && ev.At.Equal(deadline)
}

// checkGone checks that an expired agent, its sessions, and its claim code
// are gone.
func checkGone(t *testing.T, s SignupStore, h *auth.SessionRecord, su *signup, more ...[32]byte) {
	t.Helper()
	ctx := t.Context()
	if _, err := s.Agent(ctx, su.agent.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired agent still stored: err = %v", err)
	}
	for _, hash := range append(more, su.rec.CurrentHash) {
		if _, _, err := s.SessionByHash(ctx, hash); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("expired agent's session still stored: err = %v", err)
		}
	}
	_, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", base), claimRecord("u1", h), claimed(base))
	if !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("claim of an expired agent: err = %v, want ErrNotFound", err)
	}
}

func testExpiryLimit(t *testing.T, s SignupStore) {
	ctx := t.Context()
	for range 5 {
		insertSignup(t, s, 10)
	}
	for _, want := range []int{2, 2, 1, 0} {
		evs, err := s.ExpireUnclaimed(ctx, deadline, 2, event(auth.EventAgentExpired, deadline))
		if err != nil || len(evs) != want {
			t.Fatalf("ExpireUnclaimed = %d events, %v; want %d", len(evs), err, want)
		}
	}
}

func testClaimRacingExpiry(t *testing.T, s SignupStore) {
	h := humanSession(t, s)
	const n = 8
	sus := make([]signup, n)
	for i := range sus {
		sus[i] = insertSignup(t, s, n)
	}
	recs := make([]auth.SessionRecord, n)
	claimErrs := make([]error, n)
	var wg sync.WaitGroup
	at := deadline.Add(-time.Second)
	for i := range sus {
		recs[i] = claimRecord("u1", &h)
		wg.Go(func() {
			_, _, claimErrs[i] = s.ClaimAgent(context.Background(), sus[i].claim.CodeHash, claimAt("u1", at), recs[i], claimed(at))
		})
	}
	var expired []auth.Event
	wg.Go(func() {
		var err error
		if expired, err = s.ExpireUnclaimed(context.Background(), deadline, 100, event(auth.EventAgentExpired, deadline)); err != nil {
			t.Errorf("ExpireUnclaimed: %v", err)
		}
	})
	wg.Wait()
	gone := map[auth.AgentID]bool{}
	for i := range expired {
		gone[expired[i].Agent] = true
	}
	for i := range sus {
		checkClaimOrExpiry(t, s, &sus[i], claimErrs[i], gone[sus[i].agent.ID])
	}
}

// checkClaimOrExpiry checks that exactly one of a racing claim and expiry
// took effect.
func checkClaimOrExpiry(t *testing.T, s SignupStore, su *signup, claimErr error, expired bool) {
	t.Helper()
	a, err := s.Agent(t.Context(), su.agent.ID)
	switch {
	case claimErr == nil:
		if expired || err != nil || a.Owner != "u1" {
			t.Fatalf("agent %s was both claimed and expired: agent %+v, %v", su.agent.ID, a, err)
		}
		if got, m := mustFind(t, s, su.claim.PickupHash); m != auth.MatchCurrent || !got.RevokedAt.IsZero() {
			t.Fatalf("claimed agent %s has no live session", su.agent.ID)
		}
	case errors.Is(claimErr, auth.ErrNotFound):
		if !expired || !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("agent %s: claim failed but it wasn't expired: %+v, %v", su.agent.ID, a, err)
		}
	default:
		t.Fatalf("ClaimAgent: %v", claimErr)
	}
}

func testDeleteSignup(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	leaked := insertSignup(t, s, 10)
	child := leaked.rec
	child.ID, child.Parent, child.Depth, child.CurrentHash = "ses_leaked_child", leaked.rec.ID, 2, newHash()
	mustInsert(t, s, &child)
	mustFind(t, s, leaked.rec.CurrentHash) // cached, for a caching store
	mustFind(t, s, child.CurrentHash)
	other := insertSignup(t, s, 10)
	won := insertSignup(t, s, 10)
	if _, _, err := s.ClaimAgent(ctx, won.claim.CodeHash, claimAt("u1", base), claimRecord("u1", &h), claimed(base)); err != nil {
		t.Fatal(err)
	}

	// Past its deadline but not yet expired, the agent is still deleted.
	ev := event(auth.EventTokenLeaked, deadline.Add(time.Hour))
	a, n, err := s.DeleteSignup(ctx, leaked.claim.CodeHash, ev)
	if err != nil || a.ID != leaked.agent.ID || n != 2 {
		t.Fatalf("DeleteSignup = %s, %d, %v; want %s, 2, nil", a.ID, n, err, leaked.agent.ID)
	}
	checkGone(t, s, &h, &leaked, child.CurrentHash)
	all := allEvents(t, s)
	if last := all[len(all)-1]; last.Kind != auth.EventTokenLeaked || last.Agent != leaked.agent.ID || last.Count != 2 {
		t.Fatalf("stored event = %+v", last)
	}
	if _, err := s.Agent(ctx, other.agent.ID); err != nil {
		t.Fatalf("another unclaimed agent was deleted: %v", err)
	}
	// The code works once, and a claimed agent's code matches nothing.
	for _, code := range [][32]byte{leaked.claim.CodeHash, won.claim.CodeHash, newHash()} {
		if _, _, err := s.DeleteSignup(ctx, code, ev); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("DeleteSignup of a code no unclaimed agent holds = %v, want ErrNotFound", err)
		}
	}
	if _, err := s.Agent(ctx, won.agent.ID); err != nil {
		t.Fatalf("the claimed agent was deleted: %v", err)
	}
}
