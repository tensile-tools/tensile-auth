package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// ownedAgent returns an enabled agent owned by u with a unique ID.
func ownedAgent(u auth.UserID) auth.Agent {
	return auth.Agent{ID: auth.AgentID(fmt.Sprint("agt_q", seq.Add(1))), Owner: u, Name: "bot", CreatedAt: base}
}

func created(a *auth.Agent) auth.Event {
	return auth.Event{Kind: auth.EventAgentCreated, At: base, User: a.Owner, Agent: a.ID}
}

// testAgentCap checks that InsertAgent refuses an agent once its owner
// holds maxOwned enabled agents, records nothing when it does, and counts
// only that owner's enabled agents.
func testAgentCap(t *testing.T, s auth.Store) {
	ctx := t.Context()
	var first auth.Agent
	for i := range 2 {
		a := ownedAgent("u1")
		if err := s.InsertAgent(ctx, a, 2, created(&a)); err != nil {
			t.Fatalf("agent %d under the cap: %v", i, err)
		}
		if i == 0 {
			first = a
		}
	}
	other := ownedAgent("u2")
	if err := s.InsertAgent(ctx, other, 2, created(&other)); err != nil {
		t.Fatalf("another owner's agent: %v", err)
	}
	before := len(allEvents(t, s))
	over := ownedAgent("u1")
	if err := s.InsertAgent(ctx, over, 2, created(&over)); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("third agent: err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := s.Agent(ctx, over.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("refused agent was stored: err = %v", err)
	}
	if n := len(allEvents(t, s)); n != before {
		t.Fatalf("refused agent recorded %d events", n-before)
	}
	if err := s.InsertAgent(ctx, over, 0, created(&over)); err != nil {
		t.Fatalf("zero means no cap: %v", err)
	}
	// Disabled agents don't count: u1 holds 3, disabling 2 leaves 1.
	for _, id := range []auth.AgentID{first.ID, over.ID} {
		if _, err := s.RevokeAgent(ctx, id, auth.Event{Kind: auth.EventAgentRevoked, At: base, Agent: id}); err != nil {
			t.Fatal(err)
		}
	}
	again := ownedAgent("u1")
	if err := s.InsertAgent(ctx, again, 2, created(&again)); err != nil {
		t.Fatalf("after disabling agents: %v", err)
	}
}

// testConcurrentAgentCap checks that concurrent inserts can't pass the cap
// together.
func testConcurrentAgentCap(t *testing.T, s auth.Store) {
	const n, maxOwned = 20, 5
	var wins, refused atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			a := ownedAgent("u1")
			switch err := s.InsertAgent(context.Background(), a, maxOwned, created(&a)); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrQuotaExceeded):
				refused.Add(1)
			default:
				t.Errorf("InsertAgent: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != maxOwned || refused.Load() != n-maxOwned {
		t.Fatalf("wins = %d, refused = %d; want %d and %d", wins.Load(), refused.Load(), maxOwned, n-maxOwned)
	}
}

// testClaimAgentCap checks that a claim over the cap changes nothing: the
// code still works, the sandbox sessions stay live, and no event is
// recorded.
func testClaimAgentCap(t *testing.T, s SignupStore) {
	ctx := t.Context()
	h := humanSession(t, s)
	owned := ownedAgent("u1")
	if err := s.InsertAgent(ctx, owned, 0, created(&owned)); err != nil {
		t.Fatal(err)
	}
	su := insertSignup(t, s, 10)
	before := len(allEvents(t, s))
	at := base.Add(time.Hour)
	c := claimAt("u1", at)
	c.MaxOwned = 1
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, c, claimRecord("u1", &h), claimed(at)); !errors.Is(err, auth.ErrQuotaExceeded) {
		t.Fatalf("claim over the cap: err = %v, want ErrQuotaExceeded", err)
	}
	if n := len(allEvents(t, s)); n != before {
		t.Fatalf("refused claim recorded %d events", n-before)
	}
	if got, err := s.Agent(ctx, su.agent.ID); err != nil || !got.Unclaimed() {
		t.Fatalf("after a refused claim: agent = %+v, err = %v", got, err)
	}
	if rec, _ := mustFind(t, s, su.rec.CurrentHash); !rec.RevokedAt.IsZero() {
		t.Fatal("a refused claim revoked the sandbox session")
	}
	c.MaxOwned = 2
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, c, claimRecord("u1", &h), claimed(at)); err != nil {
		t.Fatalf("claim under a larger cap: %v", err)
	}
}

// testConcurrentClaimsAndCreatesHoldTheCap checks that claims and inserts
// racing for one owner's last slots can't pass the cap together.
func testConcurrentClaimsAndCreatesHoldTheCap(t *testing.T, s SignupStore) {
	const n, maxOwned = 6, 4
	h := humanSession(t, s)
	signups := make([]signup, n)
	for i := range signups {
		signups[i] = insertSignup(t, s, 100)
	}
	at := base.Add(time.Hour)
	var wins, refused atomic.Int32
	count := func(err error) {
		switch {
		case err == nil:
			wins.Add(1)
		case errors.Is(err, auth.ErrQuotaExceeded):
			refused.Add(1)
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			c := claimAt("u1", at)
			c.MaxOwned = maxOwned
			_, _, err := s.ClaimAgent(context.Background(), signups[i].claim.CodeHash, c, claimRecord("u1", &h), claimed(at))
			count(err)
		})
		wg.Go(func() {
			a := ownedAgent("u1")
			count(s.InsertAgent(context.Background(), a, maxOwned, created(&a)))
		})
	}
	wg.Wait()
	if wins.Load() != maxOwned || refused.Load() != 2*n-maxOwned {
		t.Fatalf("wins = %d, refused = %d; want %d and %d", wins.Load(), refused.Load(), maxOwned, 2*n-maxOwned)
	}
	agents, err := s.ListAgents(t.Context(), auth.AgentFilter{Owner: "u1", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != maxOwned {
		t.Fatalf("u1 owns %d agents, want %d", len(agents), maxOwned)
	}
}
