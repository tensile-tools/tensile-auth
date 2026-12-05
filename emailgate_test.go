package auth_test

import (
	"context"
	"errors"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

func (f *fixture) claimEmail(t *testing.T, user auth.UserID, verified bool) auth.EmailRecord {
	t.Helper()
	r := auth.EmailRecord{Key: string(user) + "@example.com", Address: string(user) + "@example.com", User: user, CreatedAt: f.clock.Now()}
	if verified {
		r.VerifiedAt = f.clock.Now()
	}
	if err := f.store.ClaimEmail(t.Context(), auth.EmailClaim{Record: r}); err != nil {
		t.Fatal(err)
	}
	return r
}

func wantEmailRefusal(t *testing.T, what string, err error) {
	t.Helper()
	var r *auth.Refusal
	if !errors.As(err, &r) || r.Code != auth.CodeEmailUnverified || !errors.Is(err, auth.ErrEmailUnverified) {
		t.Fatalf("%s with an unverified address: err = %v, want email_unverified", what, err)
	}
	p := auth.Describe(err)
	if p.Status != 403 || p.Code != auth.CodeEmailUnverified || p.Title != "Confirm your email address" ||
		p.Fix != "Open the link in the confirmation message, or ask for another one, then try again." {
		t.Fatalf("%s: problem = %+v", what, p)
	}
}

func TestUnverifiedAddressCantUseAgents(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	_, alice := f.freshHuman(t, "alice", "repo:own:read")
	agent := f.agent(t, alice, "repo:own:read")
	reg := f.register(t)
	r := f.claimEmail(t, "alice", false)

	_, err := f.svc.CreateAgent(ctx, alice, auth.AgentSpec{Name: "bot", Scopes: []string{"repo:own:read"}})
	wantEmailRefusal(t, "CreateAgent", err)
	_, _, err = f.svc.Delegate(ctx, alice, auth.DelegateSpec{Agent: agent.ID})
	wantEmailRefusal(t, "Delegate", err)
	_, err = f.svc.ClaimAgent(ctx, alice, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"repo:own:read"}})
	wantEmailRefusal(t, "ClaimAgent", err)

	f.svc.FlushFailures(ctx)
	evs, err := f.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for i := range evs {
		if evs[i].Reason == auth.ReasonEmailUnverified && evs[i].User == "alice" {
			actions = append(actions, evs[i].Action)
		}
	}
	if len(actions) != 3 || actions[0] != auth.ActionCreateAgent || actions[1] != auth.ActionDelegate || actions[2] != auth.ActionClaimAgent {
		t.Fatalf("recorded refusals = %v, want create_agent, delegate, and claim", actions)
	}

	// Once confirmed, the account uses agents.
	if err = f.store.VerifyEmail(ctx, "alice", r.Key, f.clock.Now(), auth.Event{Kind: auth.EventEmailVerified, At: f.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	f.agent(t, alice, "repo:own:read")
	_, agentP := f.delegate(t, alice, auth.DelegateSpec{Agent: agent.ID})
	f.claim(t, alice, &reg, "repo:own:read")
	// An agent delegating to itself isn't checked again.
	f.delegate(t, agentP, auth.DelegateSpec{Agent: agent.ID})
}

// failingEmails fails every address read.
type failingEmails struct{ *memstore.Store }

func (failingEmails) EmailByUser(context.Context, auth.UserID) (auth.EmailRecord, error) {
	return auth.EmailRecord{}, errBroken
}

func TestAccountsWithoutAnAddressAreUnaffected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, alice := f.human(t, "alice", "read")
	agent := f.agent(t, alice, "read")
	f.delegate(t, alice, auth.DelegateSpec{Agent: agent.ID})
	// A verified address passes too.
	f.claimEmail(t, "bob", true)
	_, bob := f.human(t, "bob", "read")
	f.delegate(t, bob, auth.DelegateSpec{Agent: f.agent(t, bob, "read").ID})

	// A store error is a server error, never a pass.
	svc, err := auth.New(failingEmails{memstore.New()})
	if err != nil {
		t.Fatal(err)
	}
	_, carol, err := svc.StartSession(t.Context(), "carol", auth.StartOptions{Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CreateAgent(t.Context(), carol, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}}); !errors.Is(err, errBroken) {
		t.Fatalf("CreateAgent with a failing address read: err = %v, want the store error", err)
	}
}
