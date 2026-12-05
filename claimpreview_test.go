package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestPeekClaimShowsTheAgentWithoutSpendingTheCode(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	reg := f.register(t)
	_, p := f.freshHuman(t, "alice", "read")
	code := reg.ClaimCode.Reveal()
	preview, err := f.svc.PeekClaim(ctx, p, code)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Agent.ID != reg.Agent.ID || preview.Words != auth.PairingWords(code) || preview.Words[0] == "" {
		t.Fatalf("preview = %+v", preview)
	}
	if again := auth.PairingWords(code); again != preview.Words {
		t.Fatal("pairing words aren't stable")
	}
	if _, err := f.svc.ClaimAgent(ctx, p, code, auth.ClaimSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatalf("claiming after a peek: %v", err)
	}
	if _, err := f.svc.PeekClaim(ctx, p, code); !errors.Is(err, auth.ErrClaimInvalid) {
		t.Fatalf("peeking a used code: err = %v, want ErrClaimInvalid", err)
	}
	if _, err := f.svc.PeekClaim(ctx, p, "nonsense"); !errors.Is(err, auth.ErrClaimInvalid) {
		t.Fatalf("peeking nonsense: err = %v", err)
	}
	other := f.register(t)
	if auth.PairingWords(other.ClaimCode.Reveal()) == preview.Words {
		t.Fatal("two claim codes got the same pairing words")
	}
	if _, err := f.svc.PeekClaim(ctx, auth.Principal{Kind: auth.SessionAgent, Agent: "agt_1", User: "alice"}, code); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("an agent peeking: err = %v, want human_required", err)
	}
}

func TestCollectClaimWaitReturnsOnceClaimed(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	ctx := t.Context()
	reg := f.register(t)
	_, p := f.freshHuman(t, "alice", "read")
	if _, _, err := f.svc.CollectClaimWait(ctx, reg.Token.Reveal(), 0); !errors.Is(err, auth.ErrNotClaimed) {
		t.Fatalf("collect before the claim: err = %v, want ErrNotClaimed", err)
	}
	if _, _, err := f.svc.CollectClaimWait(ctx, reg.Token.Reveal(), 2*auth.MaxCollectWait); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a wait over the maximum: err = %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, got, err := f.svc.CollectClaimWait(ctx, reg.Token.Reveal(), 10*time.Second)
		if err == nil && got.User != "alice" {
			err = errors.New("collected for the wrong user")
		}
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := f.svc.ClaimAgent(ctx, p, reg.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CollectClaimWait didn't return after the claim")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := f.svc.CollectClaimWait(canceled, f.register(t).Token.Reveal(), time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("collect with a canceled context: err = %v", err)
	}
}

func TestDelegatedTokensCarryTheirName(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, p := f.human(t, "alice", "repo")
	a := f.agent(t, p, "repo")
	_, agent := f.delegate(t, p, auth.DelegateSpec{Agent: a.ID, Name: "Claude Code, task 14"})
	list, err := f.svc.ListSessions(t.Context(), "alice", auth.SessionFilter{Agent: a.ID})
	if err != nil || len(list) != 1 || list[0].Name != "Claude Code, task 14" || list[0].ID != agent.Session {
		t.Fatalf("agent sessions = %+v, %v", list, err)
	}
}
