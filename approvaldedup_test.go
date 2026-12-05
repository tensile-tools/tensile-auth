package auth_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

// requested counts the approval_requested events f observed.
func requested(f *fixture) int {
	f.events.mu.Lock()
	defer f.events.mu.Unlock()
	n := 0
	for i := range f.events.all {
		if f.events.all[i].Kind == auth.EventApprovalRequested {
			n++
		}
	}
	return n
}

// TestAnAgentThatAsksAgainGetsTheSameApproval checks that a pending
// approval is shared by every request of the same agent for the same
// action, and only by those.
func TestAnAgentThatAsksAgainGetsTheSameApproval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, first, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.svc.RequestApproval(ctx, agent, first.Action, testNeed)
	if err != nil || again.ID != first.ID || !again.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("asking again: %+v, %v; want approval %s", again, err, first.ID)
	}
	if n := requested(f); n != 1 {
		t.Fatalf("%d approval_requested events, want 1", n)
	}
	// Concurrent requests share it too.
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for range 8 {
		wg.Go(func() {
			if a, rerr := f.svc.RequestApproval(ctx, agent, first.Action, testNeed); rerr == nil {
				ids <- a.ID
			}
		})
	}
	wg.Wait()
	close(ids)
	for id := range ids {
		if id != first.ID {
			t.Fatalf("a concurrent request got %s, want %s", id, first.ID)
		}
	}

	// Another action, another need, and another agent each get their own.
	other := first.Action
	other.Resource = "acme/web"
	if a, rerr := f.svc.RequestApproval(ctx, agent, other, testNeed); rerr != nil || a.ID == first.ID {
		t.Fatalf("another action: %+v, %v", a, rerr)
	}
	if a, rerr := f.svc.RequestApproval(ctx, agent, first.Action, auth.Need{Action: "repo.purge", Human: true}); rerr != nil || a.ID == first.ID {
		t.Fatalf("another need: %+v, %v", a, rerr)
	}
	b := f.agent(t, human, "repo")
	_, second := f.delegate(t, human, auth.DelegateSpec{Agent: b.ID, Scopes: []string{"repo"}})
	if a, rerr := f.svc.RequestApproval(ctx, second, first.Action, testNeed); rerr != nil || a.ID == first.ID {
		t.Fatalf("another agent: %+v, %v", a, rerr)
	}

	// Once decided or expired, asking again starts a new approval.
	if err = f.svc.Approve(ctx, human, first.ID, tap(f, first)); err != nil {
		t.Fatal(err)
	}
	afterGrant, err := f.svc.RequestApproval(ctx, agent, first.Action, testNeed)
	if err != nil || afterGrant.ID == first.ID {
		t.Fatalf("asking after the grant: %+v, %v", afterGrant, err)
	}
	if err = f.svc.Deny(ctx, human, afterGrant.ID); err != nil {
		t.Fatal(err)
	}
	afterDenial, err := f.svc.RequestApproval(ctx, agent, first.Action, testNeed)
	if err != nil || afterDenial.ID == afterGrant.ID {
		t.Fatalf("asking after the denial: %+v, %v", afterDenial, err)
	}
	// The first grant still redeems once, for its own approval.
	if err = f.svc.RedeemApproval(ctx, agent, first.ID, first.Action, testNeed); err != nil {
		t.Fatalf("redeeming the first grant: %v", err)
	}
	f.clock.Advance(auth.ApprovalTTL + time.Second)
	afterExpiry, err := f.svc.RequestApproval(ctx, agent, first.Action, testNeed)
	if err != nil || afterExpiry.ID == afterDenial.ID {
		t.Fatalf("asking after the expiry: %+v, %v", afterExpiry, err)
	}
}

func TestApprovalURLComesOnlyFromConfiguration(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"/approve/", "approve/", "http://app.example/approve/", "https://app.example/approve/#x",
		"javascript:alert(1)", "https://user@app.example/approve/", "ftp://app.example/",
	} {
		if _, err := auth.New(memstore.New(), auth.WithApprovalURL(bad)); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("WithApprovalURL(%q): err = %v, want ErrInvalidInput", bad, err)
		}
	}
	for _, good := range []string{"https://app.example/approve/", "http://localhost:8070/approve/", "http://127.0.0.1/approve?id="} {
		if _, err := auth.New(memstore.New(), auth.WithApprovalURL(good)); err != nil {
			t.Errorf("WithApprovalURL(%q): %v", good, err)
		}
	}
	f := newFixture(t, auth.WithApprovalURL("https://app.example/approve/"))
	human, _, req, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil {
		t.Fatal(err)
	}
	if req.URL != "https://app.example/approve/"+req.ID {
		t.Fatalf("the approval's URL = %q", req.URL)
	}
	if view, err := f.svc.Approval(t.Context(), human, req.ID); err != nil || view.URL != req.URL {
		t.Fatalf("the person's view: %+v, %v", view, err)
	}
}
