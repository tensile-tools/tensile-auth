package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// approvalFixture returns a human with scope repo, an agent session of
// theirs, and a pending approval for need.
func approvalFixture(t *testing.T, f *fixture, need auth.Need, agentScopes ...string) (human, agent auth.Principal, req auth.Approval, err error) {
	t.Helper()
	_, human = f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	_, agent = f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: agentScopes})
	act := auth.Action{Kind: "repo.delete", Resource: "acme/api", Summary: "Delete acme/api"}
	req, err = f.svc.RequestApproval(t.Context(), agent, act, need)
	return human, agent, req, err
}

// testNeed is the need the approvals in these tests are asked for.
var testNeed = auth.Need{Human: true}

func tap(f *fixture, req auth.Approval) auth.Proof {
	return auth.Proof{
		User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: f.clock.Now(), UserVerified: true,
		Receipt: &auth.Receipt{Approval: req.ID, Digest: req.Digest},
	}
}

func TestApprovalCantStandInForScopesOrTheHold(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	need := auth.Need{Human: true, Scopes: []string{"repo"}}
	// An agent without the scope can't even ask.
	if _, _, _, err := approvalFixture(t, f, need); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("an agent without the scope asking: err = %v, want ErrScopeMissing", err)
	}
	human, _, req, err := approvalFixture(t, f, need, "repo")
	if err != nil {
		t.Fatal(err)
	}
	// The approver must meet the need too, and the recovery hold applies.
	_, narrow := f.human(t, "alice")
	if err = f.svc.Approve(ctx, narrow, req.ID, tap(f, req)); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("approving without the scope: err = %v, want ErrScopeMissing", err)
	}
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: f.clock.Now()}
	if _, _, err = f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}}); err != nil {
		t.Fatal(err)
	}
	err = f.svc.Approve(ctx, human, req.ID, tap(f, req))
	if r := (*auth.Refusal)(nil); !errors.As(err, &r) || r.Code != auth.CodeRecoveryHold {
		t.Fatalf("approving during the recovery hold: err = %v, want a recovery hold", err)
	}
}

func TestOthersCantBurnAnApproval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, req, err := approvalFixture(t, f, auth.Need{Human: true}, "repo")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	_, bob := f.human(t, "bob", "repo")
	b := f.agent(t, bob, "repo")
	_, stranger := f.delegate(t, bob, auth.DelegateSpec{Agent: b.ID})
	if err = f.svc.RedeemApproval(ctx, stranger, req.ID, req.Action, testNeed); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("another user's agent redeeming: err = %v", err)
	}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, testNeed); err != nil {
		t.Fatalf("the asking agent after a stranger tried: %v", err)
	}
}

func TestRedeemNeedsTheSameNeedAndTheAgentsPart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, req, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	// Another route describing the same action can't use it.
	stricter := auth.Need{Action: "admin.repo.delete", Human: true, Assurance: auth.AssuranceMulti}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, stricter); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("redeem under another need: err = %v, want ErrApprovalInvalid", err)
	}
	// The agent's own part is checked again at redeem.
	scoped := auth.Need{Action: testNeed.Action, Human: true, Scopes: []string{"admin"}}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, scoped); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("redeem without the need's scope: err = %v", err)
	}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, testNeed); err != nil {
		t.Fatalf("redeem under its own need: %v", err)
	}
}

// TestApprovalsWorkWithNeeds checks that an agent can ask for and redeem
// an approval for an action that WithNeeds marks Human, and that the
// WithNeeds floor still applies to the agent's part and to the approver.
func TestApprovalsWorkWithNeeds(t *testing.T) {
	t.Parallel()
	floor := auth.Need{Action: "repo.delete", Human: true, Assurance: auth.AssuranceSingle, Scopes: []string{"repo"}}
	f := newFixture(t, auth.WithNeeds(floor))
	ctx := t.Context()
	// The route asks for less than the floor: no person and no scope.
	route := auth.Need{Action: "repo.delete"}
	// The floor's scope still applies to the agent.
	if _, _, _, err := approvalFixture(t, f, route); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("an agent without the floor's scope asking: err = %v, want ErrScopeMissing", err)
	}
	human, agent, req, err := approvalFixture(t, f, route, "repo")
	if err != nil {
		t.Fatalf("a claimed agent asking under a Human floor: %v", err)
	}
	if !req.Need.Human || req.Need.Assurance != auth.AssuranceSingle {
		t.Fatalf("the stored need = %+v, want the floor applied", req.Need)
	}
	// The approver must meet the full floor: a human without the scope
	// can't approve.
	_, narrow := f.human(t, "alice")
	if err = f.svc.Approve(ctx, narrow, req.ID, tap(f, req)); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("approving without the floor's scope: err = %v, want ErrScopeMissing", err)
	}
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, route); err != nil {
		t.Fatalf("redeeming under a Human floor: %v", err)
	}
	// The agent can also check its own part directly.
	if err = f.svc.RequireAgentPart(ctx, agent, route); err != nil {
		t.Fatalf("RequireAgentPart under a Human floor: %v", err)
	}
	_, bare := f.delegate(t, human, auth.DelegateSpec{Agent: agent.Agent})
	if err = f.svc.RequireAgentPart(ctx, bare, route); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("RequireAgentPart without the floor's scope: err = %v, want ErrScopeMissing", err)
	}
}

func TestPendingApprovalsListsOnlyYourOwnWaitingRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	human, agent, first, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.svc.RequestApproval(ctx, agent, auth.Action{Kind: "repo.archive", Summary: "Archive acme/web"}, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	list, err := f.svc.PendingApprovals(ctx, human)
	if err != nil || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("PendingApprovals = %+v, %v; want the second, then the first", list, err)
	}

	// Another person, and the agent itself, see nothing.
	_, bob := f.human(t, "bob", "repo")
	if list, err = f.svc.PendingApprovals(ctx, bob); err != nil || len(list) != 0 {
		t.Fatalf("another person's PendingApprovals = %+v, %v", list, err)
	}
	if list, err = f.svc.PendingApprovals(ctx, agent); err != nil || len(list) != 0 {
		t.Fatalf("the agent's PendingApprovals = %+v, %v", list, err)
	}

	// A decided approval leaves the list, and so does an expired one.
	if err = f.svc.Deny(ctx, human, first.ID); err != nil {
		t.Fatal(err)
	}
	if list, err = f.svc.PendingApprovals(ctx, human); err != nil || len(list) != 1 || list[0].ID != second.ID {
		t.Fatalf("after a denial = %+v, %v", list, err)
	}
	f.clock.Advance(auth.ApprovalTTL + time.Second)
	if list, err = f.svc.PendingApprovals(ctx, human); err != nil || len(list) != 0 {
		t.Fatalf("after expiry = %+v, %v", list, err)
	}

	// Every approval event names its approval.
	evs, err := f.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventApprovalRequested, auth.EventApprovalDenied}})
	if err != nil || len(evs) != 3 {
		t.Fatalf("approval events = %d, %v", len(evs), err)
	}
	for _, ev := range evs {
		if !strings.HasPrefix(ev.Factor, "apr_") {
			t.Errorf("%s event has Factor %q, want the approval ID", ev.Kind, ev.Factor)
		}
	}
}
