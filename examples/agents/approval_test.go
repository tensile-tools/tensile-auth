package main

// approval_test.go: what an agent must hold itself before it may ask for
// an approval. svc.Require applies the whole need, including the parts
// only a person can meet. svc.RequireAgentPart applies the rest, the part
// an approval can't stand in for.

import (
	"net/http"
	"testing"

	auth "tensile.tools/auth"
)

func TestRequireAgentPartVsRequire(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	_, payTok := ta.newAgent(hh, ta.tokenOf(alice), ScopeRead, ScopeWrite, ScopePay)
	_, readTok := ta.newAgent(hh, ta.tokenOf(alice), ScopeRead, ScopeWrite)
	need := riskyNeed("task.paid", ScopePay)

	payAgent := ta.principalOf(payTok)
	if err := ta.svc.Require(t.Context(), payAgent, need); err == nil {
		t.Error("svc.Require passed for an agent on an action only a person may do")
	}
	if err := ta.svc.RequireAgentPart(t.Context(), payAgent, need); err != nil {
		t.Errorf("svc.RequireAgentPart refused an agent that holds the scope: %v", err)
	}
	if err := ta.svc.RequireAgentPart(t.Context(), ta.principalOf(readTok), need); err == nil {
		t.Error("svc.RequireAgentPart passed for an agent without errands:pay")
	}
}

func TestAgentAsksForApproval(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	_, agentTok := ta.newAgent(hh, ta.tokenOf(alice), ScopeRead, ScopeWrite, ScopePay)
	task := ta.newDoneTask(hh, ta.tokenOf(alice), "Pay the plumber")

	var prob auth.Problem
	ta.mustCall(http.MethodPost, "/api/v1/tasks/"+itoa(task)+"/paid", agentTok, nil, http.StatusForbidden, &prob)
	if prob.Challenge == nil || prob.Challenge.Approval == nil {
		t.Fatalf("the refusal has no approval to wait for: %+v", prob)
	}
	ap := prob.Challenge.Approval
	if ap.URL != testOrigin+"/approve/"+ap.ID {
		t.Errorf("the approval URL = %q, want %s/approve/%s", ap.URL, testOrigin, ap.ID)
	}
	// Until the person approves, the retry is refused.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ta.srv.URL+"/api/v1/tasks/"+itoa(task)+"/paid", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentTok)
	req.Header.Set("Tensile-Approval", ap.ID)
	if code, body := ta.do(req); code == http.StatusOK {
		t.Errorf("the retry before approval = %d: %s", code, body)
	}
	// The person reads what the agent asked for.
	var shown struct {
		Summary string `json:"summary"`
		State   string `json:"state"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/approvals/"+ap.ID, ta.tokenOf(alice), nil, http.StatusOK, &shown)
	if shown.Summary != `Mark the task "Pay the plumber" (ID `+itoa(task)+`) as paid` {
		t.Errorf("the approval's summary = %q", shown.Summary)
	}
}
