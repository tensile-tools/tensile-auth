package main

// agent_test.go: an agent works in its own household only, can't widen
// its scopes, can't do what only people do, and dies with the session it
// was delegated from.

import (
	"net/http"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestAgentFlow(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	task := ta.newTask(hh, aliceTok, "Sweep porch")
	other := ta.newHousehold(aliceTok, "Other home")
	agentID, agentTok := ta.newAgent(hh, aliceTok, ScopeRead, ScopeWrite)

	// A session can't delegate a scope it doesn't hold.
	_, weak := ta.sessionWithScopes(alice, []string{ScopeRead})
	if _, _, err := ta.svc.Delegate(t.Context(), weak, auth.DelegateSpec{
		Agent: auth.AgentID(agentID), Scopes: []string{ScopeAdmin},
	}); err == nil {
		t.Error("a session without errands:admin delegated it")
	}

	for _, c := range []struct {
		name, method, path string
		want               int
	}{
		{"lists its household's tasks", http.MethodGet, "/api/v1/households/" + itoa(hh) + "/tasks", http.StatusOK},
		{"lists another household's tasks", http.MethodGet, "/api/v1/households/" + itoa(other.ID) + "/tasks", http.StatusForbidden},
		{"marks a task paid without errands:pay", http.MethodPost, "/api/v1/tasks/" + itoa(task) + "/paid", http.StatusForbidden},
		{"deletes the household", http.MethodDelete, "/api/v1/households/" + itoa(hh), http.StatusForbidden},
		{"completes a task in its household", http.MethodPost, "/api/v1/tasks/" + itoa(task) + "/complete", http.StatusOK},
	} {
		if code := ta.status(c.method, c.path, agentTok); code != c.want {
			t.Errorf("the agent %s = %d, want %d", c.name, code, c.want)
		}
	}
	if code, _ := ta.call(http.MethodPost, "/api/v1/households/"+itoa(hh)+"/expenses", agentTok,
		map[string]int{"amount_cents": 100}); code != http.StatusForbidden {
		t.Errorf("the agent records an expense = %d, want 403", code)
	}

	// Revoking the person's session kills the agent's token at once.
	if err := ta.svc.Revoke(t.Context(), ta.principalOf(aliceTok).Session); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if code := ta.status(http.MethodGet, "/api/v1/households/"+itoa(hh)+"/tasks", agentTok); code != http.StatusUnauthorized {
		t.Errorf("the agent's token after its parent was revoked = %d, want 401", code)
	}
}

func TestRotatedOutTokenReuseRevokesTree(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	_, agentTok := ta.newAgent(hh, aliceTok, ScopeRead)

	newTok, err := ta.svc.Rotate(t.Context(), aliceTok)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// Within the grace window, the old token still works.
	if code := ta.status(http.MethodGet, "/api/v1/households", aliceTok); code != http.StatusOK {
		t.Errorf("the rotated-out token in the grace window = %d, want 200", code)
	}
	// After it, reusing the old token revokes the whole tree: the old
	// token, the new one, and the agent's.
	ta.clock.Advance(time.Minute)
	for _, c := range []struct{ name, token string }{
		{"rotated-out", aliceTok}, // this request is the reuse
		{"rotated-in", newTok.Reveal()},
		{"agent", agentTok},
	} {
		if code := ta.status(http.MethodGet, "/api/v1/households", c.token); code != http.StatusUnauthorized {
			t.Errorf("the %s token after reuse = %d, want 401", c.name, code)
		}
	}
}

func TestAgentCannotCreateAgentOrInvite(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	_, agentTok := ta.newAgent(hh, ta.tokenOf(alice), ScopeRead, ScopeWrite)

	if code, _ := ta.call(http.MethodPost, "/api/v1/agents", agentTok, map[string]any{
		"name": "sub-agent", "household_id": hh, "scopes": []string{ScopeRead},
	}); code != http.StatusForbidden {
		t.Errorf("an agent creates an agent = %d, want 403", code)
	}
	if code, _ := ta.call(http.MethodPost, "/api/v1/households/"+itoa(hh)+"/invites", agentTok,
		map[string]string{"email": "x@example.com", "role": "kid"}); code != http.StatusForbidden {
		t.Errorf("an agent invites = %d, want 403", code)
	}
}

func TestRevokeAgent(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, bob, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	agentID, agentTok := ta.newAgent(hh, aliceTok, ScopeRead)
	tasks := "/api/v1/households/" + itoa(hh) + "/tasks"

	var list struct {
		Items []householdAgent `json:"items"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/households/"+itoa(hh)+"/agents", ta.tokenOf(bob), nil, http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].ID != agentID {
		t.Fatalf("the household's agents = %+v, want the one alice created", list.Items)
	}
	if code := ta.status(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", ta.tokenOf(bob)); code != http.StatusNotFound {
		t.Errorf("bob revokes alice's agent = %d, want 404", code)
	}
	if code := ta.status(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", agentTok); code != http.StatusForbidden {
		t.Errorf("the agent revokes itself through the API = %d, want 403", code)
	}
	ta.mustCall(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", aliceTok, nil, http.StatusOK, nil)
	if code := ta.status(http.MethodGet, tasks, agentTok); code != http.StatusUnauthorized {
		t.Errorf("the revoked agent's token = %d, want 401", code)
	}
}
