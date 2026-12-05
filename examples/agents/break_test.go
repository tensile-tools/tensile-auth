package main

// break_test.go attacks the app: reading across households, an agent
// escalating its access, and a removed member, negative amounts, and
// misused invites. Each attempt logs that the defense held.

import (
	"net/http"
	"slices"
	"testing"

	auth "tensile.tools/auth"
)

// held fails the test unless got is one of want.
func held(t *testing.T, attack string, got int, want ...int) {
	t.Helper()
	if !slices.Contains(want, got) {
		t.Errorf("breach: %s = %d, want one of %v", attack, got, want)
		return
	}
	t.Logf("held: %s = %d", attack, got)
}

func TestBreakCrossHousehold(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh1, alice, bob, kid := ta.seedHousehold()
	aliceTok, bobTok, kidTok := ta.tokenOf(alice), ta.tokenOf(bob), ta.tokenOf(kid)

	// Alice's second household, which bob has never seen, holds a receipt.
	hh2 := ta.newHousehold(aliceTok, "Private home")
	ta.mustCall(http.MethodPost, "/api/v1/households/"+itoa(hh1)+"/expenses", aliceTok, map[string]int{"amount_cents": 2500}, http.StatusCreated, nil)
	taskID := ta.newDoneTask(hh1, aliceTok, "Receipt task")
	private := ta.newDoneTask(hh2.ID, aliceTok, "Private receipt")
	code, data := ta.upload(aliceTok, private, "receipt.png", pngHeader)
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %s", code, data)
	}
	var list struct {
		Items []Attachment `json:"items"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/tasks/"+itoa(private)+"/attachments", aliceTok, nil, http.StatusOK, &list)
	att := list.Items[0].ID
	other := "/api/v1/households/" + itoa(hh2.ID)

	held(t, "bob reads another household", ta.status(http.MethodGet, other, bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "bob lists another household's tasks", ta.status(http.MethodGet, other+"/tasks", bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "bob reads another household's balances", ta.status(http.MethodGet, other+"/balances", bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "bob exports another household's ledger", ta.status(http.MethodGet, other+"/ledger.csv", bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "bob reads another household's attachment", ta.status(http.MethodGet, "/api/v1/attachments/"+itoa(att), bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "bob removes a member of another household", ta.status(http.MethodDelete, other+"/members/"+itoa(kid.ID), bobTok), http.StatusForbidden, http.StatusNotFound)
	held(t, "a kid completes a finished task", ta.status(http.MethodPost, "/api/v1/tasks/"+itoa(taskID)+"/complete", kidTok), http.StatusForbidden, http.StatusConflict)
	held(t, "a kid exports its own household's ledger", ta.status(http.MethodGet, "/api/v1/households/"+itoa(hh1)+"/ledger.csv", kidTok), http.StatusForbidden)
	held(t, "a kid marks a task paid", ta.status(http.MethodPost, "/api/v1/tasks/"+itoa(taskID)+"/paid", kidTok), http.StatusForbidden)
	held(t, "a made-up token reads a household", ta.status(http.MethodGet, "/api/v1/households/"+itoa(hh1), "not-a-token"), http.StatusUnauthorized)

	// The app's refusals are in the audit log.
	evs, err := ta.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	if len(evs) == 0 {
		t.Error("the audit log has no access_denied events for the refused attacks")
	}
}

func TestBreakAgentEscalation(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	ta.newHousehold(aliceTok, "Second home")
	agentID, agentTok := ta.newAgent(hh, aliceTok, ScopeRead, ScopeWrite)

	held(t, "the agent creates an agent", ta.status(http.MethodPost, "/api/v1/agents", agentTok), http.StatusForbidden)
	held(t, "the agent accepts an invite", ta.status(http.MethodPost, "/api/v1/invites/whatever/accept", agentTok), http.StatusForbidden)
	held(t, "the agent creates a household", ta.status(http.MethodPost, "/api/v1/households", agentTok), http.StatusForbidden)
	held(t, "the agent marks a task paid", ta.status(http.MethodPost, "/api/v1/tasks/"+itoa(ta.newDoneTask(hh, aliceTok, "Pay me"))+"/paid", agentTok), http.StatusForbidden)

	var list struct {
		Items []Household `json:"items"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/households", agentTok, nil, http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].ID != hh {
		t.Errorf("breach: the agent's household list = %+v, want only its own", list.Items)
	}

	// The agent delegates a wider scope to itself.
	if _, _, err := ta.svc.Delegate(t.Context(), ta.principalOf(agentTok), auth.DelegateSpec{
		Agent: auth.AgentID(agentID), Scopes: []string{ScopeAdmin},
	}); err == nil {
		t.Error("breach: the agent delegated errands:admin to itself")
	}

	// A second token for the same agent dies when the person revokes the
	// agent.
	alicePrincipal := ta.principalOf(aliceTok)
	tok2, _, err := ta.svc.Delegate(t.Context(), alicePrincipal, auth.DelegateSpec{
		Agent: auth.AgentID(agentID), Scopes: []string{ScopeRead}, Name: "second",
	})
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	tasks := "/api/v1/households/" + itoa(hh) + "/tasks"
	held(t, "the second token lists its household", ta.status(http.MethodGet, tasks, tok2.Reveal()), http.StatusOK)
	if err := ta.svc.RevokeOwnAgent(t.Context(), alicePrincipal, auth.AgentID(agentID)); err != nil {
		t.Fatalf("RevokeOwnAgent: %v", err)
	}
	held(t, "the second token after the agent is revoked", ta.status(http.MethodGet, tasks, tok2.Reveal()), http.StatusUnauthorized)
}

func TestBreakAfterRemovalAndMoney(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, bob, _ := ta.seedHousehold()
	aliceTok, bobTok := ta.tokenOf(alice), ta.tokenOf(bob)
	house := "/api/v1/households/" + itoa(hh)

	// Bob creates a task, then is removed; his token stops reaching the
	// household.
	taskID := ta.newTask(hh, bobTok, "Bob's chore")
	ta.mustCall(http.MethodDelete, house+"/members/"+itoa(bob.ID), aliceTok, nil, http.StatusOK, nil)
	held(t, "bob lists tasks after removal", ta.status(http.MethodGet, house+"/tasks", bobTok), http.StatusForbidden)
	held(t, "bob completes a task after removal", ta.status(http.MethodPost, "/api/v1/tasks/"+itoa(taskID)+"/complete", bobTok), http.StatusForbidden)

	code, _ := ta.call(http.MethodPost, house+"/tasks", aliceTok, map[string]any{"title": "Refund", "amount_cents": -5000})
	held(t, "a task with a negative amount", code, http.StatusBadRequest)
	code, _ = ta.call(http.MethodPost, house+"/expenses", aliceTok, map[string]int{"amount_cents": -1})
	held(t, "a negative expense", code, http.StatusBadRequest)

	var inv struct {
		Token string `json:"token"`
	}
	ta.mustCall(http.MethodPost, house+"/invites", aliceTok, map[string]string{"email": "carol@example.com", "role": "owner"}, http.StatusCreated, &inv)
	link := "/api/v1/invites/" + inv.Token + "/accept"
	_, eveID := ta.seedPerson("eve@example.com", "Eve")
	_, carolID := ta.seedPerson("carol@example.com", "Carol")
	carolTok := ta.token(carolID)
	held(t, "eve accepts carol's invite", ta.status(http.MethodPost, link, ta.token(eveID)), http.StatusForbidden)
	held(t, "carol accepts her invite", ta.status(http.MethodPost, link, carolTok), http.StatusOK)
	held(t, "carol accepts it again", ta.status(http.MethodPost, link, carolTok), http.StatusConflict)

	// Many wrong passwords hit the limiter.
	var last int
	for range 12 {
		last, _ = ta.call(http.MethodPost, "/auth/password/sign-in", "", map[string]string{
			"email": "nobody@example.com", "password": "wrong password entirely",
		})
	}
	held(t, "12 wrong passwords in a row", last, http.StatusUnauthorized, http.StatusTooManyRequests)
}
