package main

// handlers_agent.go: a person creates an agent for one household, lists a
// household's agents, and revokes one.

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

// agentTokenTTL is how long an agent's token works.
const agentTokenTTL = 8 * time.Hour

// agentScopes are the scopes an agent may hold. errands:pay is one of
// them, because the approvable route stands in only for the human part of
// its need, the fresh proof: the agent must hold the scope itself.
// errands:admin has no approvable route, so agents never get it.
var agentScopes = []string{ScopeRead, ScopeWrite, ScopePay}

// createAgent creates an agent for a household and delegates a token to
// it from the caller's session. The token is in this response only.
func (a *App) createAgent(w http.ResponseWriter, r *http.Request) {
	if isAgent(r) {
		apiError(w, http.StatusForbidden, "agents may not create agents")
		return
	}
	var in struct {
		Name        string   `json:"name"`
		HouseholdID int64    `json:"household_id"`
		Scopes      []string `json:"scopes"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || in.Name == "" || in.HouseholdID == 0 {
		apiError(w, http.StatusBadRequest, "name and household_id are required")
		return
	}
	role, ok := a.member(w, r, in.HouseholdID, RoleOwner, RoleAdult)
	if !ok {
		return
	}
	if !role.CanManageTasks() {
		apiError(w, http.StatusForbidden, "kids may not create agents")
		return
	}
	var scopes []string
	for _, s := range in.Scopes {
		if slices.Contains(agentScopes, s) {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		scopes = []string{ScopeRead, ScopeWrite}
	}

	ctx := r.Context()
	p := principalFrom(r)
	agent, err := a.svc.CreateAgent(ctx, p, auth.AgentSpec{Name: in.Name, Scopes: scopes})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	person := currentUser(r)
	if _, err = a.db.ExecContext(ctx, `INSERT INTO agent_households (agent_id, name, household_id, created_by)
		VALUES (?, ?, ?, ?)`, string(agent.ID), in.Name, in.HouseholdID, person.ID); err != nil {
		a.serverError(w, r, err)
		return
	}
	tok, delegated, err := a.svc.Delegate(ctx, p, auth.DelegateSpec{
		Agent: agent.ID, Name: in.Name, Scopes: scopes, TTL: agentTokenTTL,
	})
	if err != nil {
		// An agent without a token is useless: drop the app's record.
		if _, dbErr := a.db.ExecContext(ctx, `DELETE FROM agent_households WHERE agent_id = ?`, string(agent.ID)); dbErr != nil {
			a.log.WarnContext(ctx, "removing an agent's household failed", slogError(dbErr))
		}
		writeProblem(w, r, err)
		return
	}
	a.logActivity(r, in.HouseholdID, &person.ID, "agent.created",
		fmt.Sprintf("%s (%s, scopes %v)", in.Name, agent.ID, scopes))
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id":     string(agent.ID),
		"name":         in.Name,
		"scopes":       scopes,
		"household_id": in.HouseholdID,
		"session":      string(delegated.Session),
		"token":        tok.Reveal(),
		"note":         "the token is shown only once; store it now",
	})
}

// householdAgent is one row of agent_households.
type householdAgent struct {
	ID        string `json:"agent_id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func (a *App) householdAgents(r *http.Request, householdID int64) ([]householdAgent, error) {
	return queryList(r.Context(), a.db, func(rows *sql.Rows, ag *householdAgent) error {
		return rows.Scan(&ag.ID, &ag.Name, &ag.CreatedAt)
	}, `SELECT agent_id, name, created_at FROM agent_households WHERE household_id = ? ORDER BY created_at`, householdID)
}

func (a *App) listAgents(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id); !ok {
		return
	}
	items, err := a.householdAgents(r, id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// revokeAgent disables one of the caller's agents. The library revokes
// every session of the agent at once, so its next request gets 401.
func (a *App) revokeAgent(w http.ResponseWriter, r *http.Request) {
	if isAgent(r) {
		apiError(w, http.StatusForbidden, "agents may not revoke agents")
		return
	}
	id := auth.AgentID(r.PathValue("id"))
	if err := a.svc.RevokeOwnAgent(r.Context(), principalFrom(r), id); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			apiError(w, http.StatusNotFound, "you have no agent with this ID")
			return
		}
		writeProblem(w, r, err)
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM agent_households WHERE agent_id = ?`, string(id)); err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}
