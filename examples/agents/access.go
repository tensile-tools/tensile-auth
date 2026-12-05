package main

// access.go holds the app's own access rules: household roles for people,
// and one household for each agent. A refusal here lands in the library's
// audit log next to the library's own refusals.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"

	auth "tensile.tools/auth"
)

// member checks that the caller is a person in householdID, with one of
// the allowed roles, or any role when allow is empty. Agents are refused:
// the handlers that admit agents check agentInHousehold first. On a
// refusal, member writes the response and returns false.
func (a *App) member(w http.ResponseWriter, r *http.Request, householdID int64, allow ...Role) (Role, bool) {
	if isAgent(r) {
		a.recordDenied(r, auth.ReasonNotAgentOwner)
		apiError(w, http.StatusForbidden, "agents may not do this")
		return "", false
	}
	role, err := a.roleOf(r.Context(), householdID, currentUser(r).ID)
	switch {
	case err != nil:
		a.serverError(w, r, err)
		return "", false
	case role == "":
		a.recordDenied(r, auth.ReasonScopeMissing)
		apiError(w, http.StatusForbidden, "you aren't a member of this household")
		return "", false
	case len(allow) > 0 && !slices.Contains(allow, role):
		a.recordDenied(r, auth.ReasonScopeMissing)
		apiError(w, http.StatusForbidden, "the "+string(role)+" role may not do this")
		return role, false
	}
	return role, true
}

// roleOf returns the person's role in a household, or "" for a person who
// isn't a member.
func (a *App) roleOf(ctx context.Context, householdID, personID int64) (Role, error) {
	var role Role
	err := a.db.QueryRowContext(ctx, `SELECT role FROM memberships WHERE household_id = ? AND person_id = ?`,
		householdID, personID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// agentHousehold returns the household the calling agent works in.
func (a *App) agentHousehold(ctx context.Context, agent auth.AgentID) (int64, error) {
	var hh int64
	err := a.db.QueryRowContext(ctx, `SELECT household_id FROM agent_households WHERE agent_id = ?`,
		string(agent)).Scan(&hh)
	return hh, err
}

// agentInHousehold checks that the calling agent works in householdID.
// On a refusal, it writes the response and returns false.
func (a *App) agentInHousehold(w http.ResponseWriter, r *http.Request, householdID int64) bool {
	hh, err := a.agentHousehold(r.Context(), principalFrom(r).Agent)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		a.recordDenied(r, auth.ReasonNotAgentOwner)
		apiError(w, http.StatusForbidden, "this agent isn't registered for any household")
		return false
	case err != nil:
		a.serverError(w, r, err)
		return false
	case hh != householdID:
		a.recordDenied(r, auth.ReasonNotAgentOwner)
		apiError(w, http.StatusForbidden, "this agent works in a different household")
		return false
	}
	return true
}

// recordDenied writes an access_denied event for a refusal the app made,
// so the audit log shows app refusals next to the library's.
func (a *App) recordDenied(r *http.Request, reason auth.Reason) {
	action := r.Pattern
	if action == "" {
		action = r.Method + " " + r.URL.Path
	}
	a.svc.RecordAccessDenied(r.Context(), principalFrom(r), action, reason)
}

// activityEntry is one entry of a household's feed, and who did it.
type activityEntry struct {
	household int64
	// person is the person who did it, or the person the agent acts for.
	person *int64
	// agent is the agent that did it, or empty when the person did.
	agent auth.AgentID
	// approvedBy is the person who approved the agent's action, for an
	// action that needs approval.
	approvedBy     *int64
	action, detail string
}

// logActivity adds an entry to a household's activity feed, done by the
// request's caller: the person, or the agent acting for them.
func (a *App) logActivity(r *http.Request, householdID int64, personID *int64, action, detail string) {
	a.recordActivity(r.Context(), activityEntry{
		household: householdID, person: personID, agent: principalFrom(r).Agent, action: action, detail: detail,
	})
}

// recordActivity adds e to its household's feed. It stores the agent's
// name as it is now, so the entry reads the same after the agent is
// revoked. The feed is informational, so a failure is logged and doesn't
// fail the request.
func (a *App) recordActivity(ctx context.Context, e activityEntry) {
	var agent sql.NullString
	if e.agent != "" {
		agent = sql.NullString{String: string(e.agent), Valid: true}
	}
	if _, err := a.db.ExecContext(ctx,
		`INSERT INTO activity (household_id, person_id, agent_id, agent_name, approved_by, action, detail)
		VALUES (?, ?, ?, (SELECT name FROM agent_households WHERE agent_id = ?), ?, ?, ?)`,
		e.household, nullInt64(e.person), agent, agent, nullInt64(e.approvedBy), e.action, e.detail); err != nil {
		a.log.WarnContext(ctx, "recording activity failed", slogError(err))
	}
}
