package main

// handlers_sessions.go: the person's session tree, personal access tokens,
// and audit log.

import (
	"net/http"
	"time"

	auth "tensile.tools/auth"
)

// auditPage is how many events the audit route returns.
const auditPage = 50

// listSessions returns the person's session tree: each signed-in device,
// with the agents and tokens delegated from it.
func (a *App) listSessions(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "list sessions") {
		return
	}
	tree, err := a.svc.SessionTree(r.Context(), principalFrom(r).User)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

// revokeSession ends one of the person's own sessions, a personal access
// token, for example, and every session delegated from it.
func (a *App) revokeSession(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "revoke sessions") {
		return
	}
	if err := a.svc.RevokeOwn(r.Context(), principalFrom(r), auth.SessionID(r.PathValue("id"))); err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// createPAT issues a personal access token for scripts. The library's own
// need, auth.NeedCreatePAT, applies: a person, recently signed in, and not
// signed in with a recovery code.
func (a *App) createPAT(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "create tokens") {
		return
	}
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || in.Name == "" {
		apiError(w, http.StatusBadRequest, "name is required")
		return
	}
	tok, info, err := a.svc.CreatePAT(r.Context(), principalFrom(r), auth.PATSpec{Name: in.Name, Scopes: in.Scopes})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": string(info.ID), "name": in.Name, "scopes": in.Scopes,
		"token": tok.Reveal(),
		"note":  "the token is shown only once; store it now",
	})
}

// auditEvent is one audit event as the audit route shows it.
type auditEvent struct {
	Seq    int64     `json:"seq"`
	Kind   string    `json:"kind"`
	Action string    `json:"action"`
	User   string    `json:"user"`
	Agent  string    `json:"agent,omitempty"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// listAudit returns the person's latest audit events, newest first, and
// the state of the log's hash chain. A real app shows the chain state to
// its administrators only.
func (a *App) listAudit(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "read the audit log") {
		return
	}
	ctx := r.Context()
	evs, err := a.svc.Events(ctx, auth.EventFilter{User: principalFrom(r).User, Descending: true, Limit: auditPage})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	items := make([]auditEvent, 0, len(evs))
	for i := range evs {
		ev := &evs[i]
		items = append(items, auditEvent{
			Seq: ev.Seq, Kind: string(ev.Kind), Action: ev.Action, User: string(ev.User),
			Agent: string(ev.Agent), Reason: string(ev.Reason), At: ev.At,
		})
	}
	// VerifyAudit checks every sealed event against the hash chain.
	// UnsealedAudit counts the events that svc.Run hasn't sealed yet,
	// which VerifyAudit can't cover.
	chain := map[string]any{"verified": true}
	head, err := a.svc.VerifyAudit(ctx)
	if err != nil {
		chain["verified"] = false
		chain["error"] = err.Error()
	}
	chain["sealed_through"] = head.Pos // the chain position of the last sealed event
	unsealed, oldest, err := a.svc.UnsealedAudit(ctx)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	chain["unsealed"] = unsealed
	if unsealed > 0 {
		chain["oldest_unsealed"] = oldest
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "chain": chain})
}
