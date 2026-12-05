package main

// handlers_approval.go: the person's side of an agent's approval request.
// The agent asks by calling the approvable route; these routes show the
// person the request and let them approve it with one passkey tap whose
// signature covers the action's digest.

import (
	"io"
	"net/http"
)

// maxApprovalBody bounds the passkey assertion a browser sends.
const maxApprovalBody = 64 << 10

// onlyPeople refuses agents. On a refusal, it writes the response and
// returns false.
func onlyPeople(w http.ResponseWriter, r *http.Request, what string) bool {
	if isAgent(r) {
		apiError(w, http.StatusForbidden, "only a signed-in person may "+what)
		return false
	}
	return true
}

// getApproval shows one approval request to the person.
func (a *App) getApproval(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "read approvals") {
		return
	}
	ap, err := a.svc.Approval(r.Context(), principalFrom(r), r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": ap.ID, "state": string(ap.State), "agent": string(ap.Agent),
		"action": ap.Action, "summary": ap.Action.Summary, "expires": ap.ExpiresAt,
	})
}

// beginApproval starts the passkey assertion that approves the action.
func (a *App) beginApproval(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "approve") {
		return
	}
	p := principalFrom(r)
	ap, err := a.svc.Approval(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	opts, err := a.pk.BeginApproval(r.Context(), p, ap)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(opts); err != nil {
		a.log.WarnContext(r.Context(), "writing approval options failed", slogError(err))
	}
}

// finishApproval checks the passkey assertion and records the approval.
// The agent's retry then runs the action once.
func (a *App) finishApproval(w http.ResponseWriter, r *http.Request) {
	if !onlyPeople(w, r, "approve") {
		return
	}
	p := principalFrom(r)
	ap, err := a.svc.Approval(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxApprovalBody))
	if err != nil {
		apiError(w, http.StatusBadRequest, "the body must be a passkey assertion")
		return
	}
	proof, err := a.pk.FinishApproval(r.Context(), p, body)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	if err := a.svc.Approve(r.Context(), p, ap.ID, proof); err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}
