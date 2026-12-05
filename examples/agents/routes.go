package main

// routes.go mounts every app route on the auth mux, each with its rule.
// The rule says who may call the route at all; the handler then checks
// the household role, which only the app knows.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

func (a *App) mountRoutes(mux *authhttp.Mux) {
	read := func(action string) authhttp.Rule { return authhttp.Need(plainNeed(action, ScopeRead)) }
	write := func(action string) authhttp.Rule { return authhttp.Need(plainNeed(action, ScopeWrite)) }
	admin := func(action string) authhttp.Rule { return authhttp.Need(plainNeed(action, ScopeAdmin)) }
	risky := func(action string) authhttp.Rule { return authhttp.Need(riskyNeed(action, ScopeAdmin)) }
	h := a.requirePerson

	// Households and members.
	mux.HandleFunc("GET /api/v1/households", read("household.list"), h(a.listHouseholds))
	mux.HandleFunc("POST /api/v1/households", write("household.create"), h(a.createHousehold))
	mux.HandleFunc("GET /api/v1/households/{id}", read("household.view"), h(a.getHousehold))
	mux.HandleFunc("DELETE /api/v1/households/{id}", risky("household.delete"), h(a.deleteHousehold))
	mux.HandleFunc("GET /api/v1/households/{id}/members", read("member.list"), h(a.listMembers))
	mux.HandleFunc("PATCH /api/v1/households/{id}/members/{personID}", admin("member.role"), h(a.changeMember))
	mux.HandleFunc("DELETE /api/v1/households/{id}/members/{personID}", risky("member.remove"), h(a.removeMember))
	mux.HandleFunc("POST /api/v1/households/{id}/invites", admin("invite.create"), h(a.createInvite))

	// Invites: anyone with the link may read it; accepting needs a
	// signed-in person.
	mux.HandleFunc("GET /api/v1/invites/{token}", authhttp.Public, a.inviteInfo)
	mux.HandleFunc("POST /api/v1/invites/{token}/accept", write("invite.accept"), h(a.acceptInvite))

	// Tasks.
	mux.HandleFunc("GET /api/v1/households/{id}/tasks", read("task.list"), h(a.listTasks))
	mux.HandleFunc("POST /api/v1/households/{id}/tasks", write("task.create"), h(a.createTask))
	mux.HandleFunc("POST /api/v1/tasks/{id}/complete", write("task.complete"), h(a.completeTask))
	// Marking a task paid is a risky action for a person and an
	// approvable one for an agent: the agent asks, and its human approves
	// with one passkey tap. Approvable enforces the need itself, so the
	// route's own rule is Public.
	mux.Handle("POST /api/v1/tasks/{id}/paid", authhttp.Public,
		authhttp.Approvable(riskyNeed("task.paid", ScopePay), a.describePaid)(h(a.markPaid)))
	mux.HandleFunc("POST /api/v1/tasks/{id}/attachments", write("attachment.upload"), h(a.uploadTaskAttachment))
	mux.HandleFunc("GET /api/v1/tasks/{id}/attachments", read("attachment.list"), h(a.listTaskAttachments))

	// Money.
	mux.HandleFunc("GET /api/v1/households/{id}/expenses", read("expense.list"), h(a.listExpenses))
	mux.HandleFunc("POST /api/v1/households/{id}/expenses", write("expense.create"), h(a.createExpense))
	mux.HandleFunc("POST /api/v1/expenses/{id}/attachments", write("attachment.upload"), h(a.uploadExpenseAttachment))
	mux.HandleFunc("GET /api/v1/households/{id}/balances", read("balance.list"), h(a.listBalances))
	mux.HandleFunc("GET /api/v1/households/{id}/ledger.csv", risky("ledger.export"), h(a.exportLedger))

	mux.HandleFunc("GET /api/v1/attachments/{id}", read("attachment.download"), h(a.downloadAttachment))
	mux.HandleFunc("GET /api/v1/households/{id}/activity", read("activity.list"), h(a.listActivity))

	// Agents: a person creates one for a household and sees its token
	// once. Creating one needs a fresh multi-factor proof.
	mux.HandleFunc("POST /api/v1/agents", authhttp.Need(auth.Need{
		Action: "agent.create", Human: true,
		Assurance: auth.AssuranceMulti, Within: 10 * time.Minute,
		Scopes: []string{ScopeWrite},
	}), h(a.createAgent))
	mux.HandleFunc("GET /api/v1/households/{id}/agents", read("agent.list"), h(a.listAgents))
	mux.HandleFunc("POST /api/v1/agents/{id}/revoke", write("agent.revoke"), h(a.revokeAgent))

	// Approvals: the person reads what the agent asked for, then approves.
	mux.HandleFunc("GET /api/v1/approvals/{id}", read("approval.view"), h(a.getApproval))
	mux.HandleFunc("POST /api/v1/approvals/{id}/begin", write("approval.begin"), h(a.beginApproval))
	mux.HandleFunc("POST /api/v1/approvals/{id}/finish", write("approval.finish"), h(a.finishApproval))

	// The person's own audit events.
	mux.HandleFunc("GET /api/v1/audit", read("audit.list"), h(a.listAudit))

	// Personal access tokens for scripts.
	mux.HandleFunc("POST /api/v1/pats", write("pat.create"), h(a.createPAT))
	mux.HandleFunc("GET /api/v1/pats", read("pat.list"), h(a.listSessions))
	mux.HandleFunc("POST /api/v1/pats/{id}/revoke", write("pat.revoke"), h(a.revokeSession))

	// The person's session tree, with revocation.
	mux.HandleFunc("GET /api/v1/sessions", read("session.list"), h(a.listSessions))
	mux.HandleFunc("POST /api/v1/sessions/{id}/revoke", write("session.revoke"), h(a.revokeSession))

	// Webhooks: registering one needs admin; changing its URL is risky.
	mux.HandleFunc("GET /api/v1/households/{id}/webhooks", read("webhook.list"), h(a.listWebhooks))
	mux.HandleFunc("POST /api/v1/households/{id}/webhooks", admin("webhook.register"), h(a.registerWebhook))
	mux.HandleFunc("PATCH /api/v1/webhooks/{id}", risky("webhook.change"), h(a.changeWebhook))
	mux.HandleFunc("DELETE /api/v1/webhooks/{id}", admin("webhook.delete"), h(a.deleteWebhook))
}

type ctxKey int

const (
	personKey ctxKey = iota
	principalKey
)

// requirePerson resolves the principal to the app's Person and refuses
// users without one, so handlers can call currentUser.
func (a *App) requirePerson(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok || p.User == "" {
			apiError(w, http.StatusUnauthorized, "sign in first")
			return
		}
		person, err := a.personByAuthID(r.Context(), p.User)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			apiError(w, http.StatusForbidden, "this account has no Errands profile")
			return
		case err != nil:
			a.serverError(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), personKey, person)
		ctx = context.WithValue(ctx, principalKey, p)
		next(w, r.WithContext(ctx))
	}
}

// personByAuthID finds the app's row for a tensile-auth user.
func (a *App) personByAuthID(ctx context.Context, user auth.UserID) (Person, error) {
	var p Person
	err := a.db.QueryRowContext(ctx, `SELECT id, COALESCE(email, ''), name FROM persons WHERE auth_id = ?`,
		string(user)).Scan(&p.ID, &p.Email, &p.Name)
	return p, err
}

// currentUser returns the person that requirePerson resolved.
func currentUser(r *http.Request) Person {
	if p, ok := r.Context().Value(personKey).(Person); ok {
		return p
	}
	return Person{}
}

// principalFrom returns the request's principal, which requirePerson
// stored next to the person.
func principalFrom(r *http.Request) auth.Principal {
	if p, ok := r.Context().Value(principalKey).(auth.Principal); ok {
		return p
	}
	return auth.Principal{}
}

// isAgent reports whether the caller is an agent session.
func isAgent(r *http.Request) bool { return principalFrom(r).IsAgent() }
