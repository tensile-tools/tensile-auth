package main

// pages.go: the server-rendered pages. Their buttons call the JSON API
// with fetch, using the person's cookie session.

import (
	"database/sql"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/oauth"
)

//go:embed templates/*.html
var templates embed.FS

func parsePages() *template.Template {
	return template.Must(template.New("").Funcs(template.FuncMap{
		"money":  money,
		"status": statusLabel,
		"scope":  scopeLabel,
		"stamp":  stamp,
		"role":   func(r any) string { return upperFirst(fmt.Sprint(r)) },
	}).ParseFS(templates, "templates/*.html"))
}

// money renders cents as dollars, with a thousands separator: $148,920.00.
func money(cents any) string {
	var c int64
	switch v := cents.(type) {
	case *int64:
		if v == nil {
			return ""
		}
		c = *v
	case int64:
		c = v
	default:
		return ""
	}
	sign := ""
	if c < 0 {
		sign, c = "−", -c
	}
	whole := strconv.FormatInt(c/100, 10)
	for i := len(whole) - 3; i > 0; i -= 3 {
		whole = whole[:i] + "," + whole[i:]
	}
	return fmt.Sprintf("%s$%s.%02d", sign, whole, c%100)
}

// statusLabel turns a task's status into the word a person reads.
func statusLabel(s string) string {
	switch s {
	case "open":
		return "Open"
	case "done":
		return "Done"
	case "paid":
		return "Paid"
	}
	return upperFirst(s)
}

// scopeLabel says what a scope lets an application do.
func scopeLabel(s string) string {
	switch s {
	case ScopeRead:
		return "See your households and their tasks"
	case ScopeWrite:
		return "Add and complete tasks"
	case ScopePay:
		return "Ask you to mark tasks paid"
	case ScopeAdmin:
		return "Manage your households"
	case "openid":
		return "Know who you are"
	}
	return s
}

// stamp renders a stored RFC 3339 time for a page without scripts; the
// page's script replaces it with the person's local time.
func stamp(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	return t.UTC().Format("2 Jan 2006, 15:04 UTC")
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// activityLine is one entry of a household's feed, as a sentence. Agent
// is true when an agent did it, so the page shows its name in violet.
type activityLine struct {
	Who, What, At string
	Agent         bool
}

// activityLines turns the feed's entries into sentences, without the
// internal IDs and units some details carry. An agent's work names the
// agent, never its person, and an action the person approved says so.
func activityLines(items []Activity, me int64) []activityLine {
	out := make([]activityLine, 0, len(items))
	for i := range items {
		it := &items[i]
		line := activityLine{Who: it.PersonName, What: activityText(it.Action, it.Detail), At: it.CreatedAt}
		switch {
		case it.AgentID != "":
			line.Who, line.Agent = it.AgentName, true
			if line.Who == "" {
				line.Who = "An agent"
			}
		case it.PersonID != nil && *it.PersonID == me:
			line.Who = "You"
		case line.Who == "":
			line.Who = "Errands"
		}
		if it.ApprovedBy != nil {
			by := it.ApprovedByName
			if *it.ApprovedBy == me {
				by = "you"
			} else if by == "" {
				by = "a member"
			}
			line.What = strings.TrimSuffix(line.What, ".") + ", approved by " + by + "."
		}
		out = append(out, line)
	}
	return out
}

// activityFixed holds the sentences of the actions whose detail adds nothing.
var activityFixed = map[string]string{
	"household.created":  "created the household.",
	"invite.accepted":    "joined the household.",
	"member.removed":     "removed a member.",
	"webhook.registered": "added a webhook.",
	"webhook.changed":    "changed a webhook.",
	"ledger.exported":    "downloaded the ledger.",
}

// activityText is what an action did, as the end of a sentence.
func activityText(action, d string) string {
	if fixed, ok := activityFixed[action]; ok {
		return fixed
	}
	switch action {
	case "task.created":
		return "added " + quote(d) + "."
	case "task.completed":
		return "completed " + quote(d) + "."
	case "task.paid":
		title, cents, _ := strings.Cut(strings.TrimSuffix(d, " cents)"), " (")
		if n, err := strconv.ParseInt(cents, 10, 64); err == nil {
			return "marked " + quote(title) + " paid, " + money(n) + "."
		}
		return "marked " + quote(d) + " paid."
	case "agent.created":
		name, _, _ := strings.Cut(d, " (")
		return "gave the agent " + quote(name) + " access."
	case "expense.recorded":
		if n, err := strconv.ParseInt(strings.TrimSuffix(d, " cents"), 10, 64); err == nil {
			return "recorded an expense of " + money(n) + "."
		}
		return "recorded an expense."
	case "invite.created":
		return "invited " + d + "."
	case "member.role_changed":
		return "changed a member’s role to " + strings.ToLower(d) + "."
	case "attachment.uploaded":
		return "attached " + quote(d) + "."
	}
	return strings.ReplaceAll(action, ".", " ") + "."
}

func quote(s string) string { return "“" + s + "”" }

func (a *App) mountPages(mux *authhttp.Mux) {
	page := func(action string) authhttp.Rule { return authhttp.Need(plainNeed(action, ScopeRead)) }
	mux.HandleFunc("GET /signin", authhttp.Public, a.signinPage)
	mux.HandleFunc("GET /signup", authhttp.Public, a.signupPage)
	mux.HandleFunc("GET /{$}", page("ui.home"), a.requirePerson(a.homePage))
	mux.HandleFunc("GET /ui/households/{id}", page("ui.household"), a.requirePerson(a.householdPage))
	mux.HandleFunc("GET /ui/households/{id}/ledger", page("ui.ledger"), a.requirePerson(a.ledgerPage))
	mux.HandleFunc("GET /ui/households/{id}/members", page("ui.members"), a.requirePerson(a.membersPage))
	mux.HandleFunc("GET /approve/{id}", page("ui.approve"), a.requirePerson(a.approvePage))
	mux.HandleFunc("GET /account", page("ui.account"), a.requirePerson(a.accountPage))
	mux.HandleFunc("GET /elements", authhttp.Public, a.elementsPage)
}

// render executes the named template, or logs why it couldn't.
func (a *App) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	a.renderStatus(w, r, http.StatusOK, name, data)
}

// renderStatus is render with a status code other than 200.
func (a *App) renderStatus(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := a.pages.ExecuteTemplate(w, name, data); err != nil {
		a.log.ErrorContext(r.Context(), "rendering a page failed", slogError(err))
	}
}

// signinPage shows the sign-in and sign-up elements. They go back to the
// return_to path after sign-in; the page says why when that path is an
// approval or the device page.
func (a *App) signinPage(w http.ResponseWriter, r *http.Request) {
	var note string
	if back, ok := authhttp.SafeReturnTo(r.URL.Query().Get(authhttp.ReturnToParam)); ok {
		switch path, _, _ := strings.Cut(back, "?"); {
		case strings.HasPrefix(path, "/approve/"):
			note = "Sign in to review this request. You’ll go back to it after you sign in."
		case path == oauth.DefaultDevicePage:
			note = "Sign in first, and you’ll go back to enter the code."
		}
	}
	a.render(w, r, "signin.html", map[string]any{"Note": note})
}

// signupPage shows the sign-up element, which links back to sign-in.
func (a *App) signupPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "signup.html", nil)
}

func (a *App) approvePage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "approve.html", map[string]any{"ID": r.PathValue("id"), "Nav": ""})
}

// accountPage shows the person's account with the library's elements:
// requests from agents, sessions, activity, and two-step setup.
func (a *App) accountPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "account.html", map[string]any{"Nav": "account"})
}

// elementsPage demonstrates the elements' options. It shows only the
// sign-in, sign-up, and step-up elements, which need no session to render.
func (a *App) elementsPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "elements.html", nil)
}

func (a *App) homePage(w http.ResponseWriter, r *http.Request) {
	person := currentUser(r)
	households, err := queryList(r.Context(), a.db, scanHousehold, `SELECT h.id, h.name FROM households h
		JOIN memberships m ON m.household_id = h.id WHERE m.person_id = ? ORDER BY h.id`, person.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.render(w, r, "home.html", map[string]any{"User": person, "Households": households, "Nav": "home"})
}

// pageHousehold checks the caller is a member of the household the path
// names. On a refusal, it writes the response and returns false.
func (a *App) pageHousehold(w http.ResponseWriter, r *http.Request) (Household, bool) {
	var h Household
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return h, false
	}
	if _, ok := a.member(w, r, id); !ok {
		return h, false
	}
	if err := a.db.QueryRowContext(r.Context(), `SELECT id, name FROM households WHERE id = ?`, id).Scan(&h.ID, &h.Name); err != nil {
		a.serverError(w, r, err)
		return h, false
	}
	return h, true
}

func (a *App) householdPage(w http.ResponseWriter, r *http.Request) {
	h, ok := a.pageHousehold(w, r)
	if !ok {
		return
	}
	tasks, err := queryList(r.Context(), a.db, scanTaskRows, `SELECT `+taskColumns+`
		FROM tasks t LEFT JOIN persons p ON p.id = t.assignee_id WHERE t.household_id = ? ORDER BY t.id`, h.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	activity, err := a.activity(r, h.ID, 1<<62, 10)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	agents, err := a.householdAgents(r, h.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.render(w, r, "household.html", map[string]any{
		"Household": h, "Tasks": tasks, "Activity": activityLines(activity, currentUser(r).ID), "Agents": agents, "Nav": "", "Tab": "tasks",
	})
}

func (a *App) ledgerPage(w http.ResponseWriter, r *http.Request) {
	h, ok := a.pageHousehold(w, r)
	if !ok {
		return
	}
	balances, err := a.computeBalances(r.Context(), h.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	expenses, err := queryList(r.Context(), a.db, func(rows *sql.Rows, e *Expense) error {
		return rows.Scan(&e.ID, &e.PaidByName, &e.AmountCents, &e.CreatedAt)
	}, `SELECT e.id, p.name, e.amount_cents, e.created_at FROM expenses e
		JOIN persons p ON p.id = e.paid_by WHERE e.household_id = ? ORDER BY e.id`, h.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.render(w, r, "ledger.html", map[string]any{"Household": h, "Balances": balances, "Expenses": expenses, "Nav": "", "Tab": "ledger"})
}

func (a *App) membersPage(w http.ResponseWriter, r *http.Request) {
	h, ok := a.pageHousehold(w, r)
	if !ok {
		return
	}
	members, err := a.members(r, h.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.render(w, r, "members.html", map[string]any{"Household": h, "Members": members, "Nav": "", "Tab": "members"})
}
