package main

// handlers_tasks.go: tasks, completing them, and marking them paid.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

const (
	pageSize    = 20
	maxPageSize = 100
	dateLayout  = "2006-01-02"
)

// taskColumns are the columns scanTask reads, in its order.
const taskColumns = `t.id, t.household_id, t.title, t.notes, t.assignee_id, COALESCE(p.name, ''), t.due_date,
	t.status, t.overdue, t.amount_cents, t.recurrence, t.recurrence_kind, t.completed_at, t.created_at`

// rowScanner is a *sql.Row or a *sql.Rows.
type rowScanner interface{ Scan(dest ...any) error }

func scanTask(rows rowScanner, t *Task) error {
	return rows.Scan(&t.ID, &t.HouseholdID, &t.Title, &t.Notes, &t.AssigneeID, &t.AssigneeName, &t.DueDate,
		&t.Status, &t.Overdue, &t.AmountCents, &t.Recurrence, &t.RecurrenceKind, &t.CompletedAt, &t.CreatedAt)
}

func scanTaskRows(rows *sql.Rows, t *Task) error { return scanTask(rows, t) }

// loadTask reads one task. It returns sql.ErrNoRows for a task that
// doesn't exist.
func (a *App) loadTask(r *http.Request, id int64) (Task, error) {
	return a.loadTaskCtx(r.Context(), id)
}

func (a *App) loadTaskCtx(ctx context.Context, id int64) (Task, error) {
	var t Task
	err := scanTask(a.db.QueryRowContext(ctx, `SELECT `+taskColumns+`
		FROM tasks t LEFT JOIN persons p ON p.id = t.assignee_id WHERE t.id = ?`, id), &t)
	return t, err
}

// taskFromPath loads the task the path names. When it can't, it writes
// the response and returns false.
func (a *App) taskFromPath(w http.ResponseWriter, r *http.Request) (Task, bool) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return Task{}, false
	}
	t, err := a.loadTask(r, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		apiError(w, http.StatusNotFound, "task not found")
		return t, false
	case err != nil:
		a.serverError(w, r, err)
		return t, false
	}
	return t, true
}

func (a *App) listTasks(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if isAgent(r) {
		ok = a.agentInHousehold(w, r, id)
	} else {
		_, ok = a.member(w, r, id)
	}
	if !ok {
		return
	}
	cursor, limit := parseCursor(r)
	items, err := queryList(r.Context(), a.db, scanTaskRows, `SELECT `+taskColumns+`
		FROM tasks t LEFT JOIN persons p ON p.id = t.assignee_id
		WHERE t.household_id = ? AND t.id > ? ORDER BY t.id LIMIT ?`, id, cursor, limit+1)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = strconv.FormatInt(items[limit-1].ID, 10)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

// parseCursor reads the cursor and limit query parameters of a list.
func parseCursor(r *http.Request) (cursor int64, limit int) {
	limit = pageSize
	cursor, err := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
	if err != nil {
		cursor = 0
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= maxPageSize {
		limit = n
	}
	return cursor, limit
}

// taskInput is the body of a task creation.
type taskInput struct {
	Title       string  `json:"title"`
	Notes       string  `json:"notes"`
	AssigneeID  *int64  `json:"assignee_id"`
	DueDate     *string `json:"due_date"`
	AmountCents *int64  `json:"amount_cents"`
	Recurrence  string  `json:"recurrence"`
}

// check validates the input and returns the parsed recurrence.
func (in *taskInput) check() (kind string, day int, err error) {
	if strings.TrimSpace(in.Title) == "" {
		return "", 0, errors.New("title is required")
	}
	if in.AmountCents != nil && *in.AmountCents <= 0 {
		return "", 0, errors.New("amount_cents must be positive")
	}
	if in.DueDate != nil {
		if _, err := time.Parse(dateLayout, *in.DueDate); err != nil {
			return "", 0, errors.New("due_date must be a date such as 2026-12-01")
		}
	}
	if in.Recurrence == "" {
		return "", 0, nil
	}
	return parseRecurrence(in.Recurrence)
}

func (a *App) createTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	role, ok := a.member(w, r, id, RoleOwner, RoleAdult)
	if !ok {
		return
	}
	if !role.CanManageTasks() {
		apiError(w, http.StatusForbidden, "kids may not create tasks")
		return
	}
	var in taskInput
	if err := decodeJSON(r.Body, &in); err != nil {
		apiError(w, http.StatusBadRequest, "the body must be a JSON task with a title")
		return
	}
	kind, day, err := in.check()
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	person := currentUser(r)
	res, err := a.db.ExecContext(r.Context(), `INSERT INTO tasks (household_id, title, notes, assignee_id, due_date,
		amount_cents, recurrence, recurrence_kind, recurrence_day, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.Title, in.Notes, nullInt64(in.AssigneeID), nullString(in.DueDate),
		nullInt64(in.AmountCents), in.Recurrence, kind, day, person.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	taskID, err := res.LastInsertId()
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, id, &person.ID, "task.created", in.Title)
	a.writeTask(w, r, http.StatusCreated, taskID)
}

// writeTask writes the task as it is stored.
func (a *App) writeTask(w http.ResponseWriter, r *http.Request, status int, id int64) {
	t, err := a.loadTask(r, id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, status, t)
}

// canComplete reports who may complete a task: an owner or an adult, or
// a kid the task is assigned to.
func canComplete(role Role, assignedTo bool) bool {
	if role.CanManageTasks() {
		return true
	}
	return role.CanCompleteTask() && assignedTo
}

// completeTask marks a task done. People complete tasks by role; an agent
// completes tasks in its own household.
func (a *App) completeTask(w http.ResponseWriter, r *http.Request) {
	t, ok := a.taskFromPath(w, r)
	if !ok {
		return
	}
	person := currentUser(r)
	if isAgent(r) {
		ok = a.agentInHousehold(w, r, t.HouseholdID)
	} else {
		var role Role
		if role, ok = a.member(w, r, t.HouseholdID); ok && !canComplete(role, t.AssigneeID != nil && *t.AssigneeID == person.ID) {
			apiError(w, http.StatusForbidden, "you may not complete this task")
			ok = false
		}
	}
	if !ok {
		return
	}
	res, err := a.db.ExecContext(r.Context(), `UPDATE tasks SET status = 'done', completed_at = ?
		WHERE id = ? AND status = 'open'`, time.Now().UTC().Format(time.RFC3339), t.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		apiError(w, http.StatusConflict, "the task is already "+t.Status)
		return
	}
	a.logActivity(r, t.HouseholdID, &person.ID, "task.completed", t.Title)
	a.hooks.Send(r.Context(), t.HouseholdID, "task.completed", map[string]any{
		"task_id": t.ID, "title": t.Title, "completed_by": person.ID,
	})
	a.writeTask(w, r, http.StatusOK, t.ID)
}

// markPaid settles a task's amount into the ledger. For a person it's a
// risky action that needs a fresh proof. For an agent, it runs only after
// the agent's human approved this exact action: authhttp.Approvable
// checked that before this handler runs.
func (a *App) markPaid(w http.ResponseWriter, r *http.Request) {
	t, ok := a.taskFromPath(w, r)
	if !ok {
		return
	}
	if isAgent(r) {
		ok = a.agentInHousehold(w, r, t.HouseholdID)
	} else {
		var role Role
		if role, ok = a.member(w, r, t.HouseholdID, RoleOwner, RoleAdult); ok && !role.CanManageMoney() {
			apiError(w, http.StatusForbidden, "kids may not mark tasks paid")
			ok = false
		}
	}
	if !ok {
		return
	}
	if status, msg := payable(&t); status != 0 {
		apiError(w, status, msg)
		return
	}
	person := currentUser(r)
	if err := a.settle(r.Context(), &t, person.ID); err != nil {
		if errors.Is(err, errNotPayable) {
			apiError(w, http.StatusConflict, "the task is already paid")
			return
		}
		a.serverError(w, r, err)
		return
	}
	entry := activityEntry{
		household: t.HouseholdID, person: &person.ID, agent: principalFrom(r).Agent,
		action: "task.paid", detail: fmt.Sprintf("%s (%d cents)", t.Title, *t.AmountCents),
	}
	if isAgent(r) {
		// Approvable runs this handler for an agent only after the agent's
		// person approved this exact action with a passkey.
		entry.approvedBy = &person.ID
	}
	a.recordActivity(r.Context(), entry)
	a.hooks.Send(r.Context(), t.HouseholdID, "task.paid", map[string]any{
		"task_id": t.ID, "title": t.Title, "amount_cents": *t.AmountCents, "paid_by": person.ID,
	})
	a.writeTask(w, r, http.StatusOK, t.ID)
}

// errNotPayable means the task stopped being done before settle ran.
var errNotPayable = errors.New("the task is no longer done")

// payable returns why t can't be paid, as a status and a message, or 0.
func payable(t *Task) (status int, msg string) {
	switch {
	case t.AmountCents == nil:
		return http.StatusBadRequest, "the task has no amount to settle"
	case t.Status == "paid":
		return http.StatusConflict, "the task is already paid"
	case t.Status == "open":
		return http.StatusConflict, "the task must be done before it can be paid"
	}
	return 0, ""
}

// settle marks the task paid and records its expense, in one transaction.
func (a *App) settle(ctx context.Context, t *Task, paidBy int64) error {
	return inTx(ctx, a.db, func(tx *sql.Tx) error {
		// Only a done task turns paid, so two payments can't both win.
		res, err := tx.ExecContext(ctx, `UPDATE tasks SET status = 'paid', completed_at = ? WHERE id = ? AND status = 'done'`,
			time.Now().UTC().Format(time.RFC3339), t.ID)
		if err != nil {
			return err
		}
		if n, nerr := res.RowsAffected(); nerr != nil || n != 1 {
			return errors.Join(nerr, errNotPayable)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO expenses (household_id, task_id, paid_by, amount_cents, split_with)
			VALUES (?, ?, ?, ?, 'all')`, t.HouseholdID, t.ID, paidBy, *t.AmountCents)
		return err
	})
}

// describePaid builds the approval's action from the request alone, so
// the agent's retry produces the same digest.
func (a *App) describePaid(r *http.Request) auth.Action {
	return a.paidAction(r.Context(), r.PathValue("id"))
}

// paidAction is the action of marking task taskID paid. The summary is
// what the person reads on the approval page; the params amount,
// currency, payee, and for make <tensile-approval> show it as a payment,
// with the amount large. Every field is part of the digest, so a task
// whose amount or title changes after the person approved needs a new
// approval.
func (a *App) paidAction(ctx context.Context, taskID string) auth.Action {
	title := taskID
	params := map[string]string{}
	var (
		stored, household string
		cents             sql.NullInt64
		assignee          sql.NullString
	)
	err := a.db.QueryRowContext(ctx, `SELECT t.title, t.amount_cents, p.name, h.name FROM tasks t
		JOIN households h ON h.id = t.household_id
		LEFT JOIN persons p ON p.id = t.assignee_id WHERE t.id = ?`, taskID).Scan(&stored, &cents, &assignee, &household)
	if err == nil {
		title = stored
		// "for" ends the sentence "... to Home for “Pay the plumber”.",
		// so the title keeps its capital inside quotes.
		params["for"] = "“" + stored + "”"
		params["payee"] = household
		if assignee.Valid && assignee.String != "" {
			params["payee"] = assignee.String
		}
		if cents.Valid && cents.Int64 >= 0 {
			params["amount"] = fmt.Sprintf("%d.%02d", cents.Int64/100, cents.Int64%100)
			params["currency"] = "USD"
		}
	}
	return auth.Action{
		Kind:     "task.paid",
		Resource: taskID,
		Params:   params,
		Summary:  fmt.Sprintf("Mark the task %q (ID %s) as paid", title, taskID),
	}
}
