package main

// handlers_money.go: expenses, balances, and the ledger export.

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
)

func (a *App) listExpenses(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id); !ok {
		return
	}
	cursor, limit := parseCursor(r)
	items, err := queryList(r.Context(), a.db, func(rows *sql.Rows, e *Expense) error {
		e.HouseholdID = id
		return rows.Scan(&e.ID, &e.TaskID, &e.PaidBy, &e.PaidByName, &e.AmountCents, &e.SplitWith, &e.CreatedAt)
	}, `SELECT e.id, e.task_id, e.paid_by, p.name, e.amount_cents, e.split_with, e.created_at
		FROM expenses e JOIN persons p ON p.id = e.paid_by
		WHERE e.household_id = ? AND e.id > ? ORDER BY e.id LIMIT ?`, id, cursor, limit+1)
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

func (a *App) createExpense(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	role, ok := a.member(w, r, id, RoleOwner, RoleAdult)
	if !ok {
		return
	}
	if !role.CanManageMoney() {
		apiError(w, http.StatusForbidden, "kids may not record expenses")
		return
	}
	var in struct {
		AmountCents int64   `json:"amount_cents"`
		PaidBy      *int64  `json:"paid_by"`
		TaskID      *int64  `json:"task_id"`
		SplitWith   []int64 `json:"split_with"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || in.AmountCents <= 0 {
		apiError(w, http.StatusBadRequest, "amount_cents must be positive")
		return
	}
	person := currentUser(r)
	paidBy := person.ID
	if in.PaidBy != nil {
		paidBy = *in.PaidBy
	}
	split := "all"
	if len(in.SplitWith) > 0 {
		b, err := json.Marshal(in.SplitWith)
		if err != nil {
			a.serverError(w, r, err)
			return
		}
		split = string(b)
	}
	res, err := a.db.ExecContext(r.Context(), `INSERT INTO expenses (household_id, task_id, paid_by, amount_cents, split_with)
		VALUES (?, ?, ?, ?, ?)`, id, nullInt64(in.TaskID), paidBy, in.AmountCents, split)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	expID, err := res.LastInsertId()
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, id, &person.ID, "expense.recorded", fmt.Sprintf("%d cents", in.AmountCents))
	writeJSON(w, http.StatusCreated, map[string]any{"id": expID, "amount_cents": in.AmountCents, "split_with": split})
}

// computeBalances splits each expense evenly among the people it's split
// with, and returns what each member is owed (positive) or owes
// (negative).
func (a *App) computeBalances(ctx context.Context, householdID int64) ([]Balance, error) {
	out, err := queryList(ctx, a.db, func(rows *sql.Rows, b *Balance) error {
		return rows.Scan(&b.PersonID, &b.PersonName)
	}, `SELECT p.id, p.name FROM memberships m JOIN persons p ON p.id = m.person_id
		WHERE m.household_id = ? ORDER BY p.id`, householdID)
	if err != nil {
		return nil, err
	}
	type expense struct {
		paidBy, amount int64
		split          string
	}
	expenses, err := queryList(ctx, a.db, func(rows *sql.Rows, e *expense) error {
		return rows.Scan(&e.paidBy, &e.amount, &e.split)
	}, `SELECT paid_by, amount_cents, split_with FROM expenses WHERE household_id = ?`, householdID)
	if err != nil {
		return nil, err
	}
	everyone := make([]int64, len(out))
	for i, b := range out {
		everyone[i] = b.PersonID
	}
	owed := map[int64]int64{}
	for _, e := range expenses {
		ids := everyone
		if e.split != "all" {
			var some []int64
			if err := json.Unmarshal([]byte(e.split), &some); err != nil {
				return nil, fmt.Errorf("expense split %q: %w", e.split, err)
			}
			ids = some
		}
		if len(ids) == 0 {
			continue
		}
		share := e.amount / int64(len(ids))
		owed[e.paidBy] += e.amount
		for _, id := range ids {
			owed[id] -= share
		}
	}
	for i := range out {
		out[i].BalanceCents = owed[out[i].PersonID]
	}
	return out, nil
}

func (a *App) listBalances(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id); !ok {
		return
	}
	out, err := a.computeBalances(r.Context(), id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// exportLedger writes the household's expenses as CSV. It's a risky
// action: the route's need asks for a fresh proof.
func (a *App) exportLedger(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	role, ok := a.member(w, r, id, RoleOwner)
	if !ok {
		return
	}
	if !role.CanManageMoney() {
		apiError(w, http.StatusForbidden, "only an owner may export the ledger")
		return
	}
	rows, err := queryList(r.Context(), a.db, func(rows *sql.Rows, rec *[]string) error {
		var expID, amount int64
		var date, name, split string
		if err := rows.Scan(&expID, &date, &name, &amount, &split); err != nil {
			return err
		}
		*rec = []string{strconv.FormatInt(expID, 10), date, name, strconv.FormatInt(amount, 10), split}
		return nil
	}, `SELECT e.id, e.created_at, p.name, e.amount_cents, e.split_with
		FROM expenses e JOIN persons p ON p.id = e.paid_by WHERE e.household_id = ? ORDER BY e.id`, id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	caller := currentUser(r)
	a.logActivity(r, id, &caller.ID, "ledger.exported", "")
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=household-%d-ledger.csv", id))
	cw := csv.NewWriter(w)
	if err := cw.WriteAll(append([][]string{{"id", "date", "paid_by", "amount_cents", "split"}}, rows...)); err != nil {
		a.log.WarnContext(r.Context(), "writing the ledger failed", slogError(err))
	}
}
