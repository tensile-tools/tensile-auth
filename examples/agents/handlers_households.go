package main

// handlers_households.go: households, members, and invites.

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func scanHousehold(rows *sql.Rows, h *Household) error { return rows.Scan(&h.ID, &h.Name) }

func (a *App) listHouseholds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if isAgent(r) {
		// An agent sees only the household it works in, never its human's
		// other households.
		hh, err := a.agentHousehold(ctx, principalFrom(r).Agent)
		if err != nil {
			apiError(w, http.StatusForbidden, "this agent isn't registered for any household")
			return
		}
		items, err := queryList(ctx, a.db, scanHousehold, `SELECT id, name FROM households WHERE id = ?`, hh)
		if err != nil {
			a.serverError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return
	}
	items, err := queryList(ctx, a.db, scanHousehold, `SELECT h.id, h.name FROM households h
		JOIN memberships m ON m.household_id = h.id WHERE m.person_id = ? ORDER BY h.id`, currentUser(r).ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *App) createHousehold(w http.ResponseWriter, r *http.Request) {
	if isAgent(r) {
		apiError(w, http.StatusForbidden, "agents may not create households")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		apiError(w, http.StatusBadRequest, "name is required")
		return
	}
	person := currentUser(r)
	id, err := a.insertHousehold(r, in.Name, person.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, id, &person.ID, "household.created", in.Name)
	writeJSON(w, http.StatusCreated, Household{ID: id, Name: in.Name})
}

// insertHousehold creates a household with its creator as the owner.
func (a *App) insertHousehold(r *http.Request, name string, owner int64) (int64, error) {
	ctx := r.Context()
	var id int64
	err := inTx(ctx, a.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO households (name, created_by) VALUES (?, ?)`, name, owner)
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO memberships (household_id, person_id, role) VALUES (?, ?, ?)`,
			id, owner, RoleOwner)
		return err
	})
	return id, err
}

func (a *App) getHousehold(w http.ResponseWriter, r *http.Request) {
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
	var h Household
	err := a.db.QueryRowContext(r.Context(), `SELECT id, name FROM households WHERE id = ?`, id).Scan(&h.ID, &h.Name)
	if err != nil {
		apiError(w, http.StatusNotFound, "household not found")
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (a *App) deleteHousehold(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	role, ok := a.member(w, r, id, RoleOwner)
	if !ok {
		return
	}
	if !role.CanDeleteHousehold() {
		apiError(w, http.StatusForbidden, "only an owner may delete the household")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM households WHERE id = ?`, id); err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (a *App) listMembers(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id); !ok {
		return
	}
	items, err := a.members(r, id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// members lists a household's members with their roles.
func (a *App) members(r *http.Request, householdID int64) ([]Membership, error) {
	return queryList(r.Context(), a.db, func(rows *sql.Rows, m *Membership) error {
		m.HouseholdID = householdID
		return rows.Scan(&m.PersonID, &m.Role, &m.PersonName, &m.PersonEmail)
	}, `SELECT m.person_id, m.role, p.name, COALESCE(p.email, '') FROM memberships m
		JOIN persons p ON p.id = m.person_id WHERE m.household_id = ? ORDER BY m.person_id`, householdID)
}

func validRole(role Role) bool {
	return role == RoleOwner || role == RoleAdult || role == RoleKid
}

func (a *App) changeMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	personID, okP := pathID(r, "personID")
	if !ok || !okP {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id, RoleOwner); !ok {
		return
	}
	var in struct {
		Role Role `json:"role"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || !validRole(in.Role) {
		apiError(w, http.StatusBadRequest, "role must be owner, adult, or kid")
		return
	}
	res, err := a.db.ExecContext(r.Context(), `UPDATE memberships SET role = ? WHERE household_id = ? AND person_id = ?`,
		in.Role, id, personID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		apiError(w, http.StatusNotFound, "member not found")
		return
	}
	a.logActivity(r, id, &personID, "member.role_changed", string(in.Role))
	writeJSON(w, http.StatusOK, Membership{HouseholdID: id, PersonID: personID, Role: in.Role})
}

func (a *App) removeMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	personID, okP := pathID(r, "personID")
	if !ok || !okP {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	role, ok := a.member(w, r, id, RoleOwner)
	if !ok {
		return
	}
	if !role.CanManageMembers() {
		apiError(w, http.StatusForbidden, "only an owner may remove members")
		return
	}
	if personID == currentUser(r).ID {
		apiError(w, http.StatusBadRequest, "you can't remove yourself")
		return
	}
	res, err := a.db.ExecContext(r.Context(), `DELETE FROM memberships WHERE household_id = ? AND person_id = ?`, id, personID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		apiError(w, http.StatusNotFound, "member not found")
		return
	}
	a.logActivity(r, id, &personID, "member.removed", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// inviteTTL is how long an invite link works.
const inviteTTL = 7 * 24 * time.Hour

func (a *App) createInvite(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id, RoleOwner); !ok {
		return
	}
	var in struct {
		Email string `json:"email"`
		Role  Role   `json:"role"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || in.Email == "" {
		apiError(w, http.StatusBadRequest, "email is required")
		return
	}
	if in.Role == "" {
		in.Role = RoleAdult
	}
	if !validRole(in.Role) {
		apiError(w, http.StatusBadRequest, "role must be owner, adult, or kid")
		return
	}
	caller := currentUser(r)
	token := rand.Text()
	expires := time.Now().Add(inviteTTL).UTC().Format(time.RFC3339)
	res, err := a.db.ExecContext(r.Context(), `INSERT INTO invites (household_id, email, role, token, expires_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`, id, strings.ToLower(in.Email), in.Role, token, expires, caller.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	inviteID, err := res.LastInsertId()
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, id, &caller.ID, "invite.created", in.Email)
	a.mail.Send(in.Email, "Join my household on Errands",
		fmt.Sprintf("You're invited to household %d as %s. The link works once, for 7 days:\n/api/v1/invites/%s/accept\n",
			id, in.Role, token))
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": inviteID, "household_id": id, "email": in.Email, "role": in.Role,
		"token": token, "expires_at": expires,
	})
}

// invite is one row of the invites table.
type invite struct {
	id, household int64
	email, role   string
	expires       string
	usedAt        sql.NullString
}

func (a *App) loadInvite(r *http.Request) (invite, error) {
	var inv invite
	err := a.db.QueryRowContext(r.Context(), `SELECT id, household_id, email, role, expires_at, used_at
		FROM invites WHERE token = ?`, r.PathValue("token")).
		Scan(&inv.id, &inv.household, &inv.email, &inv.role, &inv.expires, &inv.usedAt)
	return inv, err
}

// acceptInvite accepts a single-use, unexpired invite for the person it
// was sent to.
func (a *App) acceptInvite(w http.ResponseWriter, r *http.Request) {
	if isAgent(r) {
		apiError(w, http.StatusForbidden, "agents may not accept invites")
		return
	}
	inv, err := a.loadInvite(r)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		apiError(w, http.StatusNotFound, "unknown invite link")
		return
	case err != nil:
		a.serverError(w, r, err)
		return
	case inv.usedAt.Valid:
		apiError(w, http.StatusConflict, "this invite link was already used")
		return
	}
	if exp, perr := time.Parse(time.RFC3339, inv.expires); perr != nil || time.Now().After(exp) {
		apiError(w, http.StatusGone, "this invite link has expired")
		return
	}
	person := currentUser(r)
	if person.Email != inv.email {
		apiError(w, http.StatusForbidden, "this invite was sent to another email address")
		return
	}
	// Marking the invite used first makes the link single-use even when
	// two requests race.
	res, err := a.db.ExecContext(r.Context(), `UPDATE invites SET used_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')
		WHERE id = ? AND used_at IS NULL`, inv.id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		apiError(w, http.StatusConflict, "this invite link was already used")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `INSERT OR IGNORE INTO memberships (household_id, person_id, role)
		VALUES (?, ?, ?)`, inv.household, person.ID, inv.role); err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, inv.household, &person.ID, "invite.accepted", person.Email)
	writeJSON(w, http.StatusOK, Membership{HouseholdID: inv.household, PersonID: person.ID, Role: Role(inv.role)})
}

// inviteInfo shows what an invite link is for without accepting it.
func (a *App) inviteInfo(w http.ResponseWriter, r *http.Request) {
	inv, err := a.loadInvite(r)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		apiError(w, http.StatusNotFound, "unknown invite link")
		return
	case err != nil:
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"household_id": inv.household, "email": inv.email, "role": inv.role,
		"expires_at": inv.expires, "used": inv.usedAt.Valid,
	})
}
