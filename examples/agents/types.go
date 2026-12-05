package main

// types.go holds the app's types, the household roles, and the
// recurrence rules for repeating tasks.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// Person is someone who belongs to households.
type Person struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// Household is a group of people sharing tasks and money.
type Household struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Role is a membership role inside one household.
type Role string

// The household roles.
const (
	RoleOwner Role = "owner"
	RoleAdult Role = "adult"
	RoleKid   Role = "kid"
)

// Membership links a person to a household with a role.
type Membership struct {
	HouseholdID int64  `json:"household_id"`
	PersonID    int64  `json:"person_id"`
	PersonName  string `json:"person_name,omitempty"`
	PersonEmail string `json:"person_email,omitempty"`
	Role        Role   `json:"role"`
}

// CanManageMembers reports whether the role may invite, change roles, and remove members.
func (r Role) CanManageMembers() bool { return r == RoleOwner }

// CanManageMoney reports whether the role may record expenses, mark tasks paid, and export the ledger.
func (r Role) CanManageMoney() bool { return r == RoleOwner || r == RoleAdult }

// CanManageTasks reports whether the role may create, edit, and complete any task.
func (r Role) CanManageTasks() bool { return r == RoleOwner || r == RoleAdult }

// CanCompleteTask reports whether the role may complete a given task it is assigned to.
func (r Role) CanCompleteTask() bool { return r == RoleKid }

// CanDeleteHousehold reports whether the role may delete the household.
func (r Role) CanDeleteHousehold() bool { return r == RoleOwner }

// Task is one chore, bill, or errand.
type Task struct {
	ID             int64   `json:"id"`
	HouseholdID    int64   `json:"household_id"`
	Title          string  `json:"title"`
	Notes          string  `json:"notes"`
	AssigneeID     *int64  `json:"assignee_id"`
	AssigneeName   string  `json:"assignee_name,omitempty"`
	DueDate        *string `json:"due_date"` // a date such as 2026-12-01
	Status         string  `json:"status"`   // open | done | paid
	Overdue        bool    `json:"overdue"`
	AmountCents    *int64  `json:"amount_cents"`
	Recurrence     string  `json:"recurrence"`
	RecurrenceKind string  `json:"recurrence_kind"`
	CompletedAt    *string `json:"completed_at"`
	CreatedAt      string  `json:"created_at"`
}

// Expense is money someone paid for the household.
type Expense struct {
	ID          int64  `json:"id"`
	HouseholdID int64  `json:"household_id"`
	TaskID      *int64 `json:"task_id"`
	PaidBy      int64  `json:"paid_by"`
	PaidByName  string `json:"paid_by_name,omitempty"`
	AmountCents int64  `json:"amount_cents"`
	SplitWith   string `json:"split_with"` // 'all' or JSON array of person IDs
	CreatedAt   string `json:"created_at"`
}

// Balance is what a person is owed (positive) or owes (negative) in a household.
type Balance struct {
	PersonID     int64  `json:"person_id"`
	PersonName   string `json:"person_name"`
	BalanceCents int64  `json:"balance_cents"`
}

// Activity is one entry in a household's feed. PersonID is the person who
// did it, or the person the agent acts for. AgentID and AgentName are set
// when an agent did it. ApprovedBy is the person who approved the agent's
// action, for an action that needs approval.
type Activity struct {
	ID             int64  `json:"id"`
	PersonID       *int64 `json:"person_id"`
	PersonName     string `json:"person_name,omitempty"`
	AgentID        string `json:"agent_id,omitempty"`
	AgentName      string `json:"agent_name,omitempty"`
	ApprovedBy     *int64 `json:"approved_by,omitempty"`
	ApprovedByName string `json:"approved_by_name,omitempty"`
	Action         string `json:"action"`
	Detail         string `json:"detail"`
	CreatedAt      string `json:"created_at"`
}

// Webhook is a registered URL that receives signed POSTs.
type Webhook struct {
	ID          int64  `json:"id"`
	HouseholdID int64  `json:"household_id"`
	URL         string `json:"url"`
	CreatedBy   int64  `json:"created_by"`
	CreatedAt   string `json:"created_at"`
}

// Attachment is a receipt image or PDF stored on disk.
type Attachment struct {
	ID          int64  `json:"id"`
	TaskID      *int64 `json:"task_id"`
	ExpenseID   *int64 `json:"expense_id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	UploadedBy  int64  `json:"uploaded_by"`
	CreatedAt   string `json:"created_at"`
}

// parseRecurrence turns a recurrence such as "every Monday" (weekly, day
// 1) or "on the 1st of each month" (monthly, day 1) into its kind and day.
func parseRecurrence(s string) (kind string, day int, err error) {
	var w string
	if _, err := fmt.Sscanf(s, "every %s", &w); err == nil {
		for i, name := range []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"} {
			if w == name {
				return "weekly", i, nil
			}
		}
		return "", 0, fmt.Errorf("unknown weekday in %q; use a day name, for example %q", s, "every Monday")
	}
	// Sscanf reads the day and stops at its suffix, such as "st" in "1st",
	// so it reports an error after reading the one value this needs.
	var d int
	if n, err := fmt.Sscanf(s, "on the %d", &d); n == 1 && (err == nil || d > 0) && d <= 31 && strings.HasSuffix(s, " of each month") {
		return "monthly", d, nil
	}
	return "", 0, fmt.Errorf("unrecognized recurrence %q; use %q or %q", s, "every Monday", "on the 1st of each month")
}

// nextOccurrence returns the first due date after t for kind and day.
func nextOccurrence(kind string, day int, t time.Time) time.Time {
	switch kind {
	case "weekly":
		next := t.AddDate(0, 0, 1)
		for int(next.Weekday()) != day {
			next = next.AddDate(0, 0, 1)
		}
		return next
	case "monthly":
		y, m, _ := t.Date()
		return time.Date(y, m+1, day, 0, 0, 0, 0, t.Location())
	}
	return t
}

// decodeJSON decodes a JSON body and refuses unknown fields.
func decodeJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func nullString(s *string) sql.NullString {
	if s == nil || *s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *s, Valid: true}
}

func nullInt64(i *int64) sql.NullInt64 {
	if i == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *i, Valid: true}
}
