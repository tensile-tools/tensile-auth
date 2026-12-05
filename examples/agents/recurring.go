package main

// recurring.go: the background job that creates the next occurrence of
// each finished recurring task and flags overdue tasks. The job acts with
// its own identity, which holds only errands:job.

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	auth "tensile.tools/auth"
)

// jobPrincipal is the background job's identity: a principal with only
// errands:job. It isn't a superuser: each step of the job passes
// svc.Require with a need that names the step and the job scope, so the
// job can do nothing else, and each step lands in the audit log.
func jobPrincipal() auth.Principal {
	return auth.Principal{User: "job_errands", Scopes: []string{ScopeJob}}
}

// jobAct checks that the job may do one step.
func jobAct(ctx context.Context, svc *auth.Service, action string) error {
	return svc.Require(ctx, jobPrincipal(), auth.Need{Action: action, Scopes: []string{ScopeJob}})
}

// runRecurringJob runs the job every interval until ctx ends.
func (a *App) runRecurringJob(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if _, err := runRecurringJobOnce(ctx, a.db, a.svc, a.log, now); err != nil {
				a.log.ErrorContext(ctx, "the recurring job failed", slogError(err))
			}
		}
	}
}

// recurringTask is a finished recurring task that may need a successor.
type recurringTask struct {
	id, household    int64
	title, notes     string
	assigneeID       sql.NullInt64
	dueDate          sql.NullString
	amount           sql.NullInt64
	recurrence, kind string
	day              int
}

// runRecurringJobOnce does one pass at time now. It creates the next
// occurrence of every finished recurring task that has no open successor,
// marks open tasks past their due date as overdue, and returns how many
// tasks it created.
func runRecurringJobOnce(ctx context.Context, db *sql.DB, svc *auth.Service, log *slog.Logger, now time.Time) (int, error) {
	if err := jobAct(ctx, svc, "task.occurrence"); err != nil {
		return 0, fmt.Errorf("the job may not create tasks: %w", err)
	}
	finished, err := queryList(ctx, db, func(rows *sql.Rows, s *recurringTask) error {
		return rows.Scan(&s.id, &s.household, &s.title, &s.notes, &s.assigneeID, &s.dueDate,
			&s.amount, &s.recurrence, &s.kind, &s.day)
	}, `SELECT id, household_id, title, notes, assignee_id, due_date, amount_cents, recurrence,
		recurrence_kind, recurrence_day FROM tasks WHERE recurrence_kind != '' AND status IN ('done', 'paid')`)
	if err != nil {
		return 0, err
	}
	created := 0
	for i := range finished {
		ok, cerr := createOccurrence(ctx, db, &finished[i], now)
		if cerr != nil {
			return created, cerr
		}
		if ok {
			created++
			log.InfoContext(ctx, "the recurring job created a task", slog.String("title", finished[i].title))
		}
	}

	if err = jobAct(ctx, svc, "task.overdue"); err != nil {
		return created, fmt.Errorf("the job may not flag tasks: %w", err)
	}
	res, err := db.ExecContext(ctx, `UPDATE tasks SET overdue = 1
		WHERE status = 'open' AND overdue = 0 AND due_date IS NOT NULL AND due_date < ?`, now.Format(dateLayout))
	if err != nil {
		return created, err
	}
	if n, err := res.RowsAffected(); err == nil && n > 0 {
		log.InfoContext(ctx, "the recurring job flagged overdue tasks", slog.Int64("count", n))
	}
	return created, nil
}

// createOccurrence creates the task that follows s, unless an open one
// with the same title already exists. The new task is due on the first
// matching day after s was due, or after now when s had no due date.
func createOccurrence(ctx context.Context, db *sql.DB, s *recurringTask, now time.Time) (bool, error) {
	var open int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks
		WHERE household_id = ? AND title = ? AND status = 'open' AND recurrence_kind != ''`,
		s.household, s.title).Scan(&open); err != nil {
		return false, err
	}
	if open > 0 {
		return false, nil
	}
	base := now
	if s.dueDate.Valid {
		if due, err := time.Parse(dateLayout, s.dueDate.String); err == nil {
			base = due
		}
	}
	next := nextOccurrence(s.kind, s.day, base).Format(dateLayout)
	_, err := db.ExecContext(ctx, `INSERT INTO tasks (household_id, title, notes, assignee_id, due_date,
		amount_cents, recurrence, recurrence_kind, recurrence_day, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT created_by FROM tasks WHERE id = ?))`,
		s.household, s.title, s.notes, s.assigneeID, next, s.amount, s.recurrence, s.kind, s.day, s.id)
	return err == nil, err
}
