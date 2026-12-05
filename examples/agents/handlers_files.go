package main

// handlers_files.go: receipts attached to tasks and expenses, and the
// household activity feed.

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
)

// maxUpload is the largest attachment, 5 MiB.
const maxUpload = 5 << 20

// allowedTypes maps each accepted content type to its file extension.
var allowedTypes = map[string]string{
	"image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf",
}

// attachTo says what an upload attaches to.
type attachTo struct {
	household int64
	task      sql.NullInt64
	expense   sql.NullInt64
}

func (a *App) uploadTaskAttachment(w http.ResponseWriter, r *http.Request) {
	t, ok := a.taskFromPath(w, r)
	if !ok {
		return
	}
	if _, ok := a.member(w, r, t.HouseholdID); !ok {
		return
	}
	a.upload(w, r, attachTo{household: t.HouseholdID, task: sql.NullInt64{Int64: t.ID, Valid: true}})
}

func (a *App) uploadExpenseAttachment(w http.ResponseWriter, r *http.Request) {
	expID, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	var hh int64
	if err := a.db.QueryRowContext(r.Context(), `SELECT household_id FROM expenses WHERE id = ?`, expID).Scan(&hh); err != nil {
		apiError(w, http.StatusNotFound, "expense not found")
		return
	}
	if _, ok := a.member(w, r, hh); !ok {
		return
	}
	a.upload(w, r, attachTo{household: hh, expense: sql.NullInt64{Int64: expID, Valid: true}})
}

// upload stores the file field of a multipart body in the uploads
// directory. It reads the content type from the bytes themselves and
// doesn't trust the type the client declares.
func (a *App) upload(w http.ResponseWriter, r *http.Request, to attachTo) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+64<<10) // room for the multipart framing
	file, header, err := r.FormFile("file")
	if err != nil {
		apiError(w, http.StatusBadRequest, "send the receipt in a multipart field named file, at most 5 MiB")
		return
	}
	defer file.Close()
	head := make([]byte, 512)
	n, err := io.ReadFull(file, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		apiError(w, http.StatusBadRequest, "the file is empty")
		return
	}
	ct := http.DetectContentType(head[:n])
	ext, allowed := allowedTypes[ct]
	if !allowed {
		apiError(w, http.StatusUnsupportedMediaType, "only image/png, image/jpeg, or application/pdf is allowed")
		return
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		a.serverError(w, r, err)
		return
	}
	// The name on disk is random, so a client's file name never becomes a
	// path. The uploads directory is an os.Root, which refuses any path
	// that leaves it.
	name := rand.Text() + ext
	written, err := a.saveUpload(name, file)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	person := currentUser(r)
	res, err := a.db.ExecContext(r.Context(), `INSERT INTO attachments (household_id, task_id, expense_id, filename,
		disk_path, content_type, size, uploaded_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		to.household, to.task, to.expense, header.Filename, name, ct, written, person.ID)
	if err != nil {
		a.serverError(w, r, errors.Join(err, a.uploads.Remove(name)))
		return
	}
	attID, err := res.LastInsertId()
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, to.household, &person.ID, "attachment.uploaded", header.Filename)
	writeJSON(w, http.StatusCreated, Attachment{
		ID: attID, Filename: header.Filename, ContentType: ct, Size: written, UploadedBy: person.ID,
	})
}

// saveUpload writes src to name in the uploads directory and returns its
// size.
func (a *App) saveUpload(name string, src io.Reader) (int64, error) {
	out, err := a.uploads.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(out, src)
	if err = errors.Join(err, out.Close()); err != nil {
		return 0, errors.Join(err, a.uploads.Remove(name))
	}
	return written, nil
}

func (a *App) listTaskAttachments(w http.ResponseWriter, r *http.Request) {
	t, ok := a.taskFromPath(w, r)
	if !ok {
		return
	}
	if _, ok := a.member(w, r, t.HouseholdID); !ok {
		return
	}
	items, err := queryList(r.Context(), a.db, func(rows *sql.Rows, at *Attachment) error {
		at.TaskID = &t.ID
		return rows.Scan(&at.ID, &at.Filename, &at.ContentType, &at.Size, &at.UploadedBy, &at.CreatedAt)
	}, `SELECT id, filename, content_type, size, uploaded_by, created_at FROM attachments WHERE task_id = ?`, t.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *App) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	var name, ct string
	var householdID int64
	err := a.db.QueryRowContext(r.Context(), `SELECT disk_path, content_type, household_id FROM attachments WHERE id = ?`,
		id).Scan(&name, &ct, &householdID)
	if err != nil {
		apiError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if _, ok := a.member(w, r, householdID); !ok {
		return
	}
	f, err := a.uploads.Open(name)
	if err != nil {
		apiError(w, http.StatusNotFound, "the file is missing from disk")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := io.Copy(w, f); err != nil {
		a.log.WarnContext(r.Context(), "sending an attachment failed", slogError(err))
	}
}

func (a *App) listActivity(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id); !ok {
		return
	}
	// The feed is newest first, so the cursor is the ID to start below.
	cursor, limit := parseCursor(r)
	if cursor == 0 {
		cursor = 1 << 62
	}
	items, err := a.activity(r, id, cursor, limit+1)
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

// activity returns up to limit feed entries with IDs below before, newest
// first.
func (a *App) activity(r *http.Request, householdID, before int64, limit int) ([]Activity, error) {
	return queryList(r.Context(), a.db, func(rows *sql.Rows, act *Activity) error {
		return rows.Scan(&act.ID, &act.PersonID, &act.PersonName, &act.AgentID, &act.AgentName,
			&act.ApprovedBy, &act.ApprovedByName, &act.Action, &act.Detail, &act.CreatedAt)
	}, `SELECT a.id, a.person_id, COALESCE(p.name, ''), COALESCE(a.agent_id, ''), COALESCE(a.agent_name, ''),
			a.approved_by, COALESCE(ap.name, ''), a.action, a.detail, a.created_at
		FROM activity a LEFT JOIN persons p ON p.id = a.person_id LEFT JOIN persons ap ON ap.id = a.approved_by
		WHERE a.household_id = ? AND a.id < ? ORDER BY a.id DESC LIMIT ?`, householdID, before, limit)
}
