package main

// webhooks.go: households register URLs that receive signed POSTs when a
// task is completed or paid, and the routes that manage them.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// webhookSender posts signed events to a household's webhooks. Delivery
// is best effort: one attempt, with a 10-second timeout.
type webhookSender struct {
	db     *sql.DB
	log    *slog.Logger
	client *http.Client
}

func newWebhookSender(log *slog.Logger) *webhookSender {
	return &webhookSender{log: log, client: &http.Client{Timeout: 10 * time.Second}}
}

// Send delivers the event to every webhook of the household, in the
// background. The deliveries outlive the request that caused them.
func (s *webhookSender) Send(ctx context.Context, householdID int64, event string, data map[string]any) {
	type hook struct{ url, secret string }
	hooks, err := queryList(ctx, s.db, func(rows *sql.Rows, h *hook) error {
		return rows.Scan(&h.url, &h.secret)
	}, `SELECT url, secret FROM webhooks WHERE household_id = ?`, householdID)
	if err != nil {
		s.log.WarnContext(ctx, "reading webhooks failed", slogError(err))
		return
	}
	if len(hooks) == 0 {
		return
	}
	body, err := json.Marshal(map[string]any{"event": event, "data": data, "sent_at": time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		s.log.WarnContext(ctx, "encoding a webhook failed", slogError(err))
		return
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		for _, h := range hooks {
			s.deliver(ctx, h.url, h.secret, event, body)
		}
	}()
}

// deliver posts body to one URL, signed with HMAC-SHA256 of the secret in
// the X-Errands-Signature header.
func (s *webhookSender) deliver(ctx context.Context, target, secret, event string, body []byte) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		s.log.WarnContext(ctx, "building a webhook failed", slogError(err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Errands-Event", event)
	req.Header.Set("X-Errands-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := s.client.Do(req)
	if err != nil {
		s.log.WarnContext(ctx, "delivering a webhook failed", slog.String("url", target), slogError(err))
		return
	}
	if err := resp.Body.Close(); err != nil {
		s.log.WarnContext(ctx, "closing a webhook response failed", slogError(err))
	}
}

// webhookURL reports whether raw is an absolute http or https URL.
func webhookURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func (a *App) listWebhooks(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id, RoleOwner); !ok {
		return
	}
	items, err := queryList(r.Context(), a.db, func(rows *sql.Rows, wh *Webhook) error {
		wh.HouseholdID = id
		return rows.Scan(&wh.ID, &wh.URL, &wh.CreatedBy, &wh.CreatedAt)
	}, `SELECT id, url, created_by, created_at FROM webhooks WHERE household_id = ? ORDER BY id`, id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *App) registerWebhook(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.member(w, r, id, RoleOwner); !ok {
		return
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || !webhookURL(in.URL) {
		apiError(w, http.StatusBadRequest, "url must be an absolute http or https URL")
		return
	}
	person := currentUser(r)
	res, err := a.db.ExecContext(r.Context(), `INSERT INTO webhooks (household_id, url, secret, created_by) VALUES (?, ?, ?, ?)`,
		id, in.URL, rand.Text(), person.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	whID, err := res.LastInsertId()
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.logActivity(r, id, &person.ID, "webhook.registered", in.URL)
	writeJSON(w, http.StatusCreated, Webhook{ID: whID, HouseholdID: id, URL: in.URL, CreatedBy: person.ID})
}

// webhookFromPath returns the webhook the path names and its household,
// after checking the caller owns the household. On a refusal, it writes
// the response and returns false.
func (a *App) webhookFromPath(w http.ResponseWriter, r *http.Request) (whID, householdID int64, ok bool) {
	whID, ok = pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "not found")
		return 0, 0, false
	}
	if err := a.db.QueryRowContext(r.Context(), `SELECT household_id FROM webhooks WHERE id = ?`, whID).Scan(&householdID); err != nil {
		apiError(w, http.StatusNotFound, "webhook not found")
		return 0, 0, false
	}
	_, ok = a.member(w, r, householdID, RoleOwner)
	return whID, householdID, ok
}

// changeWebhook is a risky action: the URL is where signed data goes, so
// the route's need asks for a fresh proof.
func (a *App) changeWebhook(w http.ResponseWriter, r *http.Request) {
	whID, householdID, ok := a.webhookFromPath(w, r)
	if !ok {
		return
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r.Body, &in); err != nil || !webhookURL(in.URL) {
		apiError(w, http.StatusBadRequest, "url must be an absolute http or https URL")
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `UPDATE webhooks SET url = ? WHERE id = ?`, in.URL, whID); err != nil {
		a.serverError(w, r, err)
		return
	}
	caller := currentUser(r)
	a.logActivity(r, householdID, &caller.ID, "webhook.changed", in.URL)
	writeJSON(w, http.StatusOK, Webhook{ID: whID, HouseholdID: householdID, URL: in.URL})
}

func (a *App) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	whID, _, ok := a.webhookFromPath(w, r)
	if !ok {
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM webhooks WHERE id = ?`, whID); err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
