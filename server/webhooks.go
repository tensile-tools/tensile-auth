package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
)

// Webhook delivery. The audit log is the outbox: the deliverer reads
// sealed events in chain order, so an event is sent only after its change
// committed, and no write joins the change's transaction. The cursor
// moves only after the app answers 2xx, so each event is sent at least
// once.
const (
	webhookTick     = time.Second
	webhookBatch    = 100
	webhookMinRetry = time.Second
	webhookMaxRetry = time.Hour
	// webhookGiveUp is how long one event is retried before the
	// deliverer skips it.
	webhookGiveUp = 72 * time.Hour
	// webhookLate is how old a failing delivery gets before every failure
	// is logged as an error and the admin API raises webhook_late.
	webhookLate = 15 * time.Minute
	// webhookSkippedEvent is the audit event recorded when the deliverer
	// skips an event after webhookGiveUp.
	webhookSkippedEvent = "server.webhook_skipped"
	// maxSkippedAlerts caps the skip events one alert request reads.
	maxSkippedAlerts = 1000
)

// webhookTypes maps the audit events the app hears to webhook types.
// Other events aren't sent.
var webhookTypes = map[auth.EventKind]string{
	auth.EventAgentCreated:   "agent.created",
	auth.EventAgentClaimed:   "agent.created",
	auth.EventAgentRevoked:   "agent.revoked",
	auth.EventSessionRevoked: "session.revoked",
	auth.EventUserRevoked:    "session.revoked",
	auth.EventEmailVerified:  "email.verified",
	auth.EventEmailChanged:   "email.changed",
	auth.EventFactorsDeleted: "user.erased",
	auth.EventEmailAdded:     "user.created",
	auth.EventPasskeyAdded:   "user.created",
}

// webhookType returns the type an event is sent as, if any. A passkey
// makes a user only when it's the first of a sign-up, which has no
// session; an address, only at sign-up, which has no session either.
func webhookType(ev *auth.Event) (string, bool) {
	t, ok := webhookTypes[ev.Kind]
	if ok && t == "user.created" && ev.Session != "" {
		return "", false
	}
	return t, ok
}

// webhookEvent is the body of one delivery.
type webhookEvent struct {
	Type    string    `json:"type"`
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	User    string    `json:"user,omitempty"`
	Agent   string    `json:"agent,omitempty"`
	Session string    `json:"session,omitempty"`
	Count   int       `json:"count,omitempty"`
}

// webhookCursor is the delivery state, one row.
type webhookCursor struct {
	pos          int64
	attempts     int
	nextAt       time.Time
	failingSince time.Time
}

// deliverer sends events to webhooks.url.
type deliverer struct {
	db    *database
	store auth.Store
	svc   *auth.Service
	url   string
	out   *outbound
	log   *slog.Logger
	now   func() time.Time
	// ready is set once the cursor exists.
	ready bool
}

// run delivers until ctx ends.
func (d *deliverer) run(ctx context.Context) {
	t := time.NewTicker(webhookTick)
	defer t.Stop()
	for {
		if err := d.step(ctx); err != nil && ctx.Err() == nil {
			d.log.LogAttrs(ctx, slog.LevelWarn, "webhook delivery", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step seals what's committed, then sends the events after the cursor
// until one fails.
func (d *deliverer) step(ctx context.Context) error {
	if _, err := d.svc.SealAudit(ctx); err != nil {
		return fmt.Errorf("sealing the audit log: %w", err)
	}
	if !d.ready {
		// After the seal, so events committed before webhooks were on
		// stay behind the cursor.
		if err := d.db.ensureWebhookCursor(ctx); err != nil {
			return fmt.Errorf("creating the webhook cursor: %w", err)
		}
		d.ready = true
	}
	var skipped *auth.Event
	err := d.db.withWebhookCursor(ctx, func(c *webhookCursor, held func() error) error {
		return d.deliver(ctx, c, held, &skipped)
	})
	if err == nil && skipped != nil {
		// After the cursor's transaction, which on SQLite holds the
		// only writer.
		recordServerEvent(ctx, d.db, *skipped)
	}
	return err
}

// deliver sends the events after the cursor until one fails, and moves
// the cursor past each one sent. It sets skipped to the audit event to
// record for a skipped event.
func (d *deliverer) deliver(ctx context.Context, c *webhookCursor, held func() error, skipped **auth.Event) error {
	if d.now().Before(c.nextAt) {
		return nil
	}
	evs, err := d.store.ChainEvents(ctx, c.pos, webhookBatch)
	if err != nil {
		return err
	}
	for i := range evs {
		ev := &evs[i]
		if t, ok := webhookType(ev); ok {
			// A lost connection releases the row, and another replica
			// may already be delivering this batch.
			if err := held(); err != nil {
				return fmt.Errorf("the webhook cursor's connection: %w", err)
			}
			if err := d.send(ctx, t, ev); err != nil {
				*skipped = d.failed(ctx, c, ev, err)
				return nil
			}
		}
		*c = webhookCursor{pos: ev.Pos}
	}
	return nil
}

// send delivers one event. The message ID comes from the event's chain
// position, so every delivery of it carries the same webhook-id.
func (d *deliverer) send(ctx context.Context, t string, ev *auth.Event) error {
	id := webhookIDPrefix + "evt" + strconv.FormatInt(ev.Pos, 10)
	body, err := json.Marshal(webhookEvent{
		Type: t, ID: id, At: ev.At, User: string(ev.User), Agent: string(ev.Agent), Session: string(ev.Session), Count: ev.Count,
	})
	if err != nil {
		return err
	}
	status, _, _, err := d.out.post(ctx, d.url, id, body, webhookTimeout)
	switch {
	case err != nil:
		return err
	case status < 200 || status > 299:
		return fmt.Errorf("the webhook answered %d", status)
	}
	return nil
}

// failed schedules the next try, with backoff from 1 second to 1 hour,
// and skips the event after 72 hours of failures. It returns the audit
// event to record for a skip, or nil.
func (d *deliverer) failed(ctx context.Context, c *webhookCursor, ev *auth.Event, cause error) *auth.Event {
	now := d.now()
	if c.failingSince.IsZero() {
		c.failingSince = now
	}
	c.attempts++
	age := now.Sub(c.failingSince)
	attrs := []slog.Attr{slog.Int64("pos", ev.Pos), slog.Int("attempts", c.attempts), slog.Duration("failing_for", age), slog.String("error", cause.Error())}
	if age >= webhookGiveUp {
		d.log.LogAttrs(ctx, slog.LevelError, "a webhook failed for 72 hours and was skipped", attrs...)
		*c = webhookCursor{pos: ev.Pos}
		skip := serverEvent(webhookSkippedEvent, now, fmt.Sprintf("pos=%d attempts=%d", ev.Pos, c.attempts))
		skip.Count = 1
		return &skip
	}
	level := slog.LevelWarn
	if age >= webhookLate {
		level = slog.LevelError
	}
	d.log.LogAttrs(ctx, level, "a webhook delivery failed; it will be retried", attrs...)
	backoff := webhookMinRetry << min(c.attempts-1, 12)
	c.nextAt = now.Add(min(backoff, webhookMaxRetry))
	return nil
}

// webhookAlerts is the admin API's alert source for webhooks. It raises
// webhook_late while the event at the cursor has failed for 15 minutes
// or more, from the cursor's state, so the alert ends when a delivery
// succeeds; and webhook_skipped for the events skipped since the scan's
// start.
func webhookAlerts(db *database, svc *auth.Service) authadmin.AlertSource {
	return func(ctx context.Context, since, now time.Time) ([]authadmin.Alert, error) {
		var out []authadmin.Alert
		c, ok, err := db.readWebhookCursor(ctx)
		if err != nil {
			return nil, fmt.Errorf("reading the webhook cursor: %w", err)
		}
		if ok && !c.failingSince.IsZero() && now.Sub(c.failingSince) >= webhookLate {
			out = append(out, authadmin.Alert{
				Kind: "webhook_late", Severity: "high", Count: c.attempts, FirstAt: c.failingSince, LastAt: now,
				Message: fmt.Sprintf("Webhooks to the app have failed for %v, after %d attempts, and every later event waits. "+
					"Check that webhooks.url answers 2xx within 10 seconds: after 72 hours the failing event is skipped.",
					now.Sub(c.failingSince).Round(time.Minute), c.attempts),
			})
		}
		evs, err := svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{webhookSkippedEvent}, Descending: true, Limit: maxSkippedAlerts})
		if err != nil {
			return nil, fmt.Errorf("reading skipped webhooks: %w", err)
		}
		var skipped []auth.Event
		for i := range evs {
			if !evs[i].At.Before(since) {
				skipped = append(skipped, evs[i])
			}
		}
		if len(skipped) > 0 {
			out = append(out, authadmin.Alert{
				Kind: "webhook_skipped", Severity: "high", Count: len(skipped),
				FirstAt: skipped[len(skipped)-1].At, LastAt: skipped[0].At,
				Message: fmt.Sprintf("%d webhook events were skipped after 72 hours of failed deliveries, so the app never received them. "+
					"Find them in the audit log as %s events, and reconcile the app's records.", len(skipped), webhookSkippedEvent),
			})
		}
		return out, nil
	}
}

// readWebhookCursor reads the cursor without holding it, and reports
// whether it exists.
func (db *database) readWebhookCursor(ctx context.Context) (webhookCursor, bool, error) {
	const q = `SELECT pos, attempts, failing_since FROM auth_server_webhook_cursor WHERE id = 1`
	var c webhookCursor
	if db.kind == dbPostgres {
		var since *time.Time
		err := db.pool.QueryRow(ctx, q).Scan(&c.pos, &c.attempts, &since)
		if isNoRows(err) {
			return c, false, nil
		}
		c.failingSince = derefTime(since)
		return c, err == nil, err
	}
	var since sql.NullInt64
	err := db.sql.QueryRowContext(ctx, q).Scan(&c.pos, &c.attempts, &since)
	if isNoRows(err) {
		return c, false, nil
	}
	c.failingSince = microsTime(since)
	return c, err == nil, err
}

// ensureWebhookCursor creates the cursor at the chain head, unless it
// exists, so turning webhooks on doesn't send the past.
func (db *database) ensureWebhookCursor(ctx context.Context) error {
	const insert = `INSERT INTO auth_server_webhook_cursor (id, pos)
		SELECT 1, coalesce(max(pos), 0) FROM auth_events WHERE true ON CONFLICT (id) DO NOTHING`
	if db.kind == dbPostgres {
		_, err := db.pool.Exec(ctx, insert)
		return err
	}
	_, err := db.sql.ExecContext(ctx, insert)
	return err
}

// withWebhookCursor runs fn on the cursor and stores what fn leaves in
// it, in one transaction that holds the row, so one replica delivers at
// a time. Another replica skips the step. fn calls held before each
// delivery: the row lock lasts only as long as the connection, so held
// returns an error once the connection is gone, for example after a
// network failure or idle_in_transaction_session_timeout, and fn stops
// rather than deliver alongside the replica that holds the row now.
func (db *database) withWebhookCursor(ctx context.Context, fn func(c *webhookCursor, held func() error) error) error {
	if db.kind == dbPostgres {
		return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
			var c webhookCursor
			var next, since *time.Time
			err := tx.QueryRow(ctx, `SELECT pos, attempts, next_at, failing_since FROM auth_server_webhook_cursor
				WHERE id = 1 FOR UPDATE SKIP LOCKED`).Scan(&c.pos, &c.attempts, &next, &since)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // another replica delivers
			}
			if err != nil {
				return err
			}
			c.nextAt, c.failingSince = derefTime(next), derefTime(since)
			held := func() error {
				_, herr := tx.Exec(ctx, "SELECT 1")
				return herr
			}
			if ferr := fn(&c, held); ferr != nil {
				return ferr
			}
			_, err = tx.Exec(ctx, `UPDATE auth_server_webhook_cursor SET pos = $1, attempts = $2, next_at = $3, failing_since = $4 WHERE id = 1`,
				c.pos, c.attempts, nullTime(c.nextAt), nullTime(c.failingSince))
			return err
		})
	}
	return db.withSQLiteCursor(ctx, fn)
}

// withSQLiteCursor is withWebhookCursor on SQLite, which runs one
// server, so no other replica delivers and held always succeeds.
func (db *database) withSQLiteCursor(ctx context.Context, fn func(c *webhookCursor, held func() error) error) (err error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, ignoreTxDone(tx.Rollback()))
		}
	}()
	var c webhookCursor
	var next, since sql.NullInt64
	if qerr := tx.QueryRowContext(ctx, `SELECT pos, attempts, next_at, failing_since FROM auth_server_webhook_cursor WHERE id = 1`).
		Scan(&c.pos, &c.attempts, &next, &since); qerr != nil {
		return qerr
	}
	c.nextAt, c.failingSince = microsTime(next), microsTime(since)
	if ferr := fn(&c, func() error { return nil }); ferr != nil {
		return ferr
	}
	if _, err = tx.ExecContext(ctx, `UPDATE auth_server_webhook_cursor SET pos = ?, attempts = ?, next_at = ?, failing_since = ? WHERE id = 1`,
		c.pos, c.attempts, nullMicros(c.nextAt), nullMicros(c.failingSince)); err != nil {
		return err
	}
	return tx.Commit()
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func microsTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.UnixMicro(v.Int64)
}
