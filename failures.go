package auth

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// FailureLimits bounds the failure events a [Service] writes to the store.
// Failed attempts come from anyone, including clients that never signed
// in, so one row per attempt would let an attacker write to the database
// as fast as they can send requests.
//
// Within the limits, every attempt is its own event. Beyond them, attempts
// are counted in summary events, so the store still has how many, from
// where, against whom, and when. The observer always receives every
// attempt.
//
// Failures tied to a user or session, and anonymous ones, have separate
// budgets, so a flood of anonymous attempts can't hide failures against a
// known account.
type FailureLimits struct {
	// Window is the period the limits apply to.
	Window time.Duration
	// PerKey is how many events one kind of failure with one reason, from
	// one client, against one user, writes in a window.
	PerKey int
	// Total is how many events each budget writes in a window.
	Total int
	// Keys caps the keys each budget tracks in a window, so a client that
	// rotates its key can't grow memory without bound. Attempts with a new
	// key beyond it are counted in a failures_skipped event.
	Keys int
	// Summaries caps the summaries of each kind written when a window
	// ends: per-key summaries for both budgets, then per-user summaries for
	// the remaining attributed keys. Attempts beyond them are counted in a
	// failures_skipped event.
	Summaries int
	// UnlimitedPerUser removes PerKey for failures tied to a user or
	// session, so each one writes its own event until Total is reached.
	// An attacker who can fail as a known user, for example with a stolen
	// expired token, can then use the whole attributed budget alone.
	UnlimitedPerUser bool
}

// DefaultFailureLimits returns the defaults: 10 events per key and 1,000
// per budget each minute, 10,000 keys, and 1,000 summaries of each kind.
func DefaultFailureLimits() FailureLimits {
	return FailureLimits{Window: time.Minute, PerKey: 10, Total: 1000, Keys: 10_000, Summaries: 1000}
}

// WithFailureLimits replaces [DefaultFailureLimits].
func WithFailureLimits(l FailureLimits) Option {
	return func(s *Service) { s.failures.limits = l }
}

func (l FailureLimits) validate() error {
	if l.Window <= 0 || l.PerKey <= 0 || l.Total <= 0 || l.Keys <= 0 || l.Summaries <= 0 {
		return fmt.Errorf("%w: every failure limit must be positive", ErrInvalidInput)
	}
	return nil
}

const (
	// summariesPerFailure caps the queued events one failure writes, so no
	// single request does a large burst of writes. The rest wait for later
	// failures, Run, or FlushFailures.
	summariesPerFailure = 50
	// maxFieldLen caps the bytes of Action and Client, which can carry
	// attacker-chosen text.
	maxFieldLen = 128
	// writeTimeout bounds each write of failure events. The write doesn't
	// use the request's cancellation, so a client can't drop it by hanging
	// up.
	writeTimeout = 5 * time.Second
)

// failureLog decides which failure events to write. Attempts it doesn't
// write aren't lost: when the window ends, it queues summaries of them.
type failureLog struct {
	limits FailureLimits

	mu         sync.Mutex
	start      time.Time
	anonymous  failureBudget
	attributed failureBudget
	pending    []Event // events not yet written: summaries and retries
	merged     int     // events merged since the last report, see queue
}

type failureBudget struct {
	written int
	keys    map[string]*failureCount
	other   failureCount // attempts with no key, once keys is full
}

// failureCount tracks the attempts of one key in a window.
type failureCount struct {
	first   Event // the key's first attempt, for the summary's fields
	written int   // events written
	skipped int   // attempts not written
	from    time.Time
	until   time.Time
}

func (c *failureCount) skip(at time.Time) {
	if c.skipped == 0 || at.Before(c.from) {
		c.from = at
	}
	if at.After(c.until) {
		c.until = at
	}
	c.skipped++
}

// merge adds c's skipped attempts to f.
func (c *failureCount) merge(o *failureCount) {
	if o.skipped == 0 {
		return
	}
	if c.skipped == 0 || o.from.Before(c.from) {
		c.from = o.from
	}
	if o.until.After(c.until) {
		c.until = o.until
	}
	c.skipped += o.skipped
}

// summary returns the event that counts c's skipped attempts.
func (c *failureCount) summary() Event {
	ev := c.first
	ev.At, ev.Until, ev.Count = c.from, c.until, c.skipped
	return ev
}

// pendingCap caps the queue of events not yet written. One window queues
// at most 3*Summaries+2 summaries; twice that leaves room for a store
// outage of about a window.
func (l *failureLog) pendingCap() int { return 2 * (3*l.limits.Summaries + 2) }

// admit decides whether to write ev. It also returns up to
// summariesPerFailure queued events to write first.
func (l *failureLog) admit(ev *Event) (write bool, queued []Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.anonymous.keys == nil || !ev.At.Before(l.start.Add(l.limits.Window)) || ev.At.Before(l.start) {
		l.roll(ev.At)
	}
	queued = l.take(summariesPerFailure)
	attributed := ev.User != "" || ev.Session != ""
	b := &l.anonymous
	if attributed {
		b = &l.attributed
	}
	key := strings.Join([]string{string(ev.Kind), string(ev.Reason), ev.Client, string(ev.User)}, "\x00")
	c, ok := b.keys[key]
	if !ok {
		if len(b.keys) >= l.limits.Keys {
			b.other.skip(ev.At)
			return false, queued
		}
		c = &failureCount{first: *ev}
		b.keys[key] = c
	}
	overKey := c.written >= l.limits.PerKey && (!attributed || !l.limits.UnlimitedPerUser)
	if overKey || b.written >= l.limits.Total {
		c.skip(ev.At)
		return false, queued
	}
	c.written++
	b.written++
	return true, queued
}

// take removes and returns up to n queued events.
func (l *failureLog) take(n int) []Event {
	n = min(n, len(l.pending))
	out := slices.Clone(l.pending[:n])
	l.pending = slices.Delete(l.pending, 0, n)
	return out
}

// roll queues summaries of the window that ends, and starts a new one at
// now.
func (l *failureLog) roll(now time.Time) {
	l.queue(l.attributed.summaries(l.limits.Summaries, true))
	l.queue(l.anonymous.summaries(l.limits.Summaries, false))
	l.start = now
	l.attributed = failureBudget{keys: map[string]*failureCount{}}
	l.anonymous = failureBudget{keys: map[string]*failureCount{}}
}

// summaries returns a summary for each of the max keys that skipped the
// most attempts. In the attributed budget, the remaining keys get one
// failures_skipped summary per user, for the max users that skipped the
// most. Whatever is left is counted in one failures_skipped event with no
// user.
func (b *failureBudget) summaries(maxKeys int, attributed bool) []Event {
	var skipped []*failureCount
	for _, c := range b.keys {
		if c.skipped > 0 {
			skipped = append(skipped, c)
		}
	}
	bySkipped := func(x, y *failureCount) int { return y.skipped - x.skipped }
	slices.SortFunc(skipped, bySkipped)
	var out []Event
	rest := b.other
	byUser := map[UserID]*failureCount{}
	var users []*failureCount
	for i, c := range skipped {
		switch {
		case i < maxKeys:
			out = append(out, c.summary())
		case attributed:
			u, ok := byUser[c.first.User]
			if !ok {
				u = &failureCount{first: Event{Kind: EventFailuresSkipped, User: c.first.User}}
				byUser[c.first.User] = u
				users = append(users, u)
			}
			u.merge(c)
		default:
			rest.merge(c)
		}
	}
	slices.SortFunc(users, bySkipped)
	for i, u := range users {
		if i < maxKeys {
			out = append(out, u.summary())
			continue
		}
		rest.merge(u)
	}
	if rest.skipped > 0 {
		rest.first = Event{Kind: EventFailuresSkipped}
		out = append(out, rest.summary())
	}
	return out
}

// queue adds events to write. Past the cap, the extra ones are merged into
// one failures_skipped event with the reason [ReasonMerged], so counts
// survive a long store outage without unbounded memory, though their
// attribution doesn't. The caller holds l.mu.
func (l *failureLog) queue(evs []Event) {
	limit := l.pendingCap()
	for i := range evs {
		ev := &evs[i]
		if len(l.pending) < limit-1 {
			l.pending = append(l.pending, *ev)
			continue
		}
		if len(l.pending) == limit-1 {
			l.pending = append(l.pending, Event{Kind: EventFailuresSkipped, Reason: ReasonMerged, At: ev.At})
		}
		last := &l.pending[len(l.pending)-1]
		last.Count += max(ev.Count, 1)
		if ev.At.Before(last.At) {
			last.At = ev.At
		}
		end := ev.At
		if ev.Until.After(end) {
			end = ev.Until
		}
		if end.After(last.Until) {
			last.Until = end
		}
		l.merged++
	}
}

// requeue puts back events whose write failed.
func (l *failureLog) requeue(evs []Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queue(evs)
}

// drain returns every queued event, after ending the current window if
// force is set or the window is over, and how many events were merged
// into an unattributed total since the last report.
func (l *failureLog) drain(now time.Time, force bool) (evs []Event, merged int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.anonymous.keys != nil && (force || !now.Before(l.start.Add(l.limits.Window))) {
		l.roll(now)
	}
	evs, l.pending = l.pending, nil
	merged, l.merged = l.merged, 0
	return evs, merged
}

// takeMerged returns and resets the count of merged events.
func (l *failureLog) takeMerged() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.merged
	l.merged = 0
	return n
}

// recordFailure passes a failed attempt to the observer, and writes it to
// the store within the service's [FailureLimits].
func (s *Service) recordFailure(ctx context.Context, ev Event) {
	ev.At = s.now()
	if ev.Client == "" {
		ev.Client = ClientFrom(ctx)
	}
	if ev.Actor.IsZero() {
		ev.Actor = ActorFrom(ctx)
	}
	ev.Action, ev.Client, ev.Count = cleanField(ev.Action), cleanField(ev.Client), 1
	s.emit(ctx, ev)
	write, evs := s.failures.admit(&ev)
	if write {
		evs = append(evs, ev)
	}
	s.writeFailures(ctx, evs, s.failures.takeMerged())
}

// writeFailures writes failure events to the store. The writes ignore
// ctx's cancellation and have their own timeout. Events that can't be
// written are queued again.
func (s *Service) writeFailures(ctx context.Context, evs []Event, merged int) {
	if merged > 0 {
		s.log.LogAttrs(ctx, slog.LevelError,
			"auth: failure audit queue is full; events merged into an unattributed total",
			slog.Int("merged", merged))
	}
	if len(evs) == 0 {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	var retry []Event
	for i := range evs {
		if err := s.store.RecordEvent(wctx, evs[i]); err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "auth: recording a failed attempt failed; will retry",
				slog.String("event", string(evs[i].Kind)), slog.String("error", err.Error()))
			retry = append(retry, evs[i])
		}
	}
	if len(retry) > 0 {
		s.failures.requeue(retry)
	}
}

// FlushFailures ends the current window and writes every queued failure
// event. Call it when the process shuts down; [Service.Run] does.
func (s *Service) FlushFailures(ctx context.Context) {
	evs, merged := s.failures.drain(s.now(), true)
	s.writeFailures(ctx, evs, merged)
}

// Run does the service's background work once per [FailureLimits]
// window until ctx ends: it writes queued failure events, so summaries
// and retries don't wait for the next failure, seals new audit events
// into the hash chain ([Service.SealAudit]), and, when the store is a
// [SignupStore], deletes unclaimed agents past their deadline
// ([Service.ExpireUnclaimed]). When ctx ends, it flushes failures, seals
// once more, and returns.
//
// Start it in its own goroutine for the life of the service, on every
// server, for example go svc.Run(ctx). Without it, a crash can lose up to
// one window of over-limit counts, unclaimed agents are never deleted,
// and audit events stay unsealed until something calls SealAudit.
// [Service.VerifyAudit] can't detect a change to, or the deletion of, an
// unsealed event; [Service.UnsealedAudit] reports how many there are.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.failures.limits.Window)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			final := context.WithoutCancel(ctx)
			s.FlushFailures(final)
			s.seal(final)
			return
		case <-t.C:
			evs, merged := s.failures.drain(s.now(), false)
			s.writeFailures(ctx, evs, merged)
			if _, err := s.ExpireUnclaimed(ctx); err != nil && ctx.Err() == nil {
				s.log.LogAttrs(ctx, slog.LevelError, "auth: expiring unclaimed agents failed",
					slog.String("error", err.Error()))
			}
			s.seal(ctx)
		}
	}
}

// seal runs SealAudit and logs a failure; the next run retries.
func (s *Service) seal(ctx context.Context) {
	if _, err := s.SealAudit(ctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "auth: sealing audit events failed; will retry",
			slog.String("error", err.Error()))
	}
}

// RecordAccessDenied records that p was refused action, for example a
// request without the scope it needs or an application permission check
// that failed. authhttp calls it for the requests it rejects with 403.
func (s *Service) RecordAccessDenied(ctx context.Context, p Principal, action string, reason Reason) {
	s.recordFailure(ctx, Event{
		Kind: EventAccessDenied, User: p.User, Agent: p.Agent, Session: p.Session,
		Action: action, Reason: reason,
	})
}

// cleanField makes attacker-influenced text safe to store: valid UTF-8,
// no control characters, and at most maxFieldLen bytes.
func cleanField(s string) string { return cleanFieldTo(s, maxFieldLen) }

// cleanFieldTo is cleanField with a limit of n bytes.
func cleanFieldTo(s string, n int) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "�") {
		if unicode.IsControl(r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
