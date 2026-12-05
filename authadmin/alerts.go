package authadmin

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	auth "tensile.tools/auth"
)

// AlertPolicy tunes the alerts that GET /v1/alerts derives from the audit
// log.
type AlertPolicy struct {
	// Window is how far back the scan reaches when the request doesn't
	// set since.
	Window time.Duration
	// MaxWindow is the furthest back a request may set since.
	MaxWindow time.Duration
	// BurstWindow and BurstThreshold define a burst of failures: at least
	// BurstThreshold failed attempts from one client, or against one user,
	// within BurstWindow.
	BurstWindow    time.Duration
	BurstThreshold int
	// MaxScan is the most events one request reads. A scan that stops
	// early says so with "truncated": true.
	MaxScan int
	// SignupWindow and SignupThreshold define a signup spike: at least
	// SignupThreshold agents registering themselves within SignupWindow,
	// from every client together. The limiter already caps each client.
	SignupWindow    time.Duration
	SignupThreshold int
	// ExpiryWarning is how long before its claim deadline an unclaimed
	// agent is reported as close to expiry.
	ExpiryWarning time.Duration
	// MaxAgents is the most unclaimed agents one request reads.
	MaxAgents int
}

// DefaultAlertPolicy scans the last 24 hours by default and at most 30
// days, flags 20 failures within 5 minutes as a burst and 50 signups
// within 10 minutes as a spike, reports unclaimed agents within 24 hours
// of their claim deadline, and reads at most 10,000 events and 10,000
// unclaimed agents.
func DefaultAlertPolicy() AlertPolicy {
	return AlertPolicy{
		Window: 24 * time.Hour, MaxWindow: 30 * 24 * time.Hour,
		BurstWindow: 5 * time.Minute, BurstThreshold: 20, MaxScan: 10_000,
		SignupWindow: 10 * time.Minute, SignupThreshold: 50,
		ExpiryWarning: 24 * time.Hour, MaxAgents: 10_000,
	}
}

func (p AlertPolicy) validate() error {
	if p.Window <= 0 || p.MaxWindow < p.Window || p.BurstWindow <= 0 || p.BurstThreshold < 2 || p.MaxScan < 1 ||
		p.SignupWindow <= 0 || p.SignupThreshold < 2 || p.ExpiryWarning <= 0 || p.MaxAgents < 1 {
		return errors.New("authadmin: AlertPolicy needs positive windows, MaxWindow of at least Window, " +
			"BurstThreshold and SignupThreshold of at least 2, and positive MaxScan and MaxAgents")
	}
	return nil
}

// Alert is an alert that an [AlertSource] raises.
type Alert struct {
	// Kind names the alert, in lowercase letters, digits, and
	// underscores, for example "webhook_late".
	Kind string
	// Severity is "high", "medium", or "low".
	Severity string
	// Message says what happened and what to do, in one or two sentences.
	Message string
	// Key tells apart alerts of one kind that start at the same time. It
	// can be empty.
	Key string
	// Count is how many occurrences the alert stands for; 0 counts as 1.
	Count int
	// FirstAt and LastAt bound the alert. FirstAt is required; the alert's
	// id derives from Kind, Key, and FirstAt, so it stays the same while
	// the condition lasts. A zero LastAt is FirstAt.
	FirstAt, LastAt time.Time
}

// AlertSource returns alerts from state outside the audit log. GET
// /v1/alerts calls it on every request with the start of the scan and
// the service's time, and adds what it returns to the alerts it derives.
// An error fails the request with 503 unavailable.
type AlertSource func(ctx context.Context, since, now time.Time) ([]Alert, error)

// alertKindPattern is the form of an alert kind.
var alertKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// sourceAlerts calls the alert source, if any, and checks what it
// returns.
func (h *handler) sourceAlerts(r *http.Request, since, now time.Time) ([]alertJSON, error) {
	if h.alertSource == nil {
		return nil, nil
	}
	list, err := h.alertSource(r.Context(), since, now)
	if err != nil {
		return nil, fmt.Errorf("authadmin: alert source: %w", err)
	}
	out := make([]alertJSON, 0, len(list))
	for _, a := range list {
		if !alertKindPattern.MatchString(a.Kind) || a.FirstAt.IsZero() || a.Message == "" ||
			(a.Severity != severityHigh && a.Severity != severityMedium && a.Severity != severityLow) {
			return nil, fmt.Errorf("authadmin: alert source returned an alert without a valid kind, severity, message, and FirstAt: %+v", a)
		}
		last := a.LastAt
		if last.IsZero() {
			last = a.FirstAt
		}
		out = append(out, alertJSON{
			ID: alertID(a.Kind, "source:"+a.Key, a.FirstAt.UnixMicro()), Kind: a.Kind, Severity: a.Severity,
			Message: a.Message, Count: max(1, a.Count), FirstAt: a.FirstAt.UTC(), LastAt: last.UTC(),
		})
	}
	return out, nil
}

// Alert kinds and severities. Both sets are open: clients must accept
// values they don't know.
const (
	alertTokenReuse   = "token_reuse"
	alertTokenLeaked  = "token_leaked"
	alertPasskeyClone = "passkey_clone_suspected" //nolint:gosec // G101: an alert kind, not a credential
	alertTOTPLocked   = "totp_locked"
	alertBurst        = "failure_burst"
	alertSignupSpike  = "signup_spike"
	alertQuota        = "signup_quota_pressure"
	alertNearExpiry   = "unclaimed_near_expiry"
	alertExport       = "export_started"
	alertExported     = "users_exported"

	severityHigh   = "high"
	severityMedium = "medium"
	severityLow    = "low"

	// maxAlertAgents caps the agent IDs listed in one alert.
	maxAlertAgents = 10
)

// failureKinds are the event kinds that count toward a burst.
var failureKinds = []auth.EventKind{
	auth.EventFactorRejected, auth.EventTokenRejected, auth.EventAttemptThrottled,
	auth.EventAccessDenied, auth.EventFailuresSkipped,
}

// criticalKinds raise an alert each. They're scanned on their own, with
// their own MaxScan budget, so a flood of signups or failures can't use
// up the budget and hide them.
var criticalKinds = []auth.EventKind{
	auth.EventTokenReused, auth.EventTokenLeaked, auth.EventPasskeyCloneSuspected, auth.EventTOTPLocked,
	auth.EventExportStarted, auth.EventUsersExported,
}

// volumeKinds are the high-volume kinds that alerts count: signups and
// failures.
var volumeKinds = append([]auth.EventKind{auth.EventAgentRegistered}, failureKinds...)

// lateWrites is how much later than its At a failure event can be
// written: the service queues failure summaries for up to a minute. The
// scan reads this far past since, so late rows aren't missed.
const lateWrites = 2 * time.Minute

func (h *handler) listAlerts(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	q, err := query(r, "since")
	if err != nil {
		return err
	}
	now := h.svc.Runtime().Now()
	since := now.Add(-h.alerts.Window)
	s, err := one(q, "since")
	if err != nil {
		return err
	}
	if s != "" {
		t, perr := time.Parse(time.RFC3339, s)
		if perr != nil || t.Before(now.Add(-h.alerts.MaxWindow)) {
			return invalid("Set since to an RFC 3339 time within the last %v, for example %s.",
				h.alerts.MaxWindow, now.Add(-time.Hour).UTC().Format(time.RFC3339))
		}
		since = t
	}
	critical, criticalTruncated, err := h.scan(r, since, criticalKinds)
	if err != nil {
		return err
	}
	volume, volumeTruncated, err := h.scan(r, since, volumeKinds)
	if err != nil {
		return err
	}
	evs := slices.Concat(critical, volume)
	slices.SortStableFunc(evs, func(a, b auth.Event) int { return cmp.Compare(a.Seq, b.Seq) })
	truncated := criticalTruncated || volumeTruncated
	alerts := deriveAlerts(evs, h.alerts)
	expiring, agentsTruncated, err := h.nearExpiry(r, now)
	if err != nil {
		return err
	}
	if expiring != nil {
		alerts = append([]alertJSON{*expiring}, alerts...)
	}
	sourced, err := h.sourceAlerts(r, since, now)
	if err != nil {
		return err
	}
	if len(sourced) > 0 {
		alerts = append(sourced, alerts...)
	}
	out := alertListJSON{
		Alerts: alerts, Since: since.UTC(),
		Scanned: len(evs), Truncated: truncated || agentsTruncated,
	}
	h.send(r.Context(), w, out)
	return nil
}

// scan reads events of kinds newest first, back to since, and returns
// those at or after since, oldest first. It reads at most MaxScan events.
func (h *handler) scan(r *http.Request, since time.Time, kinds []auth.EventKind) ([]auth.Event, bool, error) {
	var out []auth.Event
	f := auth.EventFilter{Kinds: kinds, Descending: true, Limit: 1000}
	read := 0
	for {
		f.Limit = min(1000, h.alerts.MaxScan-read)
		page, err := h.svc.Events(r.Context(), f)
		if err != nil {
			return nil, false, err
		}
		read += len(page)
		for i := range page {
			if !page[i].At.Before(since) {
				out = append(out, page[i])
			}
		}
		switch {
		case len(page) < f.Limit:
			slices.Reverse(out)
			return out, false, nil
		case page[len(page)-1].At.Before(since.Add(-lateWrites)):
			slices.Reverse(out)
			return out, false, nil
		case read >= h.alerts.MaxScan:
			slices.Reverse(out)
			return out, true, nil
		}
		f.BeforeSeq = page[len(page)-1].Seq
	}
}

// nearExpiry returns one alert for the unclaimed agents whose claim
// deadline is within ExpiryWarning, or nil. It reads agent state rather
// than events, because events can't say whether an agent is still
// unclaimed. It also reports whether it stopped at MaxAgents.
func (h *handler) nearExpiry(r *http.Request, now time.Time) (*alertJSON, bool, error) {
	var soon []auth.Agent
	f := auth.AgentFilter{Unclaimed: true}
	read := 0
	for read < h.alerts.MaxAgents {
		f.Limit = min(1000, h.alerts.MaxAgents-read)
		page, err := h.svc.Agents(r.Context(), f)
		if err != nil {
			return nil, false, err
		}
		read += len(page)
		for i := range page {
			if !page[i].ClaimBy.IsZero() && page[i].ClaimBy.Sub(now) <= h.alerts.ExpiryWarning {
				soon = append(soon, page[i])
			}
		}
		if len(page) < f.Limit {
			return expiryAlert(soon, now, h.alerts.ExpiryWarning), false, nil
		}
		f.After = page[len(page)-1].ID
	}
	return expiryAlert(soon, now, h.alerts.ExpiryWarning), true, nil
}

func expiryAlert(soon []auth.Agent, now time.Time, warning time.Duration) *alertJSON {
	if len(soon) == 0 {
		return nil
	}
	slices.SortFunc(soon, func(a, b auth.Agent) int { return cmp.Or(a.ClaimBy.Compare(b.ClaimBy), cmp.Compare(a.ID, b.ID)) })
	ids := make([]auth.AgentID, 0, min(len(soon), maxAlertAgents))
	for i := range soon[:min(len(soon), maxAlertAgents)] {
		ids = append(ids, soon[i].ID)
	}
	day := now.UTC().Truncate(24 * time.Hour).Unix()
	return &alertJSON{
		ID: alertID(alertNearExpiry, "", day), Kind: alertNearExpiry, Severity: severityLow,
		Message: fmt.Sprintf("%d unclaimed agents reach their claim deadline within %v and will be deleted. "+
			"Claim the ones you want with their claim codes.", len(soon), warning),
		Count: len(soon), FirstAt: soon[0].ClaimBy.UTC(), LastAt: soon[len(soon)-1].ClaimBy.UTC(), AgentIDs: ids,
	}
}

// deriveAlerts turns events, oldest first, into alerts, newest first.
func deriveAlerts(evs []auth.Event, p AlertPolicy) []alertJSON {
	out := []alertJSON{}
	byClient := map[string][]*auth.Event{}
	byUser := map[auth.UserID][]*auth.Event{}
	var signups, quota []*auth.Event
	for i := range evs {
		e := &evs[i]
		if a, ok := single(e); ok {
			out = append(out, a)
			continue
		}
		if e.Kind == auth.EventAgentRegistered {
			signups = append(signups, e)
			continue
		}
		if e.Kind == auth.EventAccessDenied && e.Reason == auth.ReasonQuotaExceeded {
			quota = append(quota, e)
		}
		if e.Client != "" {
			byClient[e.Client] = append(byClient[e.Client], e)
		}
		if e.User != "" {
			byUser[e.User] = append(byUser[e.User], e)
		}
	}
	for c, list := range byClient {
		for _, b := range bursts(list, p) {
			a := burst(b, "client:"+c, fmt.Sprintf("%d failed attempts from one client within %v.", sum(b), p.BurstWindow))
			a.Client = c
			out = append(out, a)
		}
	}
	for u, list := range byUser {
		for _, b := range bursts(list, p) {
			a := burst(b, "user:"+string(u), fmt.Sprintf("%d failed attempts against one user within %v.", sum(b), p.BurstWindow))
			a.UserID = u
			out = append(out, a)
		}
	}
	spike := p
	spike.BurstWindow, spike.BurstThreshold = p.SignupWindow, p.SignupThreshold
	for _, b := range bursts(signups, spike) {
		a := burst(b, "signups", fmt.Sprintf("%d agents signed themselves up within %v. "+
			"Check the clients in the audit log, and lower the signup quota if it's unwanted.", sum(b), p.SignupWindow))
		a.ID, a.Kind = alertID(alertSignupSpike, "signups", b[0].Seq), alertSignupSpike
		out = append(out, a)
	}
	if len(quota) > 0 {
		a := burst(quota, "quota", fmt.Sprintf("%d signups were refused because the unclaimed-agent quota is full. "+
			"Claim or revoke unclaimed agents, or raise the quota.", sum(quota)))
		a.ID, a.Kind, a.Severity = alertID(alertQuota, "quota", quota[0].Seq), alertQuota, severityHigh
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b alertJSON) int {
		return cmp.Or(b.LastAt.Compare(a.LastAt), cmp.Compare(b.LastSeq, a.LastSeq), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func alertID(kind, key string, first int64) string {
	h := sha256.Sum256([]byte(kind + "\x00" + key + "\x00" + strconv.FormatInt(first, 10)))
	return hex.EncodeToString(h[:8])
}

// single returns the alert that one event raises on its own, if any.
func single(e *auth.Event) (alertJSON, bool) {
	var kind, severity, msg string
	switch e.Kind { //nolint:exhaustive // Other kinds raise no alert on their own.
	case auth.EventTokenReused:
		kind, severity = alertTokenReuse, severityHigh
		msg = fmt.Sprintf("A rotated-out token was reused; %d sessions in its tree were revoked.", e.Count)
	case auth.EventTokenLeaked:
		kind, severity = alertTokenLeaked, severityHigh
		msg = fmt.Sprintf("A secret scanner found a token in public; %d sessions in its tree were revoked. "+
			"Ask the user how it leaked.", e.Count)
	case auth.EventPasskeyCloneSuspected:
		kind, severity = alertPasskeyClone, severityHigh
		msg = "A passkey's signature counter went backwards, which suggests a cloned authenticator."
	case auth.EventTOTPLocked:
		kind, severity, msg = alertTOTPLocked, severityMedium, "TOTP locked after too many failed codes."
	case auth.EventExportStarted:
		kind, severity = alertExport, severityHigh
		msg = "Someone with the database URL and the master key started an export of every sign-in record. " +
			"If nobody on your team did, rotate the master key and the database credentials."
	case auth.EventUsersExported:
		kind, severity = alertExported, severityHigh
		msg = fmt.Sprintf("An export of %d users' sign-in records finished. It holds every credential: "+
			"make sure the file is deleted after the move.", e.Count)
	default:
		return alertJSON{}, false
	}
	return alertJSON{
		ID: alertID(kind, "", e.Seq), Kind: kind, Severity: severity, Message: msg,
		UserID: e.User, AgentID: e.Agent, SessionID: e.Session, Client: e.Client, Source: e.Source, Count: 1,
		FirstAt: e.At.UTC(), LastAt: e.At.UTC(), FirstSeq: e.Seq, LastSeq: e.Seq,
	}, true
}

func burst(b []*auth.Event, key, msg string) alertJSON {
	first, last := b[0], b[len(b)-1]
	return alertJSON{
		ID: alertID(alertBurst, key, first.Seq), Kind: alertBurst, Severity: severityMedium, Message: msg,
		Count: sum(b), FirstAt: first.At.UTC(), LastAt: lastAt(last).UTC(), FirstSeq: first.Seq, LastSeq: last.Seq,
	}
}

// lastAt is when an event's last attempt happened: Until for a summary.
func lastAt(e *auth.Event) time.Time {
	if !e.Until.IsZero() {
		return e.Until
	}
	return e.At
}

// weight is how many attempts an event stands for.
func weight(e *auth.Event) int { return max(1, e.Count) }

func sum(evs []*auth.Event) int {
	n := 0
	for _, e := range evs {
		n += weight(e)
	}
	return n
}

// bursts returns the runs of evs, sorted by At, in which every
// BurstWindow-long window ending at an event holds at least
// BurstThreshold attempts. Each run starts at the first event of the
// window that first reached the threshold.
func bursts(evs []*auth.Event, p AlertPolicy) [][]*auth.Event {
	slices.SortStableFunc(evs, func(a, b *auth.Event) int { return a.At.Compare(b.At) })
	var out [][]*auth.Event
	start, total, runStart := 0, 0, -1
	for end, e := range evs {
		total += weight(e)
		for e.At.Sub(evs[start].At) > p.BurstWindow {
			total -= weight(evs[start])
			start++
		}
		hot := total >= p.BurstThreshold
		switch {
		case hot && runStart < 0:
			runStart = start
		case !hot && runStart >= 0:
			out = append(out, evs[runStart:end])
			runStart, start, total = -1, end, weight(e)
		}
	}
	if runStart >= 0 {
		out = append(out, evs[runStart:])
	}
	return out
}
