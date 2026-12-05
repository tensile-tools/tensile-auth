package authadmin_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
)

func (e *env) record(evs ...auth.Event) {
	e.t.Helper()
	for i := range evs {
		if err := e.store.RecordEvent(e.t.Context(), evs[i]); err != nil {
			e.t.Fatal(err)
		}
	}
}

func alertsByKind(t *testing.T, r *response) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	for _, a := range list(t, r.body["alerts"]) {
		kind := str(t, a["kind"])
		out[kind] = append(out[kind], a)
	}
	return out
}

func TestAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	// A token reused after its grace window revokes the tree and records
	// token_reused.
	old, _ := e.human("victim")
	if _, err := e.svc.Rotate(ctx, old.Reveal()); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	if _, err := e.svc.Authenticate(ctx, old.Reveal()); err == nil {
		t.Fatal("a reused token authenticated")
	}
	now := e.clock.Now()
	e.record(
		auth.Event{Kind: auth.EventPasskeyCloneSuspected, At: now, User: "u1", Factor: "cred"},
		auth.Event{Kind: auth.EventTOTPLocked, At: now, User: "u1"},
		auth.Event{Kind: auth.EventTokenLeaked, At: now, User: "u1", Count: 2, Source: "https://example.com/gist"},
		// Too old for the default 24-hour scan.
		auth.Event{Kind: auth.EventTOTPLocked, At: now.Add(-25 * time.Hour), User: "u2"},
	)
	// A burst from one client: 15 attempts plus a summary of 10, all
	// within 5 minutes, then a quiet hour and 3 more.
	for i := range 15 {
		e.record(auth.Event{Kind: auth.EventFactorRejected, At: now.Add(time.Duration(i) * time.Second), Client: "203.0.113.9", Count: 1})
	}
	e.record(auth.Event{
		Kind: auth.EventFailuresSkipped, At: now.Add(time.Minute), Until: now.Add(2 * time.Minute),
		Client: "203.0.113.9", Count: 10,
	})
	for i := range 3 {
		e.record(auth.Event{Kind: auth.EventFactorRejected, At: now.Add(time.Hour + time.Duration(i)*time.Second), Client: "203.0.113.9", Count: 1})
	}
	// 19 failures against one user stay below the threshold of 20.
	for i := range 19 {
		e.record(auth.Event{Kind: auth.EventTokenRejected, At: now.Add(time.Duration(i) * time.Second), User: "quiet", Count: 1})
	}
	e.clock.Advance(2 * time.Hour)

	r := e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")
	got := alertsByKind(t, r)
	if reuse := got["token_reuse"]; len(reuse) != 1 || reuse[0]["user_id"] != "victim" || reuse[0]["severity"] != "high" {
		t.Fatalf("token_reuse alerts = %v", reuse)
	}
	if l := got["token_leaked"]; len(l) != 1 || l[0]["source"] != "https://example.com/gist" || l[0]["severity"] != "high" {
		t.Fatalf("token_leaked alerts = %v", l)
	}
	if c := got["passkey_clone_suspected"]; len(c) != 1 || c[0]["user_id"] != "u1" {
		t.Fatalf("passkey_clone_suspected alerts = %v", c)
	}
	if l := got["totp_locked"]; len(l) != 1 || l[0]["user_id"] != "u1" {
		t.Fatalf("totp_locked alerts = %v, want only u1's", l)
	}
	b := got["failure_burst"]
	if len(b) != 1 || b[0]["client"] != "203.0.113.9" || b[0]["count"] != 25.0 ||
		b[0]["last_at"] != now.Add(2*time.Minute).Format(time.RFC3339) {
		t.Fatalf("failure_burst alerts = %v, want one of 25 from 203.0.113.9", b)
	}
	if r.body["truncated"] != false {
		t.Fatalf("truncated = %v", r.body["truncated"])
	}
	// Alert IDs are stable across requests.
	again := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, ""))
	if again["failure_burst"][0]["id"] != b[0]["id"] {
		t.Fatal("alert IDs changed between requests")
	}
	// since reaches back further.
	since := now.Add(-26 * time.Hour).Format(time.RFC3339)
	older := alertsByKind(t, e.expect("GET", "/v1/alerts?since="+since, e.admin, http.StatusOK, ""))
	if len(older["totp_locked"]) != 2 {
		t.Fatalf("totp_locked alerts since %s = %v, want 2", since, older["totp_locked"])
	}
}

func TestSignupSpikeAndQuotaAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := e.clock.Now()
	// 49 signups within 10 minutes stay below the spike threshold of 50...
	for i := range 49 {
		e.record(auth.Event{Kind: auth.EventAgentRegistered, At: now.Add(time.Duration(i) * time.Second), Client: "c"})
	}
	e.clock.Advance(time.Hour)
	if got := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")); len(got["signup_spike"]) != 0 {
		t.Fatalf("49 signups raised %v", got["signup_spike"])
	}
	// ...and 60 from many clients cross it, even though no client alone does.
	later := e.clock.Now()
	for i := range 60 {
		e.record(auth.Event{Kind: auth.EventAgentRegistered, At: later.Add(time.Duration(i) * time.Second), Client: "c" + string(rune('a'+i%26))})
	}
	// Signups refused because the quota is full raise their own alert.
	for i := range 3 {
		e.record(auth.Event{
			Kind: auth.EventAccessDenied, At: later.Add(time.Duration(i) * time.Second),
			Action: "agent.register", Reason: auth.ReasonQuotaExceeded, Count: 1,
		})
	}
	got := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, ""))
	if s := got["signup_spike"]; len(s) != 1 || s[0]["count"] != 60.0 || s[0]["severity"] != "medium" {
		t.Fatalf("signup_spike alerts = %v, want one of 60", s)
	}
	if q := got["signup_quota_pressure"]; len(q) != 1 || q[0]["count"] != 3.0 || q[0]["severity"] != "high" {
		t.Fatalf("signup_quota_pressure alerts = %v, want one of 3", q)
	}
}

func TestUnclaimedNearExpiryAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	soon, err := e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Expiring", Type: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	// None is close to its deadline yet.
	if got := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")); len(got["unclaimed_near_expiry"]) != 0 {
		t.Fatalf("a fresh agent raised %v", got["unclaimed_near_expiry"])
	}
	// Six and a half days later the first agent has half a day left; a
	// second, newer one doesn't count, and a claimed agent never does.
	claimed, err := e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Claimed", Type: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(6*24*time.Hour + 12*time.Hour)
	if _, err = e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "New", Type: "claude-code"}); err != nil {
		t.Fatal(err)
	}
	_, claimer, err := e.svc.StartSession(t.Context(), "owner", auth.StartOptions{
		Scopes: []string{"read"},
		Proofs: []auth.Proof{{User: "owner", Method: auth.MethodPasskey, Factor: "passkey:1", At: e.clock.Now(), UserVerified: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.svc.ClaimAgent(t.Context(), claimer, claimed.ClaimCode.Reveal(), auth.ClaimSpec{Scopes: []string{"read"}}); err != nil {
		t.Fatalf("ClaimAgent: %v", err)
	}
	r := e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")
	a := alertsByKind(t, r)["unclaimed_near_expiry"]
	if len(a) != 1 || a[0]["count"] != 1.0 || a[0]["severity"] != "low" ||
		a[0]["first_at"] != soon.Agent.ClaimBy.UTC().Format(time.RFC3339) || a[0]["first_seq"] != nil {
		t.Fatalf("unclaimed_near_expiry alerts = %v", a)
	}
	ids, ok := a[0]["agent_ids"].([]any)
	if !ok || len(ids) != 1 || ids[0] != string(soon.Agent.ID) {
		t.Fatalf("agent_ids = %v, want [%s]", ids, soon.Agent.ID)
	}
}

func TestFloodsCantHideCriticalAlerts(t *testing.T) {
	t.Parallel()
	p := authadmin.DefaultAlertPolicy()
	p.MaxScan = 100
	e := newEnv(t, authadmin.WithAlertPolicy(p))
	now := e.clock.Now()
	// A leaked token, then a flood of signups and failures after it, more
	// than the scan budget.
	e.record(auth.Event{Kind: auth.EventTokenLeaked, At: now, User: "u1", Count: 1, Source: "https://example.com/x"})
	for i := range 300 {
		at := now.Add(time.Duration(i+1) * time.Second)
		e.record(
			auth.Event{Kind: auth.EventAgentRegistered, At: at, Client: "flood"},
			auth.Event{Kind: auth.EventFactorRejected, At: at, Client: "flood", Count: 1},
		)
	}
	e.clock.Advance(time.Hour)
	r := e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")
	if l := alertsByKind(t, r)["token_leaked"]; len(l) != 1 {
		t.Fatalf("token_leaked alerts after a flood = %v, want 1", l)
	}
	if r.body["truncated"] != true {
		t.Fatal("the flood's scan stopped at its budget without saying so")
	}
}

func TestExportsRaiseAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := e.clock.Now()
	e.record(
		auth.Event{Kind: auth.EventExportStarted, At: now, Source: "cli", Detail: "passphrase"},
		auth.Event{Kind: auth.EventUsersExported, At: now, Source: "cli", Count: 42, Detail: "passphrase"},
	)
	got := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, ""))
	if s := got["export_started"]; len(s) != 1 || s[0]["severity"] != "high" || s[0]["source"] != "cli" {
		t.Fatalf("export_started alerts = %v", s)
	}
	if d := got["users_exported"]; len(d) != 1 || d[0]["severity"] != "high" || !strings.Contains(fmt.Sprint(d[0]["message"]), "42 users") {
		t.Fatalf("users_exported alerts = %v", d)
	}
}

func TestAlertSourceAddsAlerts(t *testing.T) {
	t.Parallel()
	var since, now time.Time
	var answer []authadmin.Alert
	var fail error
	e := newEnv(t, authadmin.WithAlertSource(func(_ context.Context, s, n time.Time) ([]authadmin.Alert, error) {
		since, now = s, n
		return answer, fail
	}))
	failing := e.clock.Now().Add(-20 * time.Minute)
	answer = []authadmin.Alert{{
		Kind: "webhook_late", Severity: "high", Message: "Webhooks have failed for 20 minutes.", FirstAt: failing,
	}}
	r := e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, "")
	a := alertsByKind(t, r)["webhook_late"]
	if len(a) != 1 || a[0]["severity"] != "high" || a[0]["count"] != 1.0 ||
		a[0]["first_at"] != failing.UTC().Format(time.RFC3339) || a[0]["last_at"] != a[0]["first_at"] {
		t.Fatalf("webhook_late alerts = %v", a)
	}
	if !now.Equal(e.clock.Now()) || !since.Equal(now.Add(-24*time.Hour)) {
		t.Errorf("the source got since %v and now %v, want the scan's start and the service's time", since, now)
	}
	// The ID stays the same while the condition lasts.
	again := alertsByKind(t, e.expect("GET", "/v1/alerts", e.admin, http.StatusOK, ""))["webhook_late"]
	if len(again) != 1 || again[0]["id"] != a[0]["id"] {
		t.Errorf("the alert's ID changed: %v, then %v", a, again)
	}

	// A source that fails, or returns an alert without a valid kind or
	// severity, fails the request rather than hiding the alert.
	for _, bad := range []authadmin.Alert{
		{Kind: "Webhook Late", Severity: "high", Message: "m", FirstAt: failing},
		{Kind: "webhook_late", Severity: "urgent", Message: "m", FirstAt: failing},
		{Kind: "webhook_late", Severity: "high", Message: "m"},
	} {
		answer = []authadmin.Alert{bad}
		e.expect("GET", "/v1/alerts", e.admin, http.StatusServiceUnavailable, "unavailable")
	}
	answer, fail = nil, errors.New("database down")
	e.expect("GET", "/v1/alerts", e.admin, http.StatusServiceUnavailable, "unavailable")
}
