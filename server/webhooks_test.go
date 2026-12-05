package server

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// testDeliverer returns the server's deliverer with a clock the test
// moves.
func testDeliverer(t *testing.T, s *v1Server, url string) (*deliverer, *atomic.Int64) {
	t.Helper()
	var offset atomic.Int64
	return &deliverer{
		db: s.a.deps.db, store: s.a.deps.store, svc: s.a.svc, url: url, out: s.a.deps.outbound(), log: s.a.log,
		now: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) },
	}, &offset
}

func TestWebhooksAreSignedRetriedAndSentAfterCommit(t *testing.T) {
	t.Parallel()
	app := newFakeApp(t)
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL)
	ctx := t.Context()
	secrets := s.a.deps.keys.webhookSecrets(time.Now())
	d, offset := testDeliverer(t, s, app.srv.URL)
	ok := func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) }
	fail := func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusInternalServerError) }
	app.set(ok)

	// Events from before webhooks were on aren't sent.
	_, human, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "old"}); err != nil {
		t.Fatal(err)
	}
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, bodies := app.calls(); len(bodies) != 0 {
		t.Fatalf("sent the past: %s", bodies)
	}

	a, err := s.a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "new"})
	if err != nil {
		t.Fatal(err)
	}
	app.set(fail)
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	// Before the backoff passes, nothing is sent again.
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	_, bodies := app.calls()
	if len(bodies) != 1 {
		t.Fatalf("deliveries during the backoff: %d", len(bodies))
	}
	app.set(ok)
	offset.Store(int64(2 * time.Second))
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	headers, bodies := app.calls()
	if len(bodies) != 2 {
		t.Fatalf("deliveries after the backoff: %d", len(bodies))
	}
	// The retry is the same message, signed.
	if headers[0].Get("Webhook-Id") != headers[1].Get("Webhook-Id") {
		t.Errorf("a retry changed webhook-id: %q, %q", headers[0].Get("Webhook-Id"), headers[1].Get("Webhook-Id"))
	}
	for i := range bodies {
		if err = verifyWebhook(headers[i], headers[i].Get("Webhook-Id"), bodies[i], secrets, time.Now()); err != nil {
			t.Errorf("delivery %d isn't signed: %v", i, err)
		}
	}
	var ev webhookEvent
	if err = json.Unmarshal(bodies[1], &ev); err != nil || ev.Type != "agent.created" || ev.Agent != string(a.ID) || ev.User != "usr_ada" {
		t.Errorf("event: %s", bodies[1])
	}
	// Once delivered, it isn't sent again.
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, bodies := app.calls(); len(bodies) != 2 {
		t.Errorf("delivered twice: %d", len(bodies))
	}
}

func TestAWebhookIsSkippedAfter72Hours(t *testing.T) {
	t.Parallel()
	app := newFakeApp(t)
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL)
	ctx := t.Context()
	d, offset := testDeliverer(t, s, app.srv.URL)
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) })
	if err := d.step(ctx); err != nil {
		t.Fatal(err)
	}
	_, human, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "doomed"}); err != nil {
		t.Fatal(err)
	}
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusBadGateway) })
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	offset.Store(int64(webhookGiveUp + time.Hour))
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	second, err := s.a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "next"})
	if err != nil {
		t.Fatal(err)
	}
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) })
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	_, bodies := app.calls()
	var ev webhookEvent
	if err = json.Unmarshal(bodies[len(bodies)-1], &ev); err != nil || ev.Agent != string(second.ID) {
		t.Errorf("after skipping, the last delivery is %s, want the next agent", bodies[len(bodies)-1])
	}
	// The skip is in the audit log, and the admin API raises it.
	if err = s.a.deps.db.grantAdmin(ctx, "usr_root", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	skipped := webhookAlertKinds(t, s, multiSession(t, s, "usr_root"))["webhook_skipped"]
	if len(skipped) != 1 || skipped[0]["count"] != 1.0 || skipped[0]["severity"] != "high" {
		t.Errorf("webhook_skipped alerts = %v", skipped)
	}
}

// webhookAlertKinds reads GET /admin/v1/alerts as an administrator and
// returns the alerts by kind.
func webhookAlertKinds(t *testing.T, s *v1Server, cookie string) map[string][]map[string]any {
	t.Helper()
	status, body := s.sendAs(t, "GET", "/admin/v1/alerts", cookie, "")
	if status != http.StatusOK {
		t.Fatalf("GET /admin/v1/alerts = %d %s", status, body)
	}
	var out struct {
		Alerts []map[string]any `json:"alerts"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	kinds := map[string][]map[string]any{}
	for _, a := range out.Alerts {
		k, ok := a["kind"].(string)
		if !ok {
			t.Fatalf("an alert without a kind: %v", a)
		}
		kinds[k] = append(kinds[k], a)
	}
	return kinds
}

func TestALateWebhookRaisesAnAdminAlert(t *testing.T) {
	t.Parallel()
	app := newFakeApp(t)
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL)
	ctx := t.Context()
	if err := s.a.deps.db.grantAdmin(ctx, "usr_root", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	admin := multiSession(t, s, "usr_root")
	d, offset := testDeliverer(t, s, app.srv.URL)
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) })
	if err := d.step(ctx); err != nil {
		t.Fatal(err)
	}
	_, human, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "late"}); err != nil {
		t.Fatal(err)
	}

	// The first failure happened 20 minutes ago.
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusServiceUnavailable) })
	offset.Store(int64(-20 * time.Minute))
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	c, ok, err := s.a.deps.db.readWebhookCursor(ctx)
	if err != nil || !ok || c.failingSince.IsZero() {
		t.Fatalf("cursor after a failure: %+v, %v, %v", c, ok, err)
	}
	// Under 15 minutes it isn't late; at 15 it is.
	source := webhookAlerts(s.a.deps.db, s.a.svc)
	for _, tc := range []struct {
		age  time.Duration
		late bool
	}{{14*time.Minute + 59*time.Second, false}, {webhookLate, true}} {
		got, serr := source(ctx, c.failingSince.Add(-time.Hour), c.failingSince.Add(tc.age))
		if serr != nil {
			t.Fatal(serr)
		}
		if (len(got) == 1 && got[0].Kind == "webhook_late") != tc.late {
			t.Errorf("after failing for %v: alerts %+v, want late %v", tc.age, got, tc.late)
		}
	}
	// The admin API raises it.
	late := webhookAlertKinds(t, s, admin)["webhook_late"]
	if len(late) != 1 || late[0]["severity"] != "high" || late[0]["count"] != 1.0 {
		t.Fatalf("webhook_late alerts after 20 minutes = %v", late)
	}

	// Once a delivery succeeds, the alert ends.
	app.set(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusNoContent) })
	offset.Store(int64(time.Hour))
	if err = d.step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := webhookAlertKinds(t, s, admin); len(got["webhook_late"]) != 0 {
		t.Fatalf("a delivered webhook still raises %v", got["webhook_late"])
	}
}
