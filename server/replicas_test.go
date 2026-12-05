package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
)

// These tests run two servers on one Postgres, as two replicas behind a
// load balancer do. Each replica is in-process, with its own pool, cache,
// watcher, deliverer, and audit writer, the way `serve` wires them.

// replica is one server on a shared database.
type replica struct {
	*v1Server
	// appName is the replica's application_name, which names its
	// connections in pg_stat_activity.
	appName string
	start   func()
	stop    func()
}

// newReplica builds a server on dbURL without starting its background
// work; start starts it, and stop stops it as a crash of the process
// would end it: the background work and the HTTP server end, and the
// pool closes. Both run at most once.
func newReplica(t *testing.T, dbURL, name string, more ...string) *replica {
	t.Helper()
	ctx := t.Context()
	appName := name + "_" + searchPath(t, dbURL)
	dbURL += "&application_name=" + url.QueryEscape(appName)
	cfg, err := loadConfig(Env{Environ: serveEnv(dbURL, more...), ReadFile: files{}.read, Getuid: func() int { return 1 }}, nil, modeServe)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	d, closeDeps, err := openDeps(ctx, cfg, modeServe, Env{}, log, openOptions{migrate: "auto", wait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	a, err := build(cfg, modeServe, d, log)
	if err != nil {
		closeDeps()
		t.Fatal(err)
	}
	_, raw, err := d.db.createAppKey(ctx, name, time.Now())
	if err != nil {
		closeDeps()
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.mux)
	bgCtx, cancel := context.WithCancel(context.Background())
	var bg sync.WaitGroup
	started := false
	var runDone <-chan struct{}
	r := &replica{v1Server: &v1Server{a: a, key: raw, url: srv.URL}, appName: appName}
	r.start = sync.OnceFunc(func() {
		started = true
		runDone = runService(bgCtx, a.svc)
		for _, f := range d.background {
			bg.Go(func() { f(bgCtx) })
		}
	})
	r.stop = sync.OnceFunc(func() {
		// Streams never end by themselves; serve ends them the same way.
		d.events.closeAll()
		srv.CloseClientConnections()
		srv.Close()
		cancel()
		bg.Wait()
		if started {
			<-runDone
		}
		closeDeps()
	})
	t.Cleanup(r.stop)
	return r
}

// searchPath returns the schema that postgresURL put in dbURL.
func searchPath(t *testing.T, dbURL string) string {
	t.Helper()
	u, err := url.Parse(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("search_path")
}

// cache returns the replica's cache, which a Postgres server has by
// default.
func (r *replica) cache(t *testing.T) cachestore.Store {
	t.Helper()
	c, ok := r.a.deps.store.(cachestore.Store)
	if !ok {
		t.Fatalf("the replica's store is %T, not a cache", r.a.deps.store)
	}
	return c
}

// waitUntil polls cond every 5 ms and returns how long it took to hold,
// or fails after within.
func waitUntil(t *testing.T, within time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > within {
			t.Fatalf("%s: not within %v", what, within)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// adminPool connects to the shared database outside both replicas, to
// read and cut their connections.
func adminPool(t *testing.T, dbURL string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(t.Context(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// delivery is one webhook request the fake app received.
type delivery struct {
	replica string // the URL path: which replica sent it
	id      string // webhook-id
	agent   string
}

// webhookApp is the app's webhook endpoint for several replicas. Each
// replica posts to its own path, so the app knows who sent what. It
// records how many deliveries overlap in time.
type webhookApp struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []delivery
	// inflight and overlaps count concurrent deliveries.
	inflight, overlaps int
	// hold, when set, decides whether a delivery waits for release
	// before it answers.
	hold    func(d delivery) bool
	held    chan delivery
	release chan struct{}
}

func newWebhookApp(t *testing.T) *webhookApp {
	t.Helper()
	w := &webhookApp{held: make(chan delivery, 16), release: make(chan struct{})}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var ev webhookEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("webhook body: %v", err)
		}
		d := delivery{replica: strings.TrimPrefix(r.URL.Path, "/"), id: r.Header.Get("Webhook-Id"), agent: ev.Agent}
		w.mu.Lock()
		w.got = append(w.got, d)
		w.inflight++
		if w.inflight > 1 {
			w.overlaps++
		}
		hold := w.hold != nil && w.hold(d)
		w.mu.Unlock()
		defer func() {
			w.mu.Lock()
			w.inflight--
			w.mu.Unlock()
		}()
		if hold {
			w.held <- d
			select {
			case <-w.release:
			case <-r.Context().Done():
				return
			}
		} else {
			// Long enough that a second replica delivering at the same
			// time would overlap.
			time.Sleep(5 * time.Millisecond)
		}
		rw.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *webhookApp) deliveries() []delivery {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]delivery(nil), w.got...)
}

func (w *webhookApp) overlapCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.overlaps
}

// newAgents creates n agents for usr_ada, alternating between the
// replicas, and returns their IDs.
func newAgents(t *testing.T, n int, rs ...*replica) []string {
	t.Helper()
	ctx := t.Context()
	_, human, err := rs[0].a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, n)
	for i := range n {
		ag, err := rs[i%len(rs)].a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, string(ag.ID))
	}
	return ids
}

// TestReplicasDeliverEachWebhookOnce runs two delivering replicas and
// checks that each event reaches the app once, and that the replicas
// never deliver at the same time.
func TestReplicasDeliverEachWebhookOnce(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	app := newWebhookApp(t)
	a := newReplica(t, dbURL, "a", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/a")
	b := newReplica(t, dbURL, "b", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/b")
	a.start()
	b.start()
	waitUntil(t, 10*time.Second, "the webhook cursor", func() bool {
		_, ok, err := a.a.deps.db.readWebhookCursor(t.Context())
		return err == nil && ok
	})
	// Events arrive in rounds, so both replicas get turns at the cursor.
	var want []string
	for range 5 {
		want = append(want, newAgents(t, 6, a, b)...)
		time.Sleep(300 * time.Millisecond)
	}
	waitUntil(t, 20*time.Second, "every event delivered", func() bool {
		seen := map[string]bool{}
		for _, d := range app.deliveries() {
			seen[d.agent] = true
		}
		return len(seen) >= len(want)
	})
	// Two more ticks of each deliverer, to catch a second delivery.
	time.Sleep(2*webhookTick + 500*time.Millisecond)
	ids := map[string]int{}
	byReplica := map[string]int{}
	for _, d := range app.deliveries() {
		ids[d.id]++
		byReplica[d.replica]++
	}
	for id, n := range ids {
		if n != 1 {
			t.Errorf("%s was delivered %d times", id, n)
		}
	}
	if len(ids) != len(want) {
		t.Errorf("delivered %d events, want %d", len(ids), len(want))
	}
	if n := app.overlapCount(); n != 0 {
		t.Errorf("the replicas delivered at the same time %d times", n)
	}
	t.Logf("deliveries by replica: %v", byReplica)
}

// TestAWebhookSurvivesAReplicaStoppingMidDelivery stops the replica that
// is delivering while the app holds its request. The other replica
// waits while the first holds the cursor, then delivers the event.
func TestAWebhookSurvivesAReplicaStoppingMidDelivery(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	app := newWebhookApp(t)
	app.hold = func(d delivery) bool { return d.replica == "a" }
	a := newReplica(t, dbURL, "a", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/a")
	b := newReplica(t, dbURL, "b", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/b")
	if err := a.a.deps.db.ensureWebhookCursor(t.Context()); err != nil {
		t.Fatal(err)
	}
	agent := newAgents(t, 1, a)[0]
	a.start()
	var first delivery
	select {
	case first = <-app.held:
	case <-time.After(10 * time.Second):
		t.Fatal("replica a didn't start delivering")
	}
	if first.agent != agent {
		t.Fatalf("replica a delivered %+v, want agent %s", first, agent)
	}
	// While a holds the cursor, b skips it.
	b.start()
	time.Sleep(2*webhookTick + 500*time.Millisecond)
	for _, d := range app.deliveries() {
		if d.replica == "b" {
			t.Fatalf("replica b delivered while replica a held the cursor: %+v", d)
		}
	}
	a.stop()
	waitUntil(t, 10*time.Second, "replica b delivering the event", func() bool {
		for _, d := range app.deliveries() {
			if d.replica == "b" && d.id == first.id {
				return true
			}
		}
		return false
	})
	time.Sleep(2*webhookTick + 500*time.Millisecond)
	fromB := 0
	for _, d := range app.deliveries() {
		if d.replica == "b" {
			fromB++
			if d.id != first.id {
				t.Errorf("replica b delivered another event: %+v", d)
			}
		}
	}
	if fromB != 1 {
		t.Errorf("replica b delivered the event %d times", fromB)
	}
	c, _, err := b.a.deps.db.readWebhookCursor(t.Context())
	if err != nil || c.attempts != 0 || !c.failingSince.IsZero() {
		t.Errorf("cursor after the takeover: %+v, %v", c, err)
	}
}

// TestAReplicaThatLosesTheCursorStopsDelivering cuts the database
// connection of the replica that is delivering a batch, as a network
// failure or idle_in_transaction_session_timeout does. Its row lock goes
// with the connection, so the other replica delivers the batch; the
// first must then send nothing more, or both replicas deliver at once.
func TestAReplicaThatLosesTheCursorStopsDelivering(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	app := newWebhookApp(t)
	var once sync.Once
	app.hold = func(d delivery) bool {
		hold := false
		if d.replica == "a" {
			once.Do(func() { hold = true })
		}
		return hold
	}
	a := newReplica(t, dbURL, "a", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/a")
	b := newReplica(t, dbURL, "b", "TENSILE_AUTH_WEBHOOKS__URL="+app.srv.URL+"/b")
	if err := a.a.deps.db.ensureWebhookCursor(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Three events, so replica a's first batch holds all of them.
	want := newAgents(t, 3, a)
	a.start()
	select {
	case <-app.held:
	case <-time.After(10 * time.Second):
		t.Fatal("replica a didn't start delivering")
	}
	b.start()
	admin := adminPool(t, dbURL)
	tag, err := admin.Exec(t.Context(),
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND state = 'idle in transaction'", a.appName)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("cutting replica a's connection: %v, %d rows", err, tag.RowsAffected())
	}
	waitUntil(t, 10*time.Second, "replica b delivering the batch", func() bool {
		seen := map[string]bool{}
		for _, d := range app.deliveries() {
			if d.replica == "b" {
				seen[d.agent] = true
			}
		}
		return len(seen) == len(want)
	})
	// The app answers replica a's request only now. Replica a no longer
	// holds the cursor, so it must not send the rest of its batch.
	close(app.release)
	time.Sleep(2*webhookTick + 500*time.Millisecond)
	fromA := 0
	for _, d := range app.deliveries() {
		if d.replica == "a" {
			fromA++
		}
	}
	if fromA != 1 {
		t.Errorf("replica a sent %d deliveries after losing the cursor mid-batch; want only the 1 in flight", fromA)
	}
}

// openReadyStream opens an event stream on r once its watcher listens.
func openReadyStream(t *testing.T, r *replica) <-chan string {
	t.Helper()
	var lines <-chan string
	waitUntil(t, 10*time.Second, "the stream opening", func() bool {
		var status int
		status, lines = r.openStream(t, r.key)
		return status == http.StatusOK
	})
	waitEvent(t, lines, "ready", time.Second)
	return lines
}

// TestARevocationOnOneReplicaReachesStreamsOnAnother revokes a session
// on replica a and checks that a stream on replica b hears it, through
// Postgres notifications; and that b's streams end, and new ones are
// refused, while b's watcher can't listen.
func TestARevocationOnOneReplicaReachesStreamsOnAnother(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	a := newReplica(t, dbURL, "a")
	b := newReplica(t, dbURL, "b")
	a.start()
	b.start()
	ctx := t.Context()
	revokeOnA := func() {
		t.Helper()
		_, p, err := a.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.a.svc.Revoke(ctx, p.Session); err != nil {
			t.Fatal(err)
		}
	}

	lines := openReadyStream(t, b)
	start := time.Now()
	revokeOnA()
	waitEvent(t, lines, "invalidate", 100*time.Millisecond)
	t.Logf("a revocation on replica a reached a stream on replica b in %v", time.Since(start))

	// Cut b's listening connection: its stream ends, and a new one is
	// refused until the watcher listens again.
	admin := adminPool(t, dbURL)
	tag, err := admin.Exec(ctx,
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND query LIKE 'LISTEN%'", b.appName)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("cutting replica b's watcher: %v, %d rows", err, tag.RowsAffected())
	}
	deadline := time.After(5 * time.Second)
	for open := true; open; {
		select {
		case _, open = <-lines:
		case <-deadline:
			t.Fatal("the stream on replica b didn't end when its watcher went down")
		}
	}
	// The watcher waits at least 100 ms before it reconnects.
	status, body := b.openStream(t, b.key)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("a stream on replica b while its watcher is down: %d", status)
	}
	var text strings.Builder
	for l := range body {
		text.WriteString(l)
	}
	if !strings.Contains(text.String(), `"unavailable"`) {
		t.Errorf("the refusal: %s", text.String())
	}
	if !b.cache(t).Bypassed() {
		t.Error("replica b's cache is on while its watcher is down")
	}

	// Once it listens again, streams on b hear a's revocations again.
	lines = openReadyStream(t, b)
	revokeOnA()
	waitEvent(t, lines, "invalidate", 100*time.Millisecond)
}

// TestARevocationOnOneReplicaReachesAnotherReplicasCache caches a
// session on replica b, revokes it on replica a, and checks that b
// refuses it within the 100 ms that invariant 21 allows.
func TestARevocationOnOneReplicaReachesAnotherReplicasCache(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	a := newReplica(t, dbURL, "a")
	b := newReplica(t, dbURL, "b")
	a.start()
	b.start()
	ctx := t.Context()
	cache := b.cache(t)
	waitUntil(t, 10*time.Second, "replica b's watcher listening", func() bool { return !cache.Bypassed() })

	tok, p, err := a.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"credential": map[string]string{"cookie": tok.Reveal()}, "request": map[string]string{"url": appOrigin + "/"}}
	if got := b.check(t, req); !got.Allowed {
		t.Fatalf("check on replica b before the revocation: %+v", got)
	}
	if cache.Len() == 0 {
		t.Fatal("replica b didn't cache the session")
	}
	if got := b.check(t, req); !got.Allowed {
		t.Fatalf("cached check on replica b: %+v", got)
	}
	if err := a.a.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	took := waitUntil(t, 5*time.Second, "replica b refusing the revoked session", func() bool {
		return !b.check(t, req).Allowed
	})
	t.Logf("a revocation on replica a reached replica b's cache in %v", took)
	if took > 100*time.Millisecond {
		t.Errorf("the revocation took %v to reach replica b; the bound is 100 ms", took)
	}
	if got := b.check(t, req); got.Allowed || got.Problem == nil {
		t.Errorf("check on replica b after the revocation: %+v", got)
	}
}

// TestACacheIsBypassedUntilItsWatcherListens checks that a replica
// serves no cached lookup, and isn't ready, before its watcher listens:
// until then, it would miss another replica's revocation.
func TestACacheIsBypassedUntilItsWatcherListens(t *testing.T) {
	t.Parallel()
	r := newReplica(t, postgresURL(t), "a")
	ctx := t.Context()
	o := newOps(slog.New(slog.DiscardHandler))
	for _, c := range r.a.deps.ready {
		o.add(c.name, c.check)
	}
	cache := r.cache(t)
	if !cache.Bypassed() {
		t.Error("the cache is on before its watcher started")
	}
	if failed := o.ready(ctx); failed["cache_watcher"] == "" {
		t.Errorf("ready before the watcher started: %v", failed)
	}
	r.start()
	waitUntil(t, 10*time.Second, "the watcher listening", func() bool { return !cache.Bypassed() })
	if failed := o.ready(ctx); len(failed) != 0 {
		t.Errorf("not ready once the watcher listens: %v", failed)
	}
}

// TestADecisionOnOneReplicaWakesAWaitOnAnother holds an agent's waiting
// check on replica b and approves on replica a: b's poll of the shared
// store finds the decision within 2 seconds, and the check is allowed.
// Both replicas run with the cache, as a Postgres server does by default.
func TestADecisionOnOneReplicaWakesAWaitOnAnother(t *testing.T) {
	t.Parallel()
	dbURL := postgresURL(t)
	a := newReplica(t, dbURL, "a")
	b := newReplica(t, dbURL, "b")
	a.start()
	b.start()
	a.cache(t)
	b.cache(t)
	onA, _ := newWaitFixture(t, a.v1Server, "wait=60")
	onB := *onA
	onB.s = b.v1Server
	got := onB.retry(t.Context(), "wait=30")
	waitUntilOpen(t, b.v1Server, 1)
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	onA.approve(t, onA.f.human)
	r := await(t, got, 5*time.Second)
	took := time.Since(start)
	if !r.answer.Allowed {
		t.Fatalf("the wait on replica b after the grant on replica a: %+v", r.answer)
	}
	// The poll runs every 2 seconds; allow the redeem's own time on top.
	if took > 2500*time.Millisecond {
		t.Fatalf("the grant on replica a woke the wait on replica b after %v", took)
	}
	t.Logf("a grant on replica a woke a wait on replica b in %v", took)
}
