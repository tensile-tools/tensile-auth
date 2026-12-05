package pgstore_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/storetest"
)

// envURL names the variable that points the tests at a Postgres server.
// Tests skip when it is unset; `just test-pg` starts a server and sets it.
const envURL = "TENSILE_AUTH_PG_URL"

// newPool returns a pool whose connections use a fresh, empty schema that
// is dropped when the test ends, so tests can run in parallel.
func newPool(tb testing.TB) *pgxpool.Pool {
	tb.Helper()
	url := os.Getenv(envURL)
	if url == "" {
		tb.Skipf("%s is not set; run `just test-pg` to test against Postgres", envURL)
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		tb.Fatal(err)
	}
	var b [6]byte
	if _, err = rand.Read(b[:]); err != nil {
		tb.Fatal(err)
	}
	schema := "t_" + hex.EncodeToString(b[:])
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		tb.Fatal(err)
	}
	pool := schemaPool(tb, schema)
	tb.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			tb.Errorf("dropping schema %s: %v", schema, err)
		}
		admin.Close()
	})
	return pool
}

// schemaPool returns a pool whose connections use an existing schema. An
// optional application name lets a test find its own connections.
func schemaPool(tb testing.TB, schema string, appName ...string) *pgxpool.Pool {
	tb.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv(envURL))
	if err != nil {
		tb.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	if len(appName) > 0 {
		cfg.ConnConfig.RuntimeParams["application_name"] = appName[0]
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return pool
}

func newStore(tb testing.TB) *pgstore.Store {
	tb.Helper()
	pool := newPool(tb)
	if err := pgstore.Migrate(context.Background(), pool); err != nil {
		tb.Fatalf("Migrate: %v", err)
	}
	return pgstore.New(pool)
}

func TestConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) auth.Store { return newStore(t) })
}

func TestMigrateIsIdempotentAndConcurrent(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Go(func() { errs <- pgstore.Migrate(context.Background(), pool) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Migrate: %v", err)
		}
	}
	var versions int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM tensile_auth_schema_version").Scan(&versions); err != nil {
		t.Fatal(err)
	}
	files, err := fs.ReadDir(pgstore.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	if versions != len(files) {
		t.Fatalf("recorded %d versions, want %d", versions, len(files))
	}
}

func TestMigrationsAreExported(t *testing.T) {
	t.Parallel()
	if _, err := pgstore.Migrations().Open("0001_init.sql"); err != nil {
		t.Fatalf("Migrations() lacks 0001_init.sql: %v", err)
	}
}

func TestServiceEndToEnd(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tok, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	agentTok, ap, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.Delegate(ctx, ap, auth.DelegateSpec{}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Rotate(ctx, tok.Reveal()); err != nil {
		t.Fatal(err)
	}
	if err = svc.RevokeAgent(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Authenticate(ctx, agentTok.Reveal()); auth.ReasonOf(err) != auth.ReasonRevoked {
		t.Fatalf("agent token after RevokeAgent: reason %q", auth.ReasonOf(err))
	}
}

// TestAuthenticateLatency reports the latency of Authenticate against the
// configured server. The plan's target is a p99 under 1 ms; the test logs
// the numbers instead of asserting them, because shared CI machines vary.
func TestAuthenticateLatency(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const n = 2000
	durations := make([]time.Duration, n)
	for i := range durations {
		start := time.Now()
		if _, err := svc.Authenticate(t.Context(), tok.Reveal()); err != nil {
			t.Fatal(err)
		}
		durations[i] = time.Since(start)
	}
	slices.Sort(durations)
	t.Logf("Authenticate over %d calls: p50 %v, p99 %v, max %v",
		n, durations[n/2], durations[n*99/100], durations[n-1])
}

func TestCrashDuringRotation(t *testing.T) {
	if os.Getenv(envURL) == "" {
		t.Skipf("%s is not set; run `just test-pg` to test against Postgres", envURL)
	}
	schema := os.Getenv("PGSTORE_CRASH_SCHEMA")
	if schema == "" {
		pool := newPool(t)
		if err := pool.QueryRow(t.Context(), "SELECT current_schema()").Scan(&schema); err != nil {
			t.Fatal(err)
		}
		if err := pgstore.Migrate(t.Context(), pool); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PGSTORE_CRASH_SCHEMA", schema)
	}
	storetest.CrashDuringRotation(t, schema, func(t *testing.T, schema string) auth.Store {
		pool := schemaPool(t, schema)
		t.Cleanup(pool.Close)
		return pgstore.New(pool)
	}, pgstore.SetMidSwapHook)
}

// waitFor polls cond every millisecond until it is true or limit passes,
// and returns how long it took.
func waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > limit {
			t.Fatalf("%s did not happen within %v", what, limit)
		}
		time.Sleep(time.Millisecond)
	}
	return time.Since(start)
}

// TestWatchMakesRemoteRevocationVisible runs two "servers" on one database:
// node A caches lookups and runs Watch, node B has no cache. A revocation
// on B must reach A within the plan's 100 ms target, and while A's watcher
// is disconnected A must not serve stale lookups.
func TestWatchMakesRemoteRevocationVisible(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	shared := newPool(t)
	if err := pgstore.Migrate(ctx, shared); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := shared.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	appName := "watch_test_" + schema
	poolA := schemaPool(t, schema, appName)
	t.Cleanup(poolA.Close)

	cache := cachestore.New(pgstore.New(poolA), cachestore.WithTTL(time.Minute))
	// Start bypassed, so "not bypassed" below means the watcher is listening
	// rather than that its goroutine hasn't started yet.
	cache.SetBypass(true)
	watchCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pgstore.Watch(watchCtx, poolA, cache, nil); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor(t, 5*time.Second, "the watcher starting", func() bool { return !cache.Bypassed() })

	nodeA, err := auth.New(cache)
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := auth.New(pgstore.New(shared))
	if err != nil {
		t.Fatal(err)
	}
	session := func() (auth.Token, auth.Principal) {
		tok, p, err := nodeB.StartSession(ctx, "alice", auth.StartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nodeA.Authenticate(ctx, tok.Reveal()); err != nil {
			t.Fatal(err)
		}
		return tok, p
	}
	rejected := func(tok auth.Token) func() bool {
		return func() bool {
			_, err := nodeA.Authenticate(ctx, tok.Reveal())
			return auth.ReasonOf(err) == auth.ReasonRevoked
		}
	}

	tok, p := session()
	if cache.Len() == 0 {
		t.Fatal("node A did not cache the lookup")
	}
	if err := nodeB.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	took := waitFor(t, time.Second, "node A seeing the revocation", rejected(tok))
	t.Logf("revocation on node B reached node A's cache in %v", took)
	if took > 100*time.Millisecond {
		t.Errorf("revocation took %v to reach node A; the target is 100 ms", took)
	}

	// Cut the watcher's connection. Node A must stop trusting its cache.
	tok2, p2 := session()
	if _, err := shared.Exec(ctx,
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND query LIKE 'LISTEN%'",
		appName); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the cache switching to bypass", cache.Bypassed)
	if err := nodeB.Revoke(ctx, p2.Session); err != nil {
		t.Fatal(err)
	}
	if !rejected(tok2)() {
		t.Fatal("node A accepted a revoked token while its watcher was disconnected")
	}
	waitFor(t, 5*time.Second, "the watcher reconnecting", func() bool { return !cache.Bypassed() })
}

// TestWatchIgnoresOtherSchemas checks that a change in another schema of
// the same database doesn't clear the cache: notifications are
// database-wide, so Watch filters them by schema.
func TestWatchIgnoresOtherSchemas(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	other := newStore(t)
	shared := newPool(t)
	if err := pgstore.Migrate(ctx, shared); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := shared.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	poolA := schemaPool(t, schema)
	t.Cleanup(poolA.Close)
	cache := cachestore.New(pgstore.New(poolA), cachestore.WithTTL(time.Minute))
	cache.SetBypass(true)
	watchCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pgstore.Watch(watchCtx, poolA, cache, nil); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor(t, 5*time.Second, "the watcher starting", func() bool { return !cache.Bypassed() })

	nodeA, err := auth.New(cache)
	if err != nil {
		t.Fatal(err)
	}
	tok, p, err := nodeA.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nodeA.Authenticate(ctx, tok.Reveal()); err != nil || cache.Len() != 1 {
		t.Fatalf("first lookup: err %v, cached %d", err, cache.Len())
	}

	// Revocations in another schema must not clear this cache.
	elsewhere, err := auth.New(other)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, op, startErr := elsewhere.StartSession(ctx, "bob", auth.StartOptions{})
		if startErr != nil {
			t.Fatal(startErr)
		}
		if err = elsewhere.Revoke(ctx, op.Session); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if cache.Len() != 1 {
		t.Fatalf("a change in another schema cleared the cache (Len %d)", cache.Len())
	}

	// A change in this schema, made by another node, does clear it.
	nodeB, err := auth.New(pgstore.New(shared))
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeB.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "the cache clearing", func() bool { return cache.Len() == 0 })
}

// TestWatchFailsClosed checks that the watcher clears the cache for
// notifications it can't attribute to another schema: an empty payload,
// and a listener whose search_path starts with an unrelated schema.
//
// It isn't parallel: it broadcasts an untagged notification, which clears every watcher's cache in every schema and
// would break TestWatchIgnoresOtherSchemas if the two overlapped. Go runs
// parallel tests only after every serial one finishes.
func TestWatchFailsClosed(t *testing.T) { //nolint:paralleltest // see above
	ctx := t.Context()
	shared := newPool(t)
	if err := pgstore.Migrate(ctx, shared); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := shared.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	decoy := schema + "_decoy"
	if _, err := shared.Exec(ctx, "CREATE SCHEMA "+decoy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := shared.Exec(context.Background(), "DROP SCHEMA "+decoy); err != nil {
			t.Errorf("dropping %s: %v", decoy, err)
		}
	})
	// current_schema() on these connections is the empty decoy, but the
	// auth tables resolve to schema.
	poolA := schemaPool(t, decoy+", "+schema)
	t.Cleanup(poolA.Close)
	cache := cachestore.New(pgstore.New(poolA), cachestore.WithTTL(time.Minute))
	cache.SetBypass(true)
	watchCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pgstore.Watch(watchCtx, poolA, cache, nil); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor(t, 5*time.Second, "the watcher starting", func() bool { return !cache.Bypassed() })

	nodeA, err := auth.New(cache)
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := auth.New(pgstore.New(shared))
	if err != nil {
		t.Fatal(err)
	}
	cacheOne := func() auth.Principal {
		t.Helper()
		tok, p, startErr := nodeB.StartSession(ctx, "alice", auth.StartOptions{})
		if startErr != nil {
			t.Fatal(startErr)
		}
		if _, authErr := nodeA.Authenticate(ctx, tok.Reveal()); authErr != nil || cache.Len() == 0 {
			t.Fatalf("lookup not cached: err %v, Len %d", authErr, cache.Len())
		}
		return p
	}

	p := cacheOne()
	if err = nodeB.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "a change reaching a listener with a different search_path",
		func() bool { return cache.Len() == 0 })

	cacheOne()
	if _, err = shared.Exec(ctx, "SELECT pg_notify($1, '')", pgstore.ChangeChannel); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "an untagged notification clearing the cache", func() bool { return cache.Len() == 0 })
}

func TestFactorConformance(t *testing.T) {
	t.Parallel()
	storetest.RunFactors(t, func(t *testing.T) storetest.FullStore { return newStore(t) })
}

func TestSignupConformance(t *testing.T) {
	t.Parallel()
	storetest.RunSignup(t, func(t *testing.T) storetest.SignupStore { return newStore(t) })
	storetest.RunSignupSettings(t, func(t *testing.T) auth.Store { return newStore(t) })
}

func TestIdentityConformance(t *testing.T) {
	t.Parallel()
	storetest.RunIdentities(t, func(t *testing.T) storetest.IdentityStore { return newStore(t) })
}

func TestDeviceConformance(t *testing.T) {
	t.Parallel()
	storetest.RunDevices(t, func(t *testing.T) storetest.DeviceStore { return newStore(t) })
}

func TestEmailConformance(t *testing.T) {
	t.Parallel()
	storetest.RunEmails(t, func(t *testing.T) storetest.EmailStore { return newStore(t) })
}

func TestTransferConformance(t *testing.T) {
	t.Parallel()
	storetest.RunTransfer(t, func(t *testing.T) storetest.TransferStore { return newStore(t) })
}

// A cache over the store implements each optional interface that the store
// does, so a service behind the cache keeps approvals, passkeys, step-up,
// device codes, and export.
func TestCacheKeepsOptionalInterfaces(t *testing.T) {
	t.Parallel()
	storetest.RunWrapper(t, newStore(t), func(s auth.Store) auth.Store { return cachestore.New(s) })
}
