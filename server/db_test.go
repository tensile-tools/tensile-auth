package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/sqlitestore"
)

// envPG names a Postgres to test against, as in pgstore's tests.
const envPG = "TENSILE_AUTH_PG_URL"

// sqliteURL returns the URL of a fresh SQLite file.
func sqliteURL(t *testing.T) string {
	t.Helper()
	return "sqlite://" + filepath.Join(t.TempDir(), "auth.db")
}

// postgresURL returns a URL whose connections use a fresh schema that is
// dropped when the test ends. It skips without TENSILE_AUTH_PG_URL.
func postgresURL(t *testing.T) string {
	t.Helper()
	base := os.Getenv(envPG)
	if base == "" {
		t.Skipf("%s is not set; run `just test-pg` to test against Postgres", envPG)
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	schema := "s_" + hex.EncodeToString(b[:])
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("dropping schema %s: %v", schema, err)
		}
		admin.Close()
	})
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "search_path=" + schema
}

// databases runs f against SQLite, and against Postgres when
// TENSILE_AUTH_PG_URL is set.
func databases(t *testing.T, f func(t *testing.T, url string)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { t.Parallel(); f(t, sqliteURL(t)) })
	t.Run("postgres", func(t *testing.T) { t.Parallel(); f(t, postgresURL(t)) })
}

// serveEnv is a valid serve configuration on url.
func serveEnv(url string, more ...string) []string {
	return with(validServe(), append([]string{"TENSILE_AUTH_DATABASE_URL=" + url}, more...))
}

var serveArgs = []string{"serve", "--listen=127.0.0.1:0", "--ops-listen=127.0.0.1:0", "--log.format=text"}

func TestServeMigratesAndIsReady(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		e, _, stderr := testEnv(serveArgs, serveEnv(url)...)
		srv := startServer(t, e, stderr)
		deadline := time.Now().Add(5 * time.Second)
		for {
			code, body := get(t, srv.ops+"/readyz")
			if code == http.StatusOK {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("readyz: %d %s", code, body)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if code, _ := get(t, srv.api+"/auth/me"); code != http.StatusUnauthorized {
			t.Errorf("me: %d", code)
		}
		if code := srv.stop(); code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		db := openTestDB(t, url)
		s, err := db.schemas(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.match(); err != nil || s.serverHave == 0 || s.libraryHave == 0 {
			t.Errorf("schemas %+v: %v", s, err)
		}
	})
}

func openTestDB(t *testing.T, url string) *database {
	t.Helper()
	db, err := openDatabase(t.Context(), url, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.close)
	return db
}

func TestMigrateModes(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		// check refuses pending migrations, and so do check and serve
		// with migrate=check.
		for _, cmd := range [][]string{{"check"}, serveArgs} {
			e, _, stderr := testEnv(cmd, serveEnv(url, "TENSILE_AUTH_MIGRATE=check")...)
			if code := Main(t.Context(), e); code != exitRefused || !strings.Contains(stderr.String(), "migrations are pending") {
				t.Fatalf("%s with pending migrations: exit %d: %s", cmd[0], code, stderr)
			}
		}
		// check with migrate=auto passes, since serve would migrate,
		// and changes nothing.
		e, stdout, stderr := testEnv([]string{"check"}, serveEnv(url)...)
		if code := Main(t.Context(), e); code != exitOK || !strings.Contains(stdout.String(), "passes every startup check") {
			t.Fatalf("check: exit %d: %s", code, stderr)
		}
		if s, err := openTestDB(t, url).schemas(t.Context()); err != nil || s.libraryHave != 0 || s.serverHave != 0 {
			t.Fatalf("check migrated: %+v %v", s, err)
		}
		// migrate applies both sets.
		e, stdout, stderr = testEnv([]string{"migrate"}, serveEnv(url)...)
		if code := Main(t.Context(), e); code != exitOK || !strings.Contains(stdout.String(), fmt.Sprintf("server schema %d", serverSchemaVersion(t))) {
			t.Fatalf("migrate: exit %d: %s %s", code, stdout, stderr)
		}
		// Now migrate=check serves.
		e, _, stderr = testEnv(serveArgs, serveEnv(url, "TENSILE_AUTH_MIGRATE=check")...)
		if code := startServer(t, e, stderr).stop(); code != exitOK {
			t.Fatalf("serve with migrate=check after migrate: exit %d: %s", code, stderr)
		}
	})
}

func TestANewerSchemaStopsTheServerInEveryMode(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		e, _, stderr := testEnv([]string{"migrate"}, serveEnv(url)...)
		if code := Main(t.Context(), e); code != exitOK {
			t.Fatalf("migrate: %s", stderr)
		}
		db := openTestDB(t, url)
		for _, table := range []string{serverVersionTable, libraryVersionTable} {
			bumpVersion(t, db, table, 999)
			for _, mode := range []string{"auto", "check", "off"} {
				for _, cmd := range [][]string{{"check"}, serveArgs, {"migrate"}} {
					e, _, stderr := testEnv(cmd, serveEnv(url, "TENSILE_AUTH_MIGRATE="+mode)...)
					if code := Main(t.Context(), e); code != exitRefused || !strings.Contains(stderr.String(), "newer than this binary") {
						t.Errorf("%s, migrate=%s, %s at 999: exit %d: %s", cmd[0], mode, table, code, stderr)
					}
				}
			}
			deleteVersion(t, db, table, 999)
		}
	})
}

func bumpVersion(t *testing.T, db *database, table string, v int) {
	t.Helper()
	var err error
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(t.Context(), "INSERT INTO "+table+" (version, applied_at) VALUES ($1, now())", v)
	} else {
		_, err = db.sql.ExecContext(t.Context(), "INSERT INTO "+table+" (version, applied_at) VALUES (?, 0)", v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func deleteVersion(t *testing.T, db *database, table string, v int) {
	t.Helper()
	var err error
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(t.Context(), "DELETE FROM "+table+" WHERE version = $1", v)
	} else {
		_, err = db.sql.ExecContext(t.Context(), "DELETE FROM "+table+" WHERE version = ?", v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestAPostgresThatDoesntAnswerIsRefused(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv([]string{"check"}, serveEnv("postgres://u:hunter2@127.0.0.1:1/auth?connect_timeout=1")...)
	e.connectWait = 300 * time.Millisecond
	if code := Main(t.Context(), e); code != exitRefused || !strings.Contains(stderr.String(), "postgres doesn't answer") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(stderr.String(), "hunter2") {
		t.Error("the refusal echoes the database password")
	}
}

// TestShutdownSealsInFlightEvents sends the shutdown signal while a
// request is in flight: readiness fails at once, the request finishes and
// records its event, and the audit writer seals it before Main returns.
func TestShutdownSealsInFlightEvents(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		entered, release := make(chan struct{}), make(chan struct{})
		e, _, stderr := testEnv(serveArgs, serveEnv(url)...)
		e.routes = func(mux *authhttp.Mux, svc *auth.Service) {
			mux.HandleFunc("POST /test/slow", authhttp.Public, func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				<-release
				// A committed change and a queued failure, both written
				// after the shutdown began.
				if _, _, err := svc.StartSession(r.Context(), "usr_inflight", auth.StartOptions{}); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				svc.RecordAccessDenied(r.Context(), auth.Principal{User: "usr_inflight"}, "test.slow", auth.ReasonScopeExceeded)
				w.WriteHeader(http.StatusNoContent)
			})
		}
		srv := startServer(t, e, stderr)
		done := make(chan int, 1)
		go func() {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.api+"/test/slow", http.NoBody)
			if err != nil {
				done <- 0
				return
			}
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				done <- 0
				return
			}
			res.Body.Close()
			done <- res.StatusCode
		}()
		<-entered
		exited := make(chan int, 1)
		go func() { exited <- srv.stop() }()
		// Readiness fails while the request is still running.
		deadline := time.Now().Add(5 * time.Second)
		for {
			code, _ := get(t, srv.ops+"/readyz")
			if code == http.StatusServiceUnavailable {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("readyz stayed %d during shutdown", code)
			}
			time.Sleep(10 * time.Millisecond)
		}
		close(release)
		if code := <-done; code != http.StatusNoContent {
			t.Fatalf("in-flight request: %d: %s", code, stderr)
		}
		if code := <-exited; code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		svc, st := reopenService(t, url)
		n, _, err := svc.UnsealedAudit(t.Context())
		if err != nil || n != 0 {
			t.Errorf("unsealed events after exit: %d, %v", n, err)
		}
		evs, err := st.ListEvents(t.Context(), auth.EventFilter{User: "usr_inflight", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[auth.EventKind]bool{}
		for _, ev := range evs {
			kinds[ev.Kind] = true
		}
		if !kinds[auth.EventSessionStarted] || !kinds[auth.EventAccessDenied] {
			t.Errorf("events after exit: %v", kinds)
		}
	})
}

// reopenService opens the database a stopped server left behind.
func reopenService(t *testing.T, url string) (*auth.Service, auth.Store) {
	t.Helper()
	db := openTestDB(t, url)
	var st auth.Store
	if db.kind == dbPostgres {
		st = pgstore.New(db.pool)
	} else {
		s, err := sqlitestore.New(t.Context(), db.sql)
		if err != nil {
			t.Fatal(err)
		}
		st = s
	}
	svc, err := auth.New(st)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

// serverSchemaVersion is how many server migrations the binary has.
func serverSchemaVersion(t *testing.T) int {
	t.Helper()
	files, err := (&database{kind: dbSQLite}).serverMigrations()
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

func TestReadinessNamesEachFailedCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	url := sqliteURL(t)
	db := openTestDB(t, url)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{MasterKey: testMasterKey, RateLimits: RateLimitsConfig{Backend: backendMemory}, Cache: CacheConfig{Enabled: true}}
	d, err := dbDeps(ctx, cfg, db, slog.New(slog.DiscardHandler), openOptions{migrate: "off"})
	if err != nil {
		t.Fatal(err)
	}
	o := newOps(slog.New(slog.DiscardHandler))
	for _, c := range d.ready {
		o.add(c.name, c.check)
	}
	cache := cachestore.New(memstore.New())
	o.add("cache_watcher", watcherReady(cache))
	if failed := o.ready(ctx); len(failed) != 0 {
		t.Fatalf("ready: %v", failed)
	}
	// The watcher lost its connection: the cache is bypassed.
	cache.SetBypass(true)
	if failed := o.ready(ctx); failed["cache_watcher"] == "" || len(failed) != 1 {
		t.Errorf("with the watcher down: %v", failed)
	}
	cache.SetBypass(false)
	// A migration the binary has but the database lacks.
	deleteVersion(t, db, serverVersionTable, serverSchemaVersion(t))
	if failed := o.ready(ctx); failed["schema"] == "" {
		t.Errorf("with the schema behind: %v", failed)
	}
	// The database is gone.
	db.close()
	if failed := o.ready(ctx); failed["database"] == "" {
		t.Errorf("with the database closed: %v", failed)
	}
	o.stopping.Store(true)
	if failed := o.ready(ctx); failed["shutdown"] == "" {
		t.Errorf("while stopping: %v", failed)
	}
}

func TestHealthAsksTheOpsPort(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv(devArgs)
	srv := startServer(t, e, stderr)
	ops := strings.TrimPrefix(srv.ops, "http://")
	he, stdout, herr := testEnv([]string{"health", "--ops-listen=" + ops})
	if code := Main(t.Context(), he); code != exitOK || !strings.Contains(stdout.String(), "ready") {
		t.Errorf("health: exit %d: %s", code, herr)
	}
	srv.stop()
	he, _, herr = testEnv([]string{"health", "--ops-listen=" + ops})
	if code := Main(t.Context(), he); code != exitRefused {
		t.Errorf("health after stop: exit %d: %s", code, herr)
	}
}
