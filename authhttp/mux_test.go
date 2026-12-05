package authhttp_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authtest"
	"tensile.tools/auth/memstore"
)

type allowAll struct{}

func (allowAll) Allow(context.Context, auth.Attempt) (time.Duration, error) { return 0, nil }
func (allowAll) Report(context.Context, auth.Attempt, bool)                 {}

func TestMuxCheckNamesEveryMisconfiguration(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	m := authhttp.NewMux(svc, authhttp.WithAdminPrefix("/admin/"), authhttp.WithOrigins("http://tensile.example"))
	m.Handle("POST /projects", authhttp.Rule{}, ok)
	m.Handle("POST /admin/users", authhttp.Need(auth.Need{Assurance: auth.AssuranceSingle, Human: true}), ok)
	m.Handle("GET /config", authhttp.Public, ok)
	err = m.Check()
	if err == nil {
		t.Fatal("Check passed a misconfigured mux")
	}
	for _, want := range []string{"POST /projects has no rule", "POST /admin/users is under the admin prefix", "no client key", "no limiter", "http://tensile.example uses http"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Check error doesn't mention %q:\n%v", want, err)
		}
	}

	good, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	m = authhttp.NewMux(good, authhttp.WithClientIP(), authhttp.WithAdminPrefix("/admin/"),
		authhttp.WithOrigins("https://tensile.example", "http://localhost:8080"))
	m.Handle("POST /admin/users", authhttp.Need(auth.Need{Assurance: auth.AssuranceMulti, Human: true}), ok)
	m.Handle("GET /config", authhttp.Public, ok)
	if err := m.Check(); err != nil {
		t.Fatalf("Check refused a good mux: %v", err)
	}
}

func TestAuthtestCallsEveryRouteAsExcludedPrincipals(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	m := authhttp.NewMux(svc, authhttp.WithClientIP())
	m.Handle("DELETE /repos/{id}", authhttp.Need(auth.Need{Assurance: auth.AssuranceSingle, Within: 10 * time.Minute, Human: true}), h)
	m.Handle("GET /repos/{id}/settings", authhttp.Need(auth.Need{Scopes: []string{"repo:admin"}}), h)
	m.Handle("GET /{$}", authhttp.Public, h)
	authtest.Routes(t, m)
	if n := served.Load(); n != 0 {
		t.Fatalf("handlers ran %d times for principals their needs exclude", n)
	}
	// Public routes are listed for review, in registration order.
	m.Handle("GET /health", authhttp.Public, h)
	if got := authtest.PublicRoutes(m); !slices.Equal(got, []string{"GET /{$}", "GET /health"}) {
		t.Fatalf("PublicRoutes = %q", got)
	}
}

func TestClientIPTrustsOnlyListedProxies(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	var got string
	h := authhttp.Middleware(svc, authhttp.WithClientIP(netip.MustParsePrefix("10.0.0.0/8")))(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = auth.ClientFrom(r.Context()) }))
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.7:4000", "198.51.100.1", "203.0.113.7"},
		{"10.0.0.2:4000", "198.51.100.1, 10.0.0.3", "198.51.100.1"},
		{"10.0.0.2:4000", "", "10.0.0.2"},
		{"[2001:db8:1:2:3:4:5:6]:4000", "", "2001:db8:1:2::/64"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/", http.NoBody)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != c.want {
			t.Errorf("remote %s, X-Forwarded-For %q: client %q, want %q", c.remote, c.xff, got, c.want)
		}
	}
}

func TestClientKeyAndClientIPMatchWithClientIP(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
	} {
		if got := authhttp.ClientKey(netip.MustParseAddr(addr)); got != want {
			t.Errorf("ClientKey(%s) = %q, want %q", addr, got, want)
		}
	}
	f := authhttp.ClientIP(netip.MustParsePrefix("10.0.0.0/8"))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/", http.NoBody)
	r.RemoteAddr = "10.0.0.2:4000"
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := f(r); got != "198.51.100.1" {
		t.Errorf("ClientIP through a trusted proxy = %q", got)
	}
	r.RemoteAddr = "203.0.113.9:4000"
	if got := f(r); got != "203.0.113.9" {
		t.Errorf("ClientIP from an untrusted peer = %q", got)
	}
}

func TestAdminPrefixHoldsWhicheverRouteMatches(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	human, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	m := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithAdminPrefix("/admin/"))
	m.Handle("GET /{page}/{rest...}", authhttp.Public, ok)
	m.Handle("GET tensile.example/admin/x", authhttp.Need(auth.Need{Human: true}), ok)
	m.Handle("GET /admin", authhttp.Public, ok)
	if err := m.Check(); err == nil || !strings.Contains(err.Error(), "tensile.example/admin/x") || !strings.Contains(err.Error(), "GET /admin is under") {
		t.Fatalf("Check = %v, want it to refuse the host pattern and the bare prefix", err)
	}
	for _, path := range []string{"/admin/users", "/admin", "/admin/../admin/x", "/x/../admin/users"} {
		for _, tok := range []string{"", human.Reveal()} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example"+path, http.NoBody)
			if tok != "" {
				r.Header.Set("Authorization", "Bearer "+tok)
			}
			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)
			if w.Code < 400 {
				t.Errorf("%s with token %v: %d, want a refusal below multi-factor", path, tok != "", w.Code)
			}
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/docs/intro", http.NoBody)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a public page outside the prefix: %d", w.Code)
	}
}

// TestMuxLogsToTheServiceLogger checks that a Mux without WithLogger logs
// a request's server error to the logger of its service, and that
// WithLogger still replaces it.
func TestMuxLogsToTheServiceLogger(t *testing.T) {
	t.Parallel()
	var svcLog, muxLog strings.Builder
	svc, err := auth.New(memstore.New(), auth.WithLogger(slog.New(slog.NewTextHandler(&svcLog, nil))))
	if err != nil {
		t.Fatal(err)
	}
	fail := func(w http.ResponseWriter, r *http.Request) { authhttp.Error(w, r, errors.New("database is down")) }
	call := func(mux *authhttp.Mux) int {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/fail", http.NoBody))
		return w.Code
	}
	mux := authhttp.NewMux(svc)
	mux.HandleFunc("GET /fail", authhttp.Public, fail)
	if code := call(mux); code != http.StatusInternalServerError || !strings.Contains(svcLog.String(), "database is down") {
		t.Fatalf("Mux without WithLogger: %d, service log %q", code, svcLog.String())
	}
	svcLog.Reset()
	own := authhttp.NewMux(svc, authhttp.WithLogger(slog.New(slog.NewTextHandler(&muxLog, nil))))
	own.HandleFunc("GET /fail", authhttp.Public, fail)
	call(own)
	if !strings.Contains(muxLog.String(), "database is down") || svcLog.Len() != 0 {
		t.Fatalf("Mux with WithLogger: its log %q, service log %q", muxLog.String(), svcLog.String())
	}
}
