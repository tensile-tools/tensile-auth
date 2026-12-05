package authhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

// appLogin is a stand-in for an application's own login: its session
// cookie names a user and when they signed in.
type appLogin struct {
	mu       sync.Mutex
	sessions map[string]authhttp.AppUser
}

func (a *appLogin) signIn(id string, user auth.UserID, at time.Time) *http.Cookie {
	return a.signInWith(id, user, at, "notes:read")
}

func (a *appLogin) signInWith(id string, user auth.UserID, at time.Time, scopes ...string) *http.Cookie {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[id] = authhttp.AppUser{ID: user, AuthenticatedAt: at, Scopes: scopes}
	return &http.Cookie{Name: "app", Value: id}
}

func (a *appLogin) user(r *http.Request) (authhttp.AppUser, bool) {
	c, err := r.Cookie("app")
	if err != nil {
		return authhttp.AppUser{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.sessions[c.Value]
	return u, ok
}

type bridgeEnv struct {
	svc     *auth.Service
	app     *appLogin
	handler http.Handler
}

func newBridgeEnv(t *testing.T) *bridgeEnv {
	t.Helper()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	app := &appLogin{sessions: map[string]authhttp.AppUser{}}
	bridge, err := authhttp.Bridge(svc, authhttp.BridgeConfig{User: app.user})
	if err != nil {
		t.Fatal(err)
	}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			w.Header().Set("X-Principal", "anonymous")
			return
		}
		w.Header().Set("X-Principal", string(p.User))
		w.Header().Set("X-Session", string(p.Session))
	})
	return &bridgeEnv{svc: svc, app: app, handler: bridge(echo)}
}

// visit sends a request with the given cookies and returns the response
// and the bridge cookie it set, if any.
func (e *bridgeEnv) visit(t *testing.T, method string, cookies ...*http.Cookie) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "https://app.example/consent", http.NoBody)
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == authhttp.BridgeCookieName && c.MaxAge > 0 {
			return w, c
		}
	}
	return w, nil
}

func (e *bridgeEnv) active(t *testing.T, user auth.UserID) []auth.SessionInfo {
	t.Helper()
	all, err := e.svc.Sessions(t.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	var live []auth.SessionInfo
	for i := range all {
		if all[i].RevokedAt.IsZero() {
			live = append(live, all[i])
		}
	}
	return live
}

// One session per sign-in to the application, reused across requests,
// and a new one for a new sign-in (invariant 167).
func TestBridgeReusesOneSession(t *testing.T) {
	t.Parallel()
	e := newBridgeEnv(t)
	signedIn := time.Now().Add(-2 * time.Hour)
	app := e.app.signIn("a1", "alice", signedIn)
	w, bridge := e.visit(t, http.MethodGet, app)
	if bridge == nil || w.Header().Get("X-Principal") != "alice" {
		t.Fatalf("first request: principal %q, cookie %v", w.Header().Get("X-Principal"), bridge)
	}
	if !bridge.HttpOnly || !bridge.Secure || bridge.SameSite != http.SameSiteLaxMode || bridge.Path != "/" || bridge.Domain != "" {
		t.Fatalf("bridge cookie = %+v", bridge)
	}
	first := w.Header().Get("X-Session")
	for range 3 {
		later, again := e.visit(t, http.MethodGet, app, bridge)
		if again != nil || later.Header().Get("X-Session") != first {
			t.Fatalf("a later request started session %q, want %q reused", later.Header().Get("X-Session"), first)
		}
	}
	if n := len(e.active(t, "alice")); n != 1 {
		t.Fatalf("alice has %d sessions, want 1", n)
	}
	// The session keeps the application's sign-in time, to the second.
	p, err := e.svc.Authenticate(t.Context(), bridge.Value)
	if err != nil || !p.AuthenticatedAt.Equal(signedIn.UTC().Truncate(time.Second)) || !p.BridgedOnly() {
		t.Fatalf("bridged principal = %+v, %v", p, err)
	}
	// Signing in to the application again starts a new session and ends
	// the old one.
	app = e.app.signIn("a1", "alice", signedIn.Add(time.Hour))
	w, renewed := e.visit(t, http.MethodGet, app, bridge)
	if renewed == nil || w.Header().Get("X-Session") == first {
		t.Fatalf("a new sign-in kept session %q", first)
	}
	if _, err := e.svc.Authenticate(t.Context(), bridge.Value); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("the old bridged session after a new sign-in: err = %v", err)
	}
	if n := len(e.active(t, "alice")); n != 1 {
		t.Fatalf("alice has %d sessions, want 1", n)
	}
}

// The bridge follows the application's user on every request: signing
// out or switching users revokes the old session before anything else,
// and a replayed bridge cookie without the matching application session
// is revoked and never used (invariant 168).
func TestBridgeFollowsTheAppUser(t *testing.T) {
	t.Parallel()
	now := time.Now()
	t.Run("sign out", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		_, bridge := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now))
		w, _ := e.visit(t, http.MethodGet, bridge) // the application's cookie is gone
		if got := w.Header().Get("X-Principal"); got != "anonymous" {
			t.Fatalf("after signing out of the application: principal %q", got)
		}
		if _, err := e.svc.Authenticate(t.Context(), bridge.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("the bridged session after signing out: err = %v", err)
		}
		if !strings.Contains(w.Header().Get("Set-Cookie"), authhttp.BridgeCookieName+"=;") {
			t.Fatalf("the bridge cookie wasn't cleared: %q", w.Header().Get("Set-Cookie"))
		}
	})
	t.Run("switch users", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		_, aliceBridge := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now))
		// Bob signs in to the application in the same browser, which still
		// holds Alice's bridge cookie.
		w, bobBridge := e.visit(t, http.MethodGet, e.app.signIn("b1", "bob", now), aliceBridge)
		if w.Header().Get("X-Principal") != "bob" || bobBridge == nil {
			t.Fatalf("after switching to bob: principal %q", w.Header().Get("X-Principal"))
		}
		if _, err := e.svc.Authenticate(t.Context(), aliceBridge.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("alice's bridged session after bob signed in: err = %v", err)
		}
	})
	t.Run("replayed cookie without an application session", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		_, stolen := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now))
		w, _ := e.visit(t, http.MethodPost, stolen)
		if got := w.Header().Get("X-Principal"); got != "anonymous" {
			t.Fatalf("a replayed bridge cookie: principal %q", got)
		}
		if _, err := e.svc.Authenticate(t.Context(), stolen.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("a replayed bridge cookie wasn't revoked: err = %v", err)
		}
	})
	t.Run("replayed cookie with another user's application session", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		_, stolen := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now))
		w, _ := e.visit(t, http.MethodGet, e.app.signIn("m1", "mallory", now), stolen)
		if got := w.Header().Get("X-Principal"); got != "mallory" {
			t.Fatalf("mallory with alice's bridge cookie: principal %q", got)
		}
		if _, err := e.svc.Authenticate(t.Context(), stolen.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("alice's bridge cookie used by mallory wasn't revoked: err = %v", err)
		}
	})
	t.Run("a session the bridge didn't start", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		plain, _, err := e.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		forged := &http.Cookie{Name: authhttp.BridgeCookieName, Value: plain.Reveal()}
		w, fresh := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now), forged)
		if fresh == nil || fresh.Value == plain.Reveal() {
			t.Fatal("the bridge used a session it didn't start")
		}
		if w.Header().Get("X-Principal") != "alice" {
			t.Fatalf("principal %q", w.Header().Get("X-Principal"))
		}
	})
	t.Run("EndBridge", func(t *testing.T) {
		t.Parallel()
		e := newBridgeEnv(t)
		_, bridge := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", now))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/logout", http.NoBody)
		r.AddCookie(bridge)
		if err := authhttp.EndBridge(httptest.NewRecorder(), r, e.svc); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Authenticate(t.Context(), bridge.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("after EndBridge: err = %v", err)
		}
	})
}

// A change of the application's scopes for the user, narrower or wider,
// revokes the held session and starts one with the new scopes; the same
// scopes in another order or repeated reuse it (invariant 168).
func TestBridgeFollowsTheAppScopes(t *testing.T) {
	t.Parallel()
	e := newBridgeEnv(t)
	at := time.Now().Add(-time.Minute)
	_, held := e.visit(t, http.MethodGet, e.app.signInWith("a1", "alice", at, "notes:read", "notes:write"))
	if w, again := e.visit(t, http.MethodGet, e.app.signInWith("a1", "alice", at, "notes:write", "notes:read", "notes:read"), held); again != nil {
		t.Fatalf("the same scopes in another order started session %q", w.Header().Get("X-Session"))
	}
	for _, scopes := range [][]string{{"notes:read"}, {"notes:read", "notes:write", "admin"}} {
		app := e.app.signInWith("a1", "alice", at, scopes...)
		_, next := e.visit(t, http.MethodGet, app, held)
		if next == nil {
			t.Fatalf("scopes %v kept the old session", scopes)
		}
		if _, err := e.svc.Authenticate(t.Context(), held.Value); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("the session before scopes %v: err = %v, want it revoked", scopes, err)
		}
		p, err := e.svc.Authenticate(t.Context(), next.Value)
		if err != nil || strings.Join(p.Scopes, " ") != strings.Join(slices.Sorted(slices.Values(scopes)), " ") {
			t.Fatalf("the new session = %+v, %v; want scopes %v", p, err, scopes)
		}
		held = next
	}
}

// The bridge refuses unsafe cross-origin requests, so a page on another
// site can't post the consent form (invariant 168).
func TestBridgeRefusesCrossOriginPosts(t *testing.T) {
	t.Parallel()
	e := newBridgeEnv(t)
	app := e.app.signIn("a1", "alice", time.Now())
	for site, want := range map[string]int{"cross-site": http.StatusForbidden, "same-origin": http.StatusOK} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/consent", http.NoBody)
		r.AddCookie(app)
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		e.handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s POST: status %d, want %d", site, w.Code, want)
		}
	}
}

// A bridged session never authenticates through Middleware, from a
// cookie or a header (invariant 168).
func TestMiddlewareRefusesBridgedSessions(t *testing.T) {
	t.Parallel()
	e := newBridgeEnv(t)
	_, bridge := e.visit(t, http.MethodGet, e.app.signIn("a1", "alice", time.Now()))
	mw := authhttp.Middleware(e.svc)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("Middleware let a bridged session through")
	}))
	for name, set := range map[string]func(*http.Request){
		"bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bridge.Value) },
		"cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: bridge.Value}) },
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/api", http.NoBody)
		set(r)
		w := httptest.NewRecorder()
		mw.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, w.Code)
		}
	}
	evs, err := e.svc.Events(t.Context(), auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if err != nil || len(evs) != 2 || evs[0].Reason != auth.ReasonBridged {
		t.Fatalf("access_denied events = %+v, %v", evs, err)
	}
}

func TestBridgeRefusesBadConfig(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []authhttp.BridgeConfig{{}, {User: (&appLogin{}).user, MaxAge: -time.Second}} {
		if _, err := authhttp.Bridge(svc, cfg); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("Bridge(%+v): err = %v", cfg, err)
		}
	}
}
