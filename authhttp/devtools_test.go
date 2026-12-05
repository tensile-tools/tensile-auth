package authhttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

func TestDevToolsAgeAndRecoverOnlyWhenOn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	off, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	offTok, _, err := off.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	call := func(svc *auth.Service, method, path string, tok auth.Token) *httptest.ResponseRecorder {
		h := authhttp.Middleware(svc)(http.StripPrefix("/auth/dev", authhttp.DevTools(svc)))
		r := httptest.NewRequestWithContext(ctx, method, "https://localhost/auth/dev"+path, http.NoBody)
		r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: tok.Reveal()})
		r.Header.Set("Origin", "https://localhost")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call(off, http.MethodPost, "/stale", offTok); w.Code != http.StatusNotFound {
		t.Fatalf("dev tools while off: %d", w.Code)
	}
	if _, _, err = off.DevAge(ctx, offTok.Reveal(), time.Hour); !errors.Is(err, auth.ErrDevToolsOff) {
		t.Fatalf("DevAge while off: err = %v", err)
	}

	on, err := auth.New(memstore.New(), auth.WithDevTools())
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := on.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w := call(on, http.MethodPost, "/stale", tok)
	aged := cookieFrom(t, w, authhttp.CookieName)
	if w.Code != http.StatusOK || aged == nil {
		t.Fatalf("stale: %d %s", w.Code, w.Body)
	}
	p, err := on.Authenticate(ctx, aged.Value)
	if err != nil || p.Fresh(on.Runtime().Now(), 10*time.Minute) {
		t.Fatalf("aged session: fresh %v, err %v; want stale", p.Fresh(on.Runtime().Now(), 10*time.Minute), err)
	}
	w = call(on, http.MethodPost, "/recovery", auth.Token{})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("recovery without a session: %d", w.Code)
	}
	tok2, _, err := on.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w = call(on, http.MethodPost, "/recovery", tok2)
	var state struct {
		RecoveryOnly bool   `json:"recovery_only"`
		Assurance    string `json:"assurance"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &state); err != nil || !state.RecoveryOnly || state.Assurance != "recovering" {
		t.Fatalf("recovery: %s, %v", w.Body, err)
	}
}

func TestDevToolsRefuseToStartOutsideLocalhost(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithDevTools(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	remote := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins("https://tensile.example"))
	if err := remote.Check(); err == nil || !strings.Contains(err.Error(), "dev tools are on") {
		t.Fatalf("Check with dev tools and a public origin = %v", err)
	}
	local := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins("http://localhost:8080"))
	if err := local.Check(); err != nil {
		t.Fatalf("Check with dev tools on localhost: %v", err)
	}
}

func TestFreshHeaderSaysUntilWhen(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	tok, p, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.Middleware(svc, authhttp.WithFreshHeader(10*time.Minute))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, get("Authorization", "Bearer "+tok.Reveal()))
	want := p.AuthenticatedAt.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	if got := w.Header().Get(authhttp.FreshUntilHeader); got != want || w.Header().Get(authhttp.AssuranceHeader) != "single" {
		t.Fatalf("headers %v, want fresh until %s", w.Header(), want)
	}
}
