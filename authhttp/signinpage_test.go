package authhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"

// signInFixture serves an approval page, a device page, and an API route,
// each needing a person, behind a Mux with opts.
func signInFixture(t *testing.T, svcOpts []auth.Option, opts ...authhttp.Option) http.Handler {
	t.Helper()
	svc, err := auth.New(memstore.New(), svcOpts...)
	if err != nil {
		t.Fatal(err)
	}
	m := authhttp.NewMux(svc, opts...)
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	person := authhttp.Need(auth.Need{Human: true})
	m.HandleFunc("GET /approve/{id}", person, ok)
	m.HandleFunc("/login/device", person, ok)
	m.HandleFunc("GET /api/tasks", person, ok)
	m.HandleFunc("GET /account", person, ok)
	return m
}

func browserGet(h http.Handler, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example"+target, http.NoBody)
	r.Header.Set("Accept", browserAccept)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestABrowserOpeningTheApprovalPageSignedOutGoesToSignIn(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, nil, authhttp.WithApprovalURL("/approve/"), authhttp.WithSignInPage("/signin"))
	w := browserGet(h, "/approve/apr_abc")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/signin?return_to=%2Fapprove%2Fapr_abc" {
		t.Fatalf("got %d, Location %q: %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
}

func TestTheServiceApprovalURLMarksTheApprovalPage(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, []auth.Option{auth.WithApprovalURL("https://app.example/approve/")}, authhttp.WithSignInPage("/signin"))
	if w := browserGet(h, "/approve/apr_abc"); w.Code != http.StatusSeeOther {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
}

func TestTheSignInRedirectKeepsTheQuery(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, nil, authhttp.WithSignInPage("/signin?from=link", "/login/device"))
	w := browserGet(h, "/login/device?user_code=ABCD-EFGH")
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusSeeOther || loc.Path != "/signin" ||
		loc.Query().Get("from") != "link" || loc.Query().Get(authhttp.ReturnToParam) != "/login/device?user_code=ABCD-EFGH" {
		t.Fatalf("got %d, Location %q", w.Code, w.Header().Get("Location"))
	}
}

func TestOnlyBrowserNavigationsToPagesGoToSignIn(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, nil, authhttp.WithApprovalURL("/approve/"), authhttp.WithSignInPage("/signin"))
	for _, c := range []struct{ name, method, target, accept string }{
		{"a fetch", http.MethodGet, "/approve/apr_abc", "*/*"},
		{"no Accept", http.MethodGet, "/approve/apr_abc", ""},
		{"JSON first", http.MethodGet, "/approve/apr_abc", "application/json, text/html;q=0.5"},
		{"a problem client", http.MethodGet, "/approve/apr_abc", "application/problem+json"},
		{"HTML refused", http.MethodGet, "/approve/apr_abc", "text/html;q=0, application/json"},
		{"a POST", http.MethodPost, "/approve/apr_abc", browserAccept},
		{"an API route", http.MethodGet, "/api/tasks", browserAccept},
		{"a page not listed", http.MethodGet, "/account", browserAccept},
		{"a path that only starts like the prefix", http.MethodGet, "/approvex", browserAccept},
	} {
		r := httptest.NewRequestWithContext(context.Background(), c.method, "https://app.example"+c.target, http.NoBody)
		if c.accept != "" {
			r.Header.Set("Accept", c.accept)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusSeeOther || w.Header().Get("Location") != "" {
			t.Errorf("%s: got %d, Location %q, want no redirect", c.name, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestWithoutASignInPageTheApprovalPageAnswers401(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, nil, authhttp.WithApprovalURL("/approve/"))
	if w := browserGet(h, "/approve/apr_abc"); w.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", w.Code)
	}
}

func TestASignedInPersonSeesTheApprovalPage(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m := authhttp.NewMux(svc, authhttp.WithApprovalURL("/approve/"), authhttp.WithSignInPage("/signin"))
	m.HandleFunc("GET /approve/{id}", authhttp.Need(auth.Need{Human: true}), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example/approve/apr_abc", http.NoBody)
	r.Header.Set("Accept", browserAccept)
	r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: tok.Reveal()})
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
}

func TestSafeReturnToAcceptsOnlyRelativePaths(t *testing.T) {
	t.Parallel()
	for _, good := range []string{
		"/", "/approve/apr_abc", "/login/device?user_code=ABCD-EFGH", "/a/b?x=1&y=%2F%2Fevil",
		"/a/...", "/a/.b/c", "/a/b..", "/a?next=/.//evil.example",
	} {
		if got, ok := authhttp.SafeReturnTo(good); !ok || got != good {
			t.Errorf("SafeReturnTo(%q) = %q, %v; want it kept", good, got, ok)
		}
	}
	for _, bad := range []string{
		"", "approve", "./approve", "../approve",
		"//evil.example", "//evil.example/approve", "///evil.example",
		`/\evil.example`, `\\evil.example`, `/approve\..\..\evil`,
		"https://evil.example/", "http://app.example/approve", "javascript:alert(1)", "data:text/html,x",
		"/%0d%0aLocation:%20https://evil.example", "/approve\r\nLocation: https://evil.example",
		"/approve\tx", "/approve x", "/\x00", "/approve#frag",
		"/" + strings.Repeat("a", 2048),
		// Dot segments that resolve to a path starting with "//".
		"/.//evil.example", "/x/..//evil.example/a", "/%2e//evil.example", "/%2E%2E//evil.example",
		"/x/%2e%2e//evil.example", "/x/%2E.//evil.example", "/x/..%2F%2Fevil.example", "/x/%252e%252e//evil.example",
		"/.", "/..", "/a/./b", "/a/../b", "/a/.?x=1",
	} {
		if got, ok := authhttp.SafeReturnTo(bad); ok || got != "" {
			t.Errorf("SafeReturnTo(%q) = %q, %v; want it refused", bad, got, ok)
		}
	}
}

func TestTheSignInRedirectNeverPointsOffTheOrigin(t *testing.T) {
	t.Parallel()
	h := signInFixture(t, nil, authhttp.WithApprovalURL("/approve/"), authhttp.WithSignInPage("/signin"))
	// A path that would be an open redirect if it were echoed: the
	// cleaned request path keeps one leading slash.
	for _, target := range []string{
		"/approve//evil.example", "/approve/%2F%2Fevil.example", `/approve/\evil.example`,
		"/approve/.//evil.example", "/approve/x/..//evil.example", "/approve/%2e//evil.example",
	} {
		w := browserGet(h, target)
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("%s: Location %q", target, w.Header().Get("Location"))
		}
		if loc.Host != "" || loc.Scheme != "" {
			t.Errorf("%s: the sign-in redirect leaves the origin: %q", target, loc)
		}
		if rt := loc.Query().Get(authhttp.ReturnToParam); rt != "" {
			if _, ok := authhttp.SafeReturnTo(rt); !ok {
				t.Errorf("%s: return_to %q isn't safe", target, rt)
			}
		}
	}
}

func TestMuxCheckRefusesAnOffOriginSignInPage(t *testing.T) {
	t.Parallel()
	for _, page := range []string{"https://evil.example/signin", "//evil.example/signin", "signin"} {
		svc, err := auth.New(memstore.New())
		if err != nil {
			t.Fatal(err)
		}
		m := authhttp.NewMux(svc, authhttp.WithSignInPage(page))
		if err := m.Check(); err == nil || !strings.Contains(err.Error(), "sign-in page") {
			t.Errorf("%s: Check() = %v, want a refusal of the sign-in page", page, err)
		}
	}
}
