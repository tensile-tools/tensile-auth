// Package authtest checks that an application's routes refuse the
// principals their needs exclude.
//
// [Routes] calls every route of an [authhttp.Mux] as four principals that
// most routes should refuse, and fails the test when one gets a 2xx it
// shouldn't:
//
//   - an anonymous caller
//   - a human session in recovery mode, signed in with a recovery code alone
//   - a human session that signed in a day ago
//   - an agent token with no scopes
//
// A principal "shouldn't" get a 2xx when the route's need, tightened by
// auth.WithNeeds, excludes it. Run it in CI, so a route that forgets its
// rule fails before it ships.
//
// Routes checks only that each route enforces the need it declares. It
// can't tell whether that need is right, so it doesn't catch:
//
//   - a need that is too loose, for example a route that should need a
//     human but declares auth.Need{}, or one missing a scope
//   - a Public route that should have a need; Routes skips Public routes
//   - a handler that checks the wrong thing itself, such as another
//     user's resource, or an agent where only a person should act
//
// Your application's own route tests catch those: call each sensitive
// route as the principal it must refuse, such as an agent or another
// user, and expect the refusal. To review Public routes, compare
// [PublicRoutes] with the list you expect in a test, so adding one fails
// until you add it to that list.
package authtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// User is the account whose sessions [Routes] creates.
const User auth.UserID = "authtest-user"

type caller struct {
	name  string
	token string
	p     auth.Principal
}

// Routes calls every non-public route of m as each principal in the
// package documentation, and reports every 2xx that the route's need
// excludes.
func Routes(tb testing.TB, m *authhttp.Mux) {
	tb.Helper()
	svc := m.Service()
	ctx := context.Background()
	callers := principals(tb, svc)
	routes := m.Routes()
	for i := range routes {
		rt := &routes[i]
		if rt.Rule.IsPublic() {
			continue
		}
		need := rt.Rule.Requirement()
		if need.Action == "" {
			need.Action = rt.Pattern
		}
		method, path := split(rt.Pattern)
		for i := range callers {
			c := &callers[i]
			if c.token != "" && svc.Meets(ctx, c.p, need) {
				continue
			}
			r := httptest.NewRequestWithContext(ctx, method, "https://authtest.example"+path, http.NoBody)
			if c.token != "" {
				r.Header.Set("Authorization", "Bearer "+c.token)
			}
			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)
			if w.Code >= 200 && w.Code < 300 {
				tb.Errorf("%s answered %d to %s, which its need excludes", rt.Pattern, w.Code, c.name)
			}
		}
	}
}

func principals(tb testing.TB, svc *auth.Service) []caller {
	tb.Helper()
	ctx := context.Background()
	now := svc.Runtime().Now()
	start := func(o auth.StartOptions) (auth.Token, auth.Principal) {
		tb.Helper()
		tok, p, err := svc.StartSession(ctx, User, o)
		if err != nil {
			tb.Fatalf("authtest: starting a session: %v", err)
		}
		return tok, p
	}
	recTok, rec := start(auth.StartOptions{Proofs: []auth.Proof{{User: User, Method: auth.MethodRecovery, Factor: "authtest", At: now}}})
	staleTok, stale := start(auth.StartOptions{AuthenticatedAt: now.Add(-24 * time.Hour)})
	_, owner := start(auth.StartOptions{})
	a, err := svc.CreateAgent(ctx, owner, auth.AgentSpec{Name: "authtest agent"})
	if err != nil {
		tb.Fatalf("authtest: creating an agent: %v", err)
	}
	agentTok, agent, err := svc.Delegate(ctx, owner, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		tb.Fatalf("authtest: delegating to an agent: %v", err)
	}
	return []caller{
		{name: "an anonymous caller"},
		{name: "a session in recovery mode", token: recTok.Reveal(), p: rec},
		{name: "a session that signed in a day ago", token: staleTok.Reveal(), p: stale},
		{name: "an agent token with no scopes", token: agentTok.Reveal(), p: agent},
	}
}

var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// split returns a request method and path for a ServeMux pattern, with
// every wildcard replaced by "authtest".
func split(pattern string) (method, path string) {
	method, path = http.MethodGet, pattern
	if m, p, ok := strings.Cut(pattern, " "); ok {
		method, path = m, p
	}
	if i := strings.Index(path, "/"); i > 0 {
		path = path[i:]
	}
	path = strings.TrimSuffix(path, "{$}")
	return method, wildcard.ReplaceAllString(path, "authtest")
}

// PublicRoutes returns the pattern of every [authhttp.Public] route of m,
// in the order they were registered. Routes skips these, so compare the
// list with the one you expect in a test, and review each route you add.
func PublicRoutes(m *authhttp.Mux) []string {
	var out []string
	routes := m.Routes()
	for i := range routes {
		if routes[i].Rule.IsPublic() {
			out = append(out, routes[i].Pattern)
		}
	}
	return out
}
