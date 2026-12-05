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

func decodeProblem(t *testing.T, w *httptest.ResponseRecorder) auth.Problem {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); ct != authhttp.ProblemContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, authhttp.ProblemContentType)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	var p auth.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("decoding %s: %v", w.Body, err)
	}
	if p.Status != w.Code || p.Type != auth.ProblemTypePrefix+string(p.Code) {
		t.Fatalf("problem %+v for status %d", p, w.Code)
	}
	return p
}

func TestRefusalsAreProblemsWithChallenges(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mw := authhttp.Middleware(e.svc, authhttp.WithStepUpURL("/auth/step-up"))
	stale := mw(authhttp.RequireFresh(time.Nanosecond)(ok))
	human := mw(authhttp.RequireHuman(ok))
	scope := mw(authhttp.RequireScope("admin")(ok))

	w := httptest.NewRecorder()
	time.Sleep(time.Millisecond)
	stale.ServeHTTP(w, get("Authorization", "Bearer "+e.human.Reveal()))
	p := decodeProblem(t, w)
	if w.Code != http.StatusForbidden || p.Code != auth.CodeStepUpRequired || p.Challenge == nil ||
		p.Challenge.Begin != "/auth/step-up" || p.Challenge.Assurance != auth.AssuranceSingle || !p.Challenge.Human {
		t.Fatalf("stale human: %d %+v %+v", w.Code, p, p.Challenge)
	}
	if h := w.Header().Get("WWW-Authenticate"); !strings.Contains(h, `error="insufficient_user_authentication"`) {
		t.Fatalf("stale human: WWW-Authenticate = %q, want an RFC 9470 challenge", h)
	}

	w = httptest.NewRecorder()
	human.ServeHTTP(w, get("Authorization", "Bearer "+e.agent.Reveal()))
	if p := decodeProblem(t, w); w.Code != http.StatusForbidden || p.Code != auth.CodeHumanRequired {
		t.Fatalf("agent on a human route: %d %+v", w.Code, p)
	}

	w = httptest.NewRecorder()
	scope.ServeHTTP(w, get("Authorization", "Bearer "+e.human.Reveal()))
	if p := decodeProblem(t, w); w.Code != http.StatusForbidden || p.Code != auth.CodeScopeMissing ||
		p.Challenge == nil || len(p.Challenge.Scopes) != 1 || p.Challenge.Scopes[0] != "admin" {
		t.Fatalf("missing scope: %d %+v", w.Code, p)
	}

	w = httptest.NewRecorder()
	stale.ServeHTTP(w, get("Authorization", "Bearer "+e.revoked.Reveal()))
	if p := decodeProblem(t, w); w.Code != http.StatusUnauthorized || p.Code != auth.CodeUnauthenticated ||
		!strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer realm=") {
		t.Fatalf("revoked token: %d %+v %q", w.Code, p, w.Header().Get("WWW-Authenticate"))
	}
}

func TestErrorWritesEveryLibraryError(t *testing.T) {
	t.Parallel()
	e := setup(t)
	for _, c := range []struct {
		err    error
		status int
		code   auth.ProblemCode
	}{
		{auth.ErrNotFound, http.StatusNotFound, auth.CodeNotFound},
		{auth.ErrFactorRejected, http.StatusUnauthorized, auth.CodeFactorRejected},
		{errors.New("db is down"), http.StatusInternalServerError, auth.CodeInternal},
	} {
		h := authhttp.Middleware(e.svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authhttp.Error(w, r, c.err)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, get("", ""))
		if p := decodeProblem(t, w); w.Code != c.status || p.Code != c.code || strings.Contains(w.Body.String(), "db is down") {
			t.Errorf("Error(%v): %d %s", c.err, w.Code, w.Body)
		}
	}
	var got auth.Problem
	custom := authhttp.Middleware(e.svc, authhttp.WithProblemWriter(func(w http.ResponseWriter, _ *http.Request, p auth.Problem) {
		got = p
		w.WriteHeader(p.Status)
	}))(authhttp.Require(http.NotFoundHandler()))
	w := httptest.NewRecorder()
	custom.ServeHTTP(w, get("", ""))
	if w.Code != http.StatusUnauthorized || got.Code != auth.CodeUnauthenticated || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("custom problem writer: %d %+v", w.Code, got)
	}
}

func TestNeedsAreNeverNamedAfterTheRawPath(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// A rule keyed on a raw path would be dodged by "/repos//x"; without a
	// ServeMux pattern, every unnamed need gets one fixed name instead.
	svc, err := auth.New(memstore.New(), auth.WithNeeds(auth.Need{Action: authhttp.UnnamedAction, Human: true}))
	if err != nil {
		t.Fatal(err)
	}
	_, hp, err := svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, hp, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := svc.Delegate(ctx, hp, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := authhttp.Middleware(svc)(authhttp.RequireNeed(auth.Need{})(ok))
	for _, path := range []string{"/repos/x", "/repos//x", "/repos/./x"} {
		r := get("Authorization", "Bearer "+agent.Reveal())
		r.URL.Path = path
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("agent at %s: %d, want 403", path, w.Code)
		}
	}
}
