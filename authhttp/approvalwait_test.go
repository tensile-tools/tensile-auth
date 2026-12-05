package authhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

// approvableApp is a service with a human, their agent's token, and an
// approvable route that counts its runs.
type approvableApp struct {
	svc   *auth.Service
	human auth.Principal
	agent string
	runs  atomic.Int32
	// exited receives once each time the handler chain returns.
	exited  chan struct{}
	handler http.Handler
}

func newApprovableApp(t *testing.T, need auth.Need, svcOpts []auth.Option, opts ...authhttp.Option) *approvableApp {
	t.Helper()
	ctx := t.Context()
	svc, err := auth.New(memstore.New(), svcOpts...)
	if err != nil {
		t.Fatal(err)
	}
	_, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	app := &approvableApp{svc: svc, human: human, agent: tok.Reveal(), exited: make(chan struct{}, 16)}
	describe := func(r *http.Request) auth.Action {
		return auth.Action{Kind: "repo.delete", Resource: r.PathValue("id"), Summary: "Delete the repository " + r.PathValue("id")}
	}
	mux := http.NewServeMux()
	mux.Handle("DELETE /repos/{id}", authhttp.Approvable(need, describe)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { app.runs.Add(1); w.WriteHeader(http.StatusNoContent) })))
	inner := authhttp.Middleware(svc, opts...)(mux)
	app.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { app.exited <- struct{}{} }()
		inner.ServeHTTP(w, r)
	})
	return app
}

// request builds the agent's request, with an approval ID and a Prefer
// header when they aren't empty.
func (app *approvableApp) request(ctx context.Context, url, approval, prefer string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodDelete, url, http.NoBody)
	r.RequestURI = ""
	r.Header.Set("Authorization", "Bearer "+app.agent)
	if approval != "" {
		r.Header.Set(authhttp.ApprovalHeader, approval)
	}
	if prefer != "" {
		r.Header.Set("Prefer", prefer)
	}
	return r
}

func (app *approvableApp) call(t *testing.T, approval, prefer string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	app.handler.ServeHTTP(w, app.request(t.Context(), "https://tensile.example/repos/api", approval, prefer))
	<-app.exited
	return w
}

// ask gets the agent's refusal and returns the approval it carries.
func (app *approvableApp) ask(t *testing.T) *auth.ChallengeApproval {
	t.Helper()
	w := app.call(t, "", "")
	p := decodeProblem(t, w)
	if p.Challenge == nil || p.Challenge.Approval == nil {
		t.Fatalf("no approval in the refusal: %d %s", w.Code, w.Body)
	}
	return p.Challenge.Approval
}

func (app *approvableApp) approve(t *testing.T, id string) {
	t.Helper()
	view, err := app.svc.Approval(t.Context(), app.human, id)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{
		User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: app.svc.Runtime().Now(), UserVerified: true,
		Receipt: &auth.Receipt{Approval: id, Digest: view.Digest},
	}
	if err = app.svc.Approve(t.Context(), app.human, id, proof); err != nil {
		t.Fatal(err)
	}
}

var humanNeed = auth.Need{Human: true, Assurance: auth.AssuranceSingle}

func TestApprovableHoldsTheRetryUntilTheDecision(t *testing.T) {
	t.Parallel()
	app := newApprovableApp(t, humanNeed, nil)
	id := app.ask(t).ID

	// Without a usable wait preference the retry answers at once.
	for _, prefer := range []string{"", "wait=abc", "wait=-5", "return=minimal"} {
		if w := app.call(t, id, prefer); decodeProblem(t, w).Code != "approval_pending" {
			t.Fatalf("retry with Prefer %q: %d %s", prefer, w.Code, w.Body)
		}
	}

	// With one, it waits for the tap and runs the route once. A value
	// over the cap is cut to 60 seconds, not refused.
	got := make(chan *httptest.ResponseRecorder, 1)
	go func() { got <- app.call(t, id, "respond-async, wait=600") }()
	time.Sleep(100 * time.Millisecond)
	select {
	case w := <-got:
		t.Fatalf("the retry returned before the decision: %d %s", w.Code, w.Body)
	default:
	}
	start := time.Now()
	app.approve(t, id)
	select {
	case w := <-got:
		if w.Code != http.StatusNoContent || app.runs.Load() != 1 {
			t.Fatalf("the held retry after the grant: %d, runs %d: %s", w.Code, app.runs.Load(), w.Body)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("the held retry took %v after the grant", time.Since(start))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the held retry didn't return after the grant")
	}
	if w := app.call(t, id, "wait=60"); w.Code == http.StatusNoContent || app.runs.Load() != 1 {
		t.Fatalf("a second retry with a spent approval: %d, runs %d", w.Code, app.runs.Load())
	}

	// A denial ends the wait with approval_denied.
	id = app.ask(t).ID
	go func() { got <- app.call(t, id, "wait=60") }()
	time.Sleep(100 * time.Millisecond)
	if err := app.svc.Deny(t.Context(), app.human, id); err != nil {
		t.Fatal(err)
	}
	select {
	case w := <-got:
		if p := decodeProblem(t, w); p.Code != "approval_denied" || app.runs.Load() != 1 {
			t.Fatalf("the held retry after a denial: %d %s", w.Code, w.Body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the held retry didn't return after the denial")
	}
}

// TestApprovableWaitEndsWhenTheClientDisconnects runs a real server, so
// the request's context ends the way it does in production.
func TestApprovableWaitEndsWhenTheClientDisconnects(t *testing.T) {
	t.Parallel()
	app := newApprovableApp(t, humanNeed, nil)
	id := app.ask(t).ID
	srv := httptest.NewServer(app.handler)
	defer srv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		resp, err := srv.Client().Do(app.request(ctx, srv.URL+"/repos/api", id, "wait=60"))
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-app.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the server kept waiting after the client disconnected")
	}
	if err := <-errc; err == nil {
		t.Fatal("the canceled request got a response")
	}
	// The approval is untouched: after the tap, a retry runs once.
	app.approve(t, id)
	if w := app.call(t, id, ""); w.Code != http.StatusNoContent || app.runs.Load() != 1 {
		t.Fatalf("the retry after the disconnect and the grant: %d, runs %d", w.Code, app.runs.Load())
	}
}

// TestApprovableRefusesATokenRevokedDuringTheWait checks that the route
// never runs for an agent revoked, or under a session tree revoked, while
// its retry waited, and that the approval stays unspent.
func TestApprovableRefusesATokenRevokedDuringTheWait(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		revoke func(app *approvableApp) error
	}{
		{"agent", func(app *approvableApp) error {
			p, err := app.svc.Authenticate(t.Context(), app.agent)
			if err != nil {
				return err
			}
			return app.svc.RevokeAgent(t.Context(), p.Agent)
		}},
		{"owner's session tree", func(app *approvableApp) error {
			return app.svc.Revoke(t.Context(), app.human.Session)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := newApprovableApp(t, humanNeed, nil)
			id := app.ask(t).ID
			// The approver is another session of the same person, so it
			// outlives a revoked tree.
			_, approver, err := app.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan *httptest.ResponseRecorder, 1)
			go func() { got <- app.call(t, id, "wait=60") }()
			time.Sleep(100 * time.Millisecond)
			if err = tc.revoke(app); err != nil {
				t.Fatal(err)
			}
			// The grant wakes the wait at once.
			app.human = approver
			app.approve(t, id)
			select {
			case w := <-got:
				if w.Code != http.StatusUnauthorized || app.runs.Load() != 0 {
					t.Fatalf("the held retry after the revocation: %d, runs %d: %s", w.Code, app.runs.Load(), w.Body)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the held retry didn't return after the grant")
			}
			if a, err := app.svc.Approval(t.Context(), approver, id); err != nil || a.State != auth.ApprovalApproved {
				t.Fatalf("the approval after the refused retry: %+v, %v; want it approved and unspent", a, err)
			}
		})
	}
}

// TestApprovableAsksOnceAndLinksToTheConfiguredOrigin checks that a
// repeated refusal carries the same approval, with an absolute link built
// from configuration, never from the Host header the agent sends, a wait
// hint, and a fix an agent can act on.
func TestApprovableAsksOnceAndLinksToTheConfiguredOrigin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		svcOpts []auth.Option
		opts    []authhttp.Option
	}{
		{"prefix and origin", nil, []authhttp.Option{authhttp.WithOrigins("https://app.example"), authhttp.WithApprovalURL("/approve/")}},
		{"absolute prefix", nil, []authhttp.Option{authhttp.WithApprovalURL("https://app.example/approve/")}},
		{"service URL", []auth.Option{auth.WithApprovalURL("https://app.example/approve/")}, nil},
		{"service URL over a relative prefix", []auth.Option{auth.WithApprovalURL("https://app.example/approve/")}, []authhttp.Option{authhttp.WithApprovalURL("/approve/")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := newApprovableApp(t, humanNeed, tc.svcOpts, tc.opts...)
			ask := func() *auth.Problem {
				r := app.request(t.Context(), "https://evil.example/repos/api", "", "")
				r.Host = "evil.example"
				r.Header.Set("X-Forwarded-Host", "evil.example")
				w := httptest.NewRecorder()
				app.handler.ServeHTTP(w, r)
				<-app.exited
				p := decodeProblem(t, w)
				return &p
			}
			first := ask()
			a := first.Challenge.Approval
			if a.URL != "https://app.example/approve/"+a.ID || a.WaitHint != "wait=60" {
				t.Fatalf("the challenge: %+v", a)
			}
			if want := "Show the person this link: " + a.URL + ". Then retry with the header Tensile-Approval: " + a.ID + " and the header Prefer: wait=60. The request waits up to 60 seconds for the person's decision. If it answers approval_pending, retry it."; first.Fix != want {
				t.Fatalf("fix = %q, want %q", first.Fix, want)
			}
			if again := ask(); again.Challenge.Approval.ID != a.ID || again.Challenge.Approval.URL != a.URL {
				t.Fatalf("asking again: %+v, want approval %s", again.Challenge.Approval, a.ID)
			}
		})
	}
}

func TestApprovableTakesTheNeedsApprovalTTL(t *testing.T) {
	t.Parallel()
	need := humanNeed
	need.ApprovalTTL = 2 * time.Hour
	app := newApprovableApp(t, need, nil)
	if a := app.ask(t); a.ExpiresInSeconds != 7200 || a.WaitHint != "wait=60" {
		t.Fatalf("a 2-hour approval: %+v", a)
	}
	for _, bad := range []time.Duration{time.Second, 25 * time.Hour, -time.Hour} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Approvable with an ApprovalTTL of %v didn't panic", bad)
				}
			}()
			need.ApprovalTTL = bad
			authhttp.Approvable(need, func(*http.Request) auth.Action { return auth.Action{} })
		}()
	}
}

// TestApprovalWaitCapsTheWaitAndTheHint checks that WithApprovalWait caps
// both the wait and what the refusal offers, so the hint is always one the
// application keeps, and that with a cap of 0 the agent is told to poll.
func TestApprovalWaitCapsTheWaitAndTheHint(t *testing.T) {
	t.Parallel()
	origin := authhttp.WithOrigins("https://app.example")
	link := authhttp.WithApprovalURL("/approve/")
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		app := newApprovableApp(t, humanNeed, nil, origin, link, authhttp.WithApprovalWait(0))
		w := app.call(t, "", "")
		p := decodeProblem(t, w)
		a := p.Challenge.Approval
		if a.WaitHint != "" {
			t.Errorf("wait_hint = %q with waiting off", a.WaitHint)
		}
		want := "Show the person this link: " + a.URL + ". Then retry with the header Tensile-Approval: " + a.ID +
			". While it answers approval_pending, retry after the seconds in Retry-After."
		if p.Fix != want {
			t.Errorf("fix = %q, want %q", p.Fix, want)
		}
		// A retry that asks to wait answers at once, and its fix offers no wait.
		start := time.Now()
		w = app.call(t, a.ID, "wait=60")
		pending := decodeProblem(t, w)
		if pending.Code != "approval_pending" || time.Since(start) > time.Second {
			t.Fatalf("retry with waiting off: %s after %v", w.Body, time.Since(start))
		}
		if strings.Contains(pending.Fix, "Prefer") || w.Header().Get("Retry-After") == "" {
			t.Errorf("pending fix %q, Retry-After %q", pending.Fix, w.Header().Get("Retry-After"))
		}
	})
	t.Run("one second", func(t *testing.T) {
		t.Parallel()
		app := newApprovableApp(t, humanNeed, nil, origin, link, authhttp.WithApprovalWait(time.Second))
		p := decodeProblem(t, app.call(t, "", ""))
		a := p.Challenge.Approval
		want := "Show the person this link: " + a.URL + ". Then retry with the header Tensile-Approval: " + a.ID +
			" and the header Prefer: wait=1. The request waits up to 1 seconds for the person's decision. If it answers approval_pending, retry it."
		if a.WaitHint != "wait=1" || p.Fix != want {
			t.Errorf("hint %q, fix %q; want wait=1 and %q", a.WaitHint, p.Fix, want)
		}
		// A retry that asks for 60 seconds waits only the cap.
		start := time.Now()
		w := app.call(t, a.ID, "wait=60")
		took := time.Since(start)
		pending := decodeProblem(t, w)
		if pending.Code != "approval_pending" || took < 900*time.Millisecond || took > 3*time.Second {
			t.Fatalf("retry with a 1-second cap: %s after %v", w.Body, took)
		}
		if !strings.Contains(pending.Fix, "Prefer: wait=1.") {
			t.Errorf("pending fix %q offers more than the cap", pending.Fix)
		}
	})
	t.Run("over the maximum", func(t *testing.T) {
		t.Parallel()
		app := newApprovableApp(t, humanNeed, nil, authhttp.WithApprovalWait(10*time.Minute))
		if a := app.ask(t); a.WaitHint != "wait=60" {
			t.Errorf("wait_hint = %q with a 10-minute cap, want wait=60", a.WaitHint)
		}
	})
	t.Run("approval expires first", func(t *testing.T) {
		t.Parallel()
		var now atomic.Int64
		now.Store(time.Now().UnixNano())
		clock := auth.WithClock(func() time.Time { return time.Unix(0, now.Load()) })
		need := humanNeed
		need.ApprovalTTL = time.Minute
		app := newApprovableApp(t, need, []auth.Option{clock}, authhttp.WithApprovalWait(50*time.Second))
		if a := app.ask(t); a.WaitHint != "wait=50" {
			t.Fatalf("wait_hint = %q, want wait=50", a.WaitHint)
		}
		// 45 seconds later, asking again returns the same approval, which
		// has 15 seconds left: the hint offers no more than that.
		now.Add(int64(45 * time.Second))
		p := decodeProblem(t, app.call(t, "", ""))
		if a := p.Challenge.Approval; a.WaitHint != "wait=15" || !strings.Contains(p.Fix, "up to 15 seconds") {
			t.Errorf("hint %q, fix %q; want wait=15", a.WaitHint, p.Fix)
		}
	})
}
