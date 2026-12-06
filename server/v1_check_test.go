package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/dpop"
)

const appOrigin = "https://app.example.com"

func (s *v1Server) check(t *testing.T, body map[string]any) checkAnswer {
	t.Helper()
	status, out := s.call(t, http.MethodPost, "/v1/check", s.key, body)
	if status != http.StatusOK {
		t.Fatalf("check: %d %s", status, out)
	}
	var got checkAnswer
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// agentFixture is a person with one agent.
type agentFixture struct {
	human auth.Principal
	agent auth.Agent
}

func newAgentFixture(t *testing.T, s *v1Server) agentFixture {
	t.Helper()
	_, human, err := s.a.svc.StartSession(t.Context(), "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.a.svc.CreateAgent(t.Context(), human, auth.AgentSpec{Name: "bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	return agentFixture{human: human, agent: ag}
}

func TestCheckNeedsAProofForDPoPBoundTokens(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	f := newAgentFixture(t, s)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID, KeyThumbprint: jkt})
	if err != nil {
		t.Fatal(err)
	}
	url := appOrigin + "/repos/7"
	proof := func(method, target string) string {
		p, err := dpop.Sign(key, method, target, tok.Reveal(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	body := func(cred map[string]string, method, target string) map[string]any {
		return map[string]any{"credential": cred, "request": map[string]string{"method": method, "url": target}}
	}
	// As a bearer token, without its proof, it never authenticates.
	if got := s.check(t, body(map[string]string{"authorization": "Bearer " + tok.Reveal()}, "GET", url)); got.Allowed {
		t.Error("a bound token as a bearer token was allowed")
	}
	if got := s.check(t, body(map[string]string{"authorization": "DPoP " + tok.Reveal()}, "GET", url)); got.Allowed {
		t.Error("a bound token without a proof was allowed")
	}
	good := proof("GET", url)
	got := s.check(t, body(map[string]string{"authorization": "DPoP " + tok.Reveal(), "dpop": good}, "GET", url))
	if !got.Allowed || got.Principal == nil || got.Principal.Kind != "agent" || got.Principal.User != "usr_ada" {
		t.Fatalf("a bound token with its proof: %+v", got)
	}
	// A proof works once, and only for the method and URL it names.
	for name, c := range map[string]struct{ proof, method, url string }{
		"replayed":       {good, "GET", url},
		"another URL":    {proof("GET", appOrigin+"/repos/8"), "GET", url},
		"another method": {proof("DELETE", url), "GET", url},
		"another origin": {proof("GET", "https://evil.example/repos/7"), "GET", url},
	} {
		if got := s.check(t, body(map[string]string{"authorization": "DPoP " + tok.Reveal(), "dpop": c.proof}, c.method, c.url)); got.Allowed {
			t.Errorf("%s proof was allowed", name)
		}
	}
}

func TestCheckRotatesOldSessionCookies(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	tok, _, err := s.a.svc.StartSession(t.Context(), "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	req := func(cookie string) map[string]any {
		return map[string]any{"credential": map[string]string{"cookie": cookie}, "request": map[string]string{"url": appOrigin + "/"}}
	}
	// A fresh cookie isn't rotated.
	if got := s.check(t, req(tok.Reveal())); !got.Allowed || len(got.SetCookies) != 0 {
		t.Fatalf("fresh cookie: %+v", got)
	}
	s.a.v1.rotate = time.Nanosecond
	got := s.check(t, req(tok.Reveal()))
	if !got.Allowed || len(got.SetCookies) != 1 {
		t.Fatalf("old cookie: %+v", got)
	}
	c, err := http.ParseSetCookie(got.SetCookies[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != authhttp.CookieName || c.Value == tok.Reveal() || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("rotated cookie %q", got.SetCookies[0])
	}
	s.a.v1.rotate = rotateEvery
	if got := s.check(t, req(c.Value)); !got.Allowed {
		t.Errorf("the rotated cookie doesn't work: %+v", got)
	}
}

func TestCheckApprovalRoundTrip(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	f := newAgentFixture(t, s)
	tok, _, err := s.a.svc.Delegate(ctx, f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]string{"kind": "repo.delete", "resource": "7", "summary": "Delete the repository 7"}
	need := map[string]any{"action": "repo.delete", "human": true}
	call := func(id string, act map[string]string) map[string]any {
		var body struct {
			Allowed bool `json:"allowed"`
			Problem struct {
				Code      string `json:"code"`
				Challenge *struct {
					Approval *struct {
						ID string `json:"id"`
					} `json:"approval"`
				} `json:"challenge"`
			} `json:"problem"`
		}
		_, out := s.call(t, http.MethodPost, "/v1/check", s.key, map[string]any{
			"credential": map[string]string{"authorization": "Bearer " + tok.Reveal()},
			"request":    map[string]string{"method": "DELETE", "url": appOrigin + "/repos/7"},
			"need":       need,
			"approval":   map[string]any{"id": id, "action": act},
		})
		if jerr := json.Unmarshal(out, &body); jerr != nil {
			t.Fatal(jerr)
		}
		res := map[string]any{"allowed": body.Allowed, "code": body.Problem.Code}
		if c := body.Problem.Challenge; c != nil && c.Approval != nil {
			res["id"] = c.Approval.ID
		}
		return res
	}
	// Create: the agent misses a human-only need and gets an approval.
	first := call("", action)
	id, ok := first["id"].(string)
	if !ok || first["allowed"] != false || first["code"] != string(auth.CodeHumanRequired) || id == "" {
		t.Fatalf("first call: %v", first)
	}
	if got := call(id, action); got["allowed"] != false || got["code"] != "approval_pending" {
		t.Fatalf("before approval: %v", got)
	}
	// Approve, with a passkey receipt for exactly this approval.
	view, err := s.a.svc.Approval(ctx, f.human, id)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{
		User: "usr_ada", Method: auth.MethodPasskey, Factor: "cred", At: s.a.svc.Runtime().Now(), UserVerified: true,
		Receipt: &auth.Receipt{Approval: id, Digest: view.Digest},
	}
	if err := s.a.svc.Approve(ctx, f.human, id, proof); err != nil {
		t.Fatal(err)
	}
	// The approval covers only its own action.
	other := map[string]string{"kind": "repo.delete", "resource": "8", "summary": "Delete the repository 8"}
	if got := call(id, other); got["allowed"] != false {
		t.Fatalf("approval for another action: %v", got)
	}
	// Redeem once.
	if got := call(id, action); got["allowed"] != true {
		t.Fatalf("redeeming: %v", got)
	}
	if got := call(id, action); got["allowed"] != false {
		t.Fatalf("redeeming twice: %v", got)
	}
	if !strings.HasPrefix(id, "apr_") {
		t.Errorf("approval ID %q", id)
	}
}

// waitFixture is an agent with a pending approval, asked for through
// /v1/check, for the tests of waiting checks.
type waitFixture struct {
	s     *v1Server
	f     agentFixture
	token string
	id    string
}

var (
	waitAction = map[string]string{"kind": "repo.delete", "resource": "7", "summary": "Delete the repository 7"}
	waitNeed   = map[string]any{"action": "repo.delete", "human": true}
)

// waitAnswer is the part of a check answer that the wait tests read.
type waitAnswer struct {
	Allowed   bool `json:"allowed"`
	Principal *struct {
		Agent *string `json:"agent"`
	} `json:"principal"`
	Problem *struct {
		Code      string `json:"code"`
		Fix       string `json:"fix"`
		Detail    string `json:"detail"`
		Challenge *struct {
			Approval *struct {
				ID       string `json:"id"`
				WaitHint string `json:"wait_hint"`
			} `json:"approval"`
		} `json:"challenge"`
	} `json:"problem"`
	Headers map[string]string `json:"headers"`
}

func (a waitAnswer) code() string {
	if a.Problem == nil {
		return ""
	}
	return a.Problem.Code
}

// newWaitFixture asks for an approval with prefer as the check's Prefer
// header.
func newWaitFixture(t *testing.T, s *v1Server, prefer string) (*waitFixture, waitAnswer) {
	t.Helper()
	f := newAgentFixture(t, s)
	tok, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	w := &waitFixture{s: s, f: f, token: tok.Reveal()}
	first, err := w.check(t.Context(), "", prefer)
	if err != nil {
		t.Fatal(err)
	}
	if first.Problem == nil || first.Problem.Challenge == nil || first.Problem.Challenge.Approval == nil {
		t.Fatalf("no approval in the first check: %+v %+v", first, first.Problem)
	}
	w.id = first.Problem.Challenge.Approval.ID
	return w, first
}

// check calls /v1/check as the agent, with approval id when it isn't
// empty and the Prefer header when prefer isn't empty. It returns an
// error instead of failing, so goroutines can call it.
func (w *waitFixture) check(ctx context.Context, id, prefer string) (waitAnswer, error) {
	var out waitAnswer
	body, err := json.Marshal(map[string]any{
		"credential": map[string]string{"authorization": "Bearer " + w.token},
		"request":    map[string]string{"method": "DELETE", "url": appOrigin + "/repos/7"},
		"need":       waitNeed,
		"approval":   map[string]any{"id": id, "action": waitAction},
	})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.s.url+"/v1/check", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set(AppKeyHeader, w.s.key)
	if prefer != "" {
		req.Header.Set("Prefer", prefer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return out, fmt.Errorf("check answered %d", res.StatusCode)
	}
	err = json.NewDecoder(res.Body).Decode(&out)
	return out, err
}

// retry runs a waiting check in the background.
func (w *waitFixture) retry(ctx context.Context, prefer string) <-chan waitResult {
	got := make(chan waitResult, 1)
	go func() {
		start := time.Now()
		a, err := w.check(ctx, w.id, prefer)
		got <- waitResult{a, err, time.Since(start)}
	}()
	return got
}

type waitResult struct {
	answer waitAnswer
	err    error
	took   time.Duration
}

func (w *waitFixture) approve(t *testing.T, as auth.Principal) {
	t.Helper()
	view, err := w.s.a.svc.Approval(t.Context(), as, w.id)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{
		User: "usr_ada", Method: auth.MethodPasskey, Factor: "cred", At: w.s.a.svc.Runtime().Now(), UserVerified: true,
		Receipt: &auth.Receipt{Approval: w.id, Digest: view.Digest},
	}
	if err := w.s.a.svc.Approve(t.Context(), as, w.id, proof); err != nil {
		t.Fatal(err)
	}
}

// await returns the result of a background check, or fails after within.
func await(t *testing.T, got <-chan waitResult, within time.Duration) waitResult {
	t.Helper()
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r
	case <-time.After(within):
		t.Fatalf("the check didn't answer within %v", within)
	}
	return waitResult{}
}

// stillWaiting fails when the background check has already answered.
func stillWaiting(t *testing.T, got <-chan waitResult) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	select {
	case r := <-got:
		t.Fatalf("the check answered before the decision: %+v %v", r.answer, r.err)
	default:
	}
}

func TestCheckWaitsForTheDecision(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	w, _ := newWaitFixture(t, s, "wait=60")

	// The person approves 1 second into the wait; the check answers
	// allowed at once, as the agent, and the approval is spent.
	got := w.retry(t.Context(), "wait=30")
	stillWaiting(t, got)
	time.Sleep(800 * time.Millisecond)
	w.approve(t, w.f.human)
	r := await(t, got, 3*time.Second)
	if !r.answer.Allowed || r.answer.Principal == nil || r.answer.Principal.Agent == nil || *r.answer.Principal.Agent != string(w.f.agent.ID) {
		t.Fatalf("the held check after the grant: %+v", r.answer)
	}
	if r.took > 3*time.Second {
		t.Errorf("the held check took %v", r.took)
	}
	if a, err := w.check(t.Context(), w.id, "wait=30"); err != nil || a.Allowed || a.code() != "approval_invalid" {
		t.Fatalf("a second retry with a spent approval: %+v %v", a, err)
	}
	if n := s.a.v1.openWaits(); n != 0 {
		t.Errorf("%d waits still open", n)
	}

	// A denial ends the wait at once with approval_denied.
	w2, _ := newWaitFixture(t, s, "wait=60")
	got = w2.retry(t.Context(), "wait=30")
	stillWaiting(t, got)
	if err := s.a.svc.Deny(t.Context(), w2.f.human, w2.id); err != nil {
		t.Fatal(err)
	}
	if r := await(t, got, 2*time.Second); r.answer.code() != "approval_denied" {
		t.Fatalf("the held check after a denial: %+v", r.answer)
	}
}

// The server wraps Postgres in cachestore by default. Behind the cache, an
// agent still creates an approval through /v1/check, the person approves
// it, and the agent's retry redeems it, once.
func TestCheckRedeemsAnApprovalThroughTheCache(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, func(d *deps) { d.store = cachestore.New(d.store) })
	if _, ok := s.a.deps.store.(cachestore.Store); !ok {
		t.Fatalf("the store is %T, not a cache", s.a.deps.store)
	}
	w, _ := newWaitFixture(t, s, "")
	w.approve(t, w.f.human)
	a, err := w.check(t.Context(), w.id, "")
	if err != nil || !a.Allowed || a.Principal == nil || a.Principal.Agent == nil || *a.Principal.Agent != string(w.f.agent.ID) {
		t.Fatalf("the retry after the grant: %+v %v", a, err)
	}
	if a, err := w.check(t.Context(), w.id, ""); err != nil || a.Allowed || a.code() != "approval_invalid" {
		t.Fatalf("a second retry with a spent approval: %+v %v", a, err)
	}
}

func TestCheckWaitEndsAtExpiry(t *testing.T) {
	t.Parallel()
	// The service's clock runs offset ahead of real time.
	var offset atomic.Int64
	s := newV1ServerWith(t, func(d *deps) {
		d.svcOptions = append(d.svcOptions, auth.WithClock(func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }))
	})
	w, _ := newWaitFixture(t, s, "wait=60")
	// The approval lives 5 minutes; jump to 1 second before it expires.
	offset.Store(int64(5*time.Minute - time.Second))
	r := await(t, w.retry(t.Context(), "wait=60"), 5*time.Second)
	if r.answer.code() != "approval_invalid" || r.took > 4*time.Second {
		t.Fatalf("the held check at expiry: %+v after %v", r.answer, r.took)
	}
}

// TestCheckWaitRunsOutAsPending checks that a wait with no decision ends
// after the seconds asked for, as approval_pending with Retry-After.
func TestCheckWaitRunsOutAsPending(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	w, _ := newWaitFixture(t, s, "wait=60")
	r := await(t, w.retry(t.Context(), "wait=2"), 6*time.Second)
	if r.answer.code() != "approval_pending" || r.took < 1900*time.Millisecond || r.answer.Headers["Retry-After"] == "" {
		t.Fatalf("the wait that ran out: %+v after %v", r.answer, r.took)
	}
}

// TestCheckWaitRefusesARevokedToken checks that a token revoked during
// the wait never gets allowed, and that the approval stays unspent.
func TestCheckWaitRefusesARevokedToken(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	w, _ := newWaitFixture(t, s, "wait=60")
	got := w.retry(t.Context(), "wait=30")
	stillWaiting(t, got)
	if err := s.a.svc.RevokeAgent(t.Context(), w.f.agent.ID); err != nil {
		t.Fatal(err)
	}
	w.approve(t, w.f.human)
	r := await(t, got, 3*time.Second)
	if r.answer.Allowed || r.answer.code() != "unauthenticated" {
		t.Fatalf("the held check after the revocation: %+v", r.answer)
	}
	if a, err := s.a.svc.Approval(t.Context(), w.f.human, w.id); err != nil || a.State != auth.ApprovalApproved {
		t.Fatalf("the approval after the refused check: %+v, %v; want it approved and unspent", a, err)
	}
}

// TestCheckWaitsAreBounded checks the per-agent limit of 4 and the
// per-app-key limit, and that over either the check answers at once.
func TestCheckWaitsAreBounded(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// One agent holds 4 waits; its fifth answers at once. The server
	// counts a wait before the Service takes the agent's slot, so the
	// fifth can take a slot first and one of the four answers at once
	// instead. Restart any of the four that answered, and ask again.
	w, _ := newWaitFixture(t, s, "wait=60")
	held := make([]<-chan waitResult, auth.MaxApprovalWaitsPerAgent)
	for i := range held {
		held[i] = w.retry(ctx, "wait=60")
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		for i, ch := range held {
			select {
			case <-ch:
				held[i] = w.retry(ctx, "wait=60")
			default:
			}
		}
		waitUntilOpen(t, s, auth.MaxApprovalWaitsPerAgent)
		fifth, stop := context.WithTimeout(t.Context(), time.Second)
		a, err := w.check(fifth, w.id, "wait=60")
		stop()
		if err == nil && a.code() == "approval_pending" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fifth wait: %+v %v", a, err)
		}
	}
	cancel()
	waitUntilOpen(t, s, 0)

	// An app key over its limit answers at once, never 429.
	s.a.v1.mu.Lock()
	s.a.v1.maxKeyWaits = 2
	s.a.v1.mu.Unlock()
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	a, _ := newWaitFixture(t, s, "wait=60")
	b, _ := newWaitFixture(t, s, "wait=60")
	a.retry(ctx, "wait=60")
	b.retry(ctx, "wait=60")
	waitUntilOpen(t, s, 2)
	c, _ := newWaitFixture(t, s, "wait=60")
	start := time.Now()
	if ans, err := c.check(t.Context(), c.id, "wait=60"); err != nil || ans.code() != "approval_pending" || time.Since(start) > time.Second {
		t.Fatalf("a wait over the app key's limit: %+v %v after %v", ans, err, time.Since(start))
	}
}

func waitUntilOpen(t *testing.T, s *v1Server, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.a.v1.openWaits() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d waits open, want %d", s.a.v1.openWaits(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestCheckWaitEndsWhenTheAppDisconnects checks that a disconnected
// check releases its slot and leaves the approval untouched.
func TestCheckWaitEndsWhenTheAppDisconnects(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	w, _ := newWaitFixture(t, s, "wait=60")
	ctx, cancel := context.WithCancel(t.Context())
	got := w.retry(ctx, "wait=60")
	waitUntilOpen(t, s, 1)
	cancel()
	if r := <-got; r.err == nil {
		t.Fatalf("the canceled check got an answer: %+v", r.answer)
	}
	waitUntilOpen(t, s, 0)
	w.approve(t, w.f.human)
	if a, err := w.check(t.Context(), w.id, ""); err != nil || !a.Allowed {
		t.Fatalf("the retry after the disconnect and the grant: %+v %v", a, err)
	}
}

// TestCheckOffersOnlyTheAppsWait checks that the refusal offers the wait
// the app sent in Prefer, and none without it.
func TestCheckOffersOnlyTheAppsWait(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	for _, tc := range []struct{ prefer, hint string }{{"", ""}, {"wait=25", "wait=25"}, {"wait=600", "wait=60"}} {
		_, first := newWaitFixture(t, s, tc.prefer)
		a := first.Problem.Challenge.Approval
		if a.WaitHint != tc.hint {
			t.Errorf("Prefer %q: wait_hint %q, want %q", tc.prefer, a.WaitHint, tc.hint)
		}
		if tc.hint == "" && strings.Contains(first.Problem.Fix, "Prefer") {
			t.Errorf("Prefer %q: the fix offers a wait: %q", tc.prefer, first.Problem.Fix)
		}
		if tc.hint != "" && !strings.Contains(first.Problem.Fix, "Prefer: "+tc.hint+".") {
			t.Errorf("Prefer %q: fix %q", tc.prefer, first.Problem.Fix)
		}
	}
}

// TestShutdownEndsCheckWaits runs the server's own serve loop, so a wait
// ends the way it does when the process gets SIGTERM.
func TestShutdownEndsCheckWaits(t *testing.T) {
	t.Parallel()
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_LISTEN=127.0.0.1:0", "TENSILE_AUTH_OPS_LISTEN=127.0.0.1:0", "TENSILE_AUTH_SHUTDOWN_TIMEOUT=3s")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	addrs := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- s.a.serve(ctx, Env{Listening: func(api, _ string) { addrs <- api }}) }()
	select {
	case api := <-addrs:
		s.url = "http://" + api
	case <-time.After(10 * time.Second):
		t.Fatal("the server didn't listen")
	}
	w, _ := newWaitFixture(t, s, "wait=60")
	got := w.retry(t.Context(), "wait=60")
	waitUntilOpen(t, s, 1)
	start := time.Now()
	stop()
	r := await(t, got, 3*time.Second)
	if r.answer.code() != "approval_pending" || r.answer.Headers["Retry-After"] == "" {
		t.Fatalf("the wait at shutdown: %+v", r.answer)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve didn't return")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("shutdown took %v with a wait open; shutdown_timeout is 3s", took)
	}
}

// A check that names a resource is an MCP server asking whether a token
// was issued for it, so only an OAuth access token bound to that
// resource passes (invariant 158). A token bound to no resource, such as
// a session, an agent's token, or an OAuth token for the app's own API,
// isn't for the MCP server.
func TestCheckWithResourceAcceptsOnlyTokensForIt(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	f := newAgentFixture(t, s)
	mcp := appOrigin + "/mcp"
	bound, err := s.a.svc.Grant(t.Context(), f.human, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}, Resource: mcp})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.a.svc.Grant(t.Context(), f.human, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}, Resource: "https://other.example.com/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.a.svc.Grant(t.Context(), f.human, auth.GrantSpec{Client: "app", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := s.a.svc.StartSession(t.Context(), "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	check := func(tok, resource string) checkAnswer {
		body := map[string]any{
			"credential": map[string]string{"authorization": "Bearer " + tok},
			"request":    map[string]string{"method": "POST", "url": mcp},
		}
		if resource != "" {
			body["resource"] = resource
		}
		return s.check(t, body)
	}
	for name, tc := range map[string]struct {
		tok  string
		want bool
	}{
		"a token for the resource":     {bound.Access.Reveal(), true},
		"a token for another resource": {other.Access.Reveal(), false},
		"an OAuth token without one":   {plain.Access.Reveal(), false},
		"a person's session":           {session.Reveal(), false},
		"an agent's token":             {agent.Reveal(), false},
	} {
		got := check(tc.tok, mcp)
		if got.Allowed != tc.want {
			t.Errorf("%s: allowed = %v, want %v", name, got.Allowed, tc.want)
		}
		if !tc.want && (got.Problem == nil || got.Problem.Status != http.StatusUnauthorized) {
			t.Errorf("%s: problem = %+v, want a 401", name, got.Problem)
		}
	}
	// Without resource, the check is the app's own API: tokens bound to
	// no resource pass, and a token bound to one doesn't.
	if got := check(session.Reveal(), ""); !got.Allowed {
		t.Errorf("a session without resource: refused: %+v", got.Problem)
	}
	if got := check(bound.Access.Reveal(), ""); got.Allowed {
		t.Error("a token for the MCP server passed a check without resource")
	}
}
