package authadmin_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

var t0 = time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// limiter allows the first allow attempts of each action and user, and
// throttles the rest.
type limiter struct {
	mu       sync.Mutex
	allow    int
	seen     map[auth.Attempt]int
	attempts []auth.Attempt
}

func (l *limiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = append(l.attempts, a)
	l.seen[a]++
	if l.seen[a] > l.allow {
		return 42 * time.Second, nil
	}
	return 0, nil
}

func (*limiter) Report(context.Context, auth.Attempt, bool) {}

type env struct {
	t       *testing.T
	svc     *auth.Service
	store   *memstore.Store
	clock   *clock
	limiter *limiter
	server  http.Handler
	tokens  []auth.Token

	mu       sync.Mutex
	observed []auth.Event

	admin     auth.Token
	adminP    auth.Principal
	adminBot  auth.Token // an agent session delegated by the admin
	user      auth.Token
	userP     auth.Principal
	userAgent auth.Agent
	userBot   auth.Token // an agent session delegated by the user
}

func isAdmin(_ *http.Request, p auth.Principal) error {
	if p.User != "admin" {
		return authadmin.ErrNotAdmin
	}
	return nil
}

func newEnv(t *testing.T, opts ...authadmin.Option) *env {
	t.Helper()
	return newEnvWith(t, nil, opts...)
}

// newEnvWith is newEnv with extra service options.
func newEnvWith(t *testing.T, svcOpts []auth.Option, opts ...authadmin.Option) *env {
	t.Helper()
	e := &env{t: t, store: memstore.New(), clock: &clock{now: t0}, limiter: &limiter{allow: 100, seen: map[auth.Attempt]int{}}}
	svc, err := auth.New(e.store, append([]auth.Option{
		auth.WithClock(e.clock.Now), auth.WithLimiter(e.limiter),
		auth.WithSignup(auth.SignupPolicy{Scopes: []string{"read"}}),
		auth.WithObserver(func(_ context.Context, ev auth.Event) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.observed = append(e.observed, ev)
		}),
	}, svcOpts...)...)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	h, err := authadmin.New(svc, isAdmin, opts...)
	if err != nil {
		t.Fatal(err)
	}
	e.server = authhttp.Middleware(svc)(h)
	e.admin, e.adminP = e.human("admin")
	adminAgent := e.agent(e.adminP)
	e.adminBot = e.delegate(e.adminP, adminAgent.ID)
	e.user, e.userP = e.human("u1")
	e.userAgent = e.agent(e.userP)
	e.userBot = e.delegate(e.userP, e.userAgent.ID)
	return e
}

func (e *env) human(u auth.UserID) (auth.Token, auth.Principal) {
	e.t.Helper()
	tok, p, err := e.svc.StartSession(e.t.Context(), u, auth.StartOptions{Scopes: []string{"read", "write"}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.tokens = append(e.tokens, tok)
	return tok, p
}

func (e *env) agent(owner auth.Principal) auth.Agent {
	e.t.Helper()
	a, err := e.svc.CreateAgent(e.t.Context(), owner, auth.AgentSpec{Name: "bot of " + string(owner.User), Scopes: []string{"read"}})
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) delegate(parent auth.Principal, a auth.AgentID) auth.Token {
	e.t.Helper()
	tok, _, err := e.svc.Delegate(e.t.Context(), parent, auth.DelegateSpec{Agent: a, Scopes: []string{"read"}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.tokens = append(e.tokens, tok)
	return tok
}

type response struct {
	status int
	header http.Header
	raw    string
	body   map[string]any
}

func (r *response) code() string {
	if code, ok := r.body["code"].(string); ok {
		return code
	}
	return ""
}

// obj and list read a JSON object or an array of objects.
func obj(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%v is not a JSON object", v)
	}
	return m
}

func list(t *testing.T, v any) []map[string]any {
	t.Helper()
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("%v is not a JSON array", v)
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, obj(t, it))
	}
	return out
}

func str(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%v is not a JSON string", v)
	}
	return s
}

func (e *env) do(method, path string, tok auth.Token) *response {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, path, http.NoBody)
	if tok != (auth.Token{}) {
		req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	}
	rec := httptest.NewRecorder()
	e.server.ServeHTTP(rec, req)
	out := &response{status: rec.Code, header: rec.Header(), raw: rec.Body.String()}
	if err := json.Unmarshal(rec.Body.Bytes(), &out.body); err != nil {
		e.t.Fatalf("%s %s: response isn't a JSON object: %v: %q", method, path, err, out.raw)
	}
	want := "application/json"
	if rec.Code >= 400 {
		want = "application/problem+json"
		if out.body["type"] != "urn:tensile:auth:problem:"+out.code() || out.body["title"] == "" {
			e.t.Fatalf("%s %s: problem without a type or title: %s", method, path, out.raw)
		}
	}
	if ct := rec.Header().Get("Content-Type"); ct != want {
		e.t.Fatalf("%s %s: Content-Type = %q, want %q", method, path, ct, want)
	}
	return out
}

func (e *env) expect(method, path string, tok auth.Token, status int, code string) *response {
	e.t.Helper()
	r := e.do(method, path, tok)
	if r.status != status || r.code() != code {
		e.t.Fatalf("%s %s = %d %q, want %d %q: %s", method, path, r.status, r.code(), status, code, r.raw)
	}
	return r
}

func (e *env) events(f auth.EventFilter) []auth.Event {
	e.t.Helper()
	f.Limit = 1000
	evs, err := e.svc.Events(e.t.Context(), f)
	if err != nil {
		e.t.Fatal(err)
	}
	return evs
}

func (e *env) live(id auth.SessionID) bool {
	e.t.Helper()
	infos, err := e.svc.Sessions(e.t.Context(), "u1")
	if err != nil {
		e.t.Fatal(err)
	}
	for i := range infos {
		if infos[i].ID == id {
			return infos[i].RevokedAt.IsZero()
		}
	}
	e.t.Fatalf("session %s not found", id)
	return false
}

// routes returns a request for every built-in route, with real IDs.
func (e *env) routes() (reads, changes [][2]string) {
	u, s, a := "u1", string(e.userP.Session), string(e.userAgent.ID)
	reads = [][2]string{
		{"GET", "/v1/openapi.json"},
		{"GET", "/v1/users"},
		{"GET", "/v1/users/" + u},
		{"GET", "/v1/users/" + u + "/sessions"},
		{"GET", "/v1/users/" + u + "/sessions/" + s},
		{"GET", "/v1/agents"},
		{"GET", "/v1/agents/" + a},
		{"GET", "/v1/events"},
		{"GET", "/v1/alerts"},
	}
	changes = [][2]string{
		{"POST", "/v1/users/" + u + "/sessions/" + s + "/revoke"},
		{"POST", "/v1/users/" + u + "/revoke"},
		{"POST", "/v1/agents/" + a + "/revoke"},
	}
	return reads, changes
}

func TestAnonymousRequestsAreUnauthenticated(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reads, changes := e.routes()
	unknown := [][2]string{{"GET", "/v1/nothing"}, {"DELETE", "/v1/users/u1"}}
	for _, rt := range append(append(reads, changes...), unknown...) {
		r := e.expect(rt[0], rt[1], auth.Token{}, http.StatusUnauthorized, "unauthenticated")
		if r.header.Get("WWW-Authenticate") == "" {
			t.Fatalf("%s %s: no WWW-Authenticate challenge", rt[0], rt[1])
		}
	}
	if !e.live(e.userP.Session) {
		t.Fatal("an anonymous request revoked a session")
	}
}

func TestNonAdminsAreForbidden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reads, changes := e.routes()
	for _, tok := range []auth.Token{e.user, e.userBot} {
		for _, rt := range append(reads, changes...) {
			e.expect(rt[0], rt[1], tok, http.StatusForbidden, "forbidden")
		}
	}
	if !e.live(e.userP.Session) {
		t.Fatal("a non-admin request revoked a session")
	}
	// The store keeps at most FailureLimits.PerKey of these each minute;
	// the observer sees every one.
	var denied []auth.Event
	e.mu.Lock()
	for i := range e.observed {
		if e.observed[i].Kind == auth.EventAccessDenied {
			denied = append(denied, e.observed[i])
		}
	}
	e.mu.Unlock()
	if want := 2 * (len(reads) + len(changes)); len(denied) != want {
		t.Fatalf("recorded %d access_denied events, want %d", len(denied), want)
	}
	for i := range denied {
		if denied[i].Reason != authadmin.ReasonNotAdmin || !strings.HasPrefix(denied[i].Action, "admin.") {
			t.Fatalf("denial recorded as %+v", denied[i])
		}
	}
}

func TestAuthorizerOutageIsUnavailable(t *testing.T) {
	t.Parallel()
	store := memstore.New()
	svc, err := auth.New(store)
	if err != nil {
		t.Fatal(err)
	}
	h, err := authadmin.New(svc, func(*http.Request, auth.Principal) error { return errors.New("directory is down") })
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, svc: svc, server: authhttp.Middleware(svc)(h)}
	tok, _, err := svc.StartSession(t.Context(), "admin", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.expect("GET", "/v1/users", tok, http.StatusServiceUnavailable, "unavailable")
}

func TestChangesNeedAFreshHumanSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.clock.Advance(authadmin.DefaultFreshness + time.Second)
	reads, changes := e.routes()
	for _, rt := range reads {
		e.expect(rt[0], rt[1], e.admin, http.StatusOK, "")
	}
	for _, rt := range changes {
		e.expect(rt[0], rt[1], e.admin, http.StatusForbidden, "step_up_required")
	}
	if !e.live(e.userP.Session) {
		t.Fatal("a stale session revoked a session")
	}
	stale := e.events(auth.EventFilter{User: "admin", Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if len(stale) != len(changes) || stale[0].Reason != auth.ReasonNotFresh {
		t.Fatalf("stale changes recorded %+v, want %d not_fresh denials", stale, len(changes))
	}
}

func TestAgentsFollowTheSameRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reads, changes := e.routes()
	// The admin's agent passes the Authorizer, so it can read, but agents
	// are never fresh, so it can't change anything.
	for _, rt := range reads {
		e.expect(rt[0], rt[1], e.adminBot, http.StatusOK, "")
	}
	for _, rt := range changes {
		e.expect(rt[0], rt[1], e.adminBot, http.StatusForbidden, "human_required")
	}
	if !e.live(e.userP.Session) {
		t.Fatal("an agent revoked a session")
	}
}

func TestChangesRecordTheActor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, changes := e.routes()
	for _, rt := range changes {
		e.expect(rt[0], rt[1], e.admin, http.StatusOK, "")
	}
	want := auth.Actor{User: "admin", Session: e.adminP.Session}
	evs := e.events(auth.EventFilter{Actor: "admin"})
	kinds := make([]auth.EventKind, 0, len(evs))
	for i := range evs {
		kinds = append(kinds, evs[i].Kind)
		if evs[i].Actor != want || evs[i].User != "u1" {
			t.Fatalf("change recorded as %+v, want actor %+v and user u1", evs[i], want)
		}
	}
	if !slices.Equal(kinds, []auth.EventKind{auth.EventSessionRevoked, auth.EventUserRevoked, auth.EventAgentRevoked}) {
		t.Fatalf("admin changes recorded kinds %v", kinds)
	}
	// The audit log route shows the actor too.
	r := e.expect("GET", "/v1/events?actor=admin&order=asc", e.admin, http.StatusOK, "")
	first := list(e.t, r.body["events"])[0]
	if actor := obj(e.t, first["actor"]); actor["user_id"] != "admin" || actor["session_id"] != string(e.adminP.Session) {
		t.Fatalf("GET /v1/events actor = %v", actor)
	}
}

func TestChangesAreRateLimited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.limiter.allow = 1
	path := "/v1/users/u1/sessions/" + string(e.userP.Session) + "/revoke"
	e.expect("POST", path, e.admin, http.StatusOK, "")
	r := e.expect("POST", path, e.admin, http.StatusTooManyRequests, "throttled")
	if got := r.header.Get("Retry-After"); got != "42" {
		t.Fatalf("Retry-After = %q, want 42", got)
	}
	// Reads don't pass the limiter.
	for range 3 {
		e.expect("GET", "/v1/users", e.admin, http.StatusOK, "")
	}
	e.limiter.mu.Lock()
	defer e.limiter.mu.Unlock()
	want := auth.Attempt{Action: authadmin.ActionRevokeSession, User: "admin"}
	if len(e.limiter.attempts) != 2 || e.limiter.attempts[0] != want {
		t.Fatalf("limiter saw %+v, want two of %+v", e.limiter.attempts, want)
	}
	if n := len(e.events(auth.EventFilter{Kinds: []auth.EventKind{auth.EventAttemptThrottled}})); n != 1 {
		t.Fatalf("recorded %d attempt_throttled events, want 1", n)
	}
}

func TestResponsesContainNoSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reads, changes := e.routes()
	var bodies []string
	for _, rt := range append(reads, changes...) {
		bodies = append(bodies, e.expect(rt[0], rt[1], e.admin, http.StatusOK, "").raw)
	}
	for _, tok := range e.tokens {
		raw := tok.Reveal()
		sum := sha256.Sum256([]byte(raw))
		secrets := []string{raw, raw[4:], hex.EncodeToString(sum[:])}
		for _, b := range bodies {
			for _, s := range secrets {
				if strings.Contains(b, s) {
					t.Fatalf("a response contains a token or its hash: %s", b)
				}
			}
		}
	}
	for _, b := range bodies[1:] { // bodies[0] is the OpenAPI document.
		if strings.Contains(b, "tss_") || strings.Contains(b, "tsa_") || strings.Contains(b, "hash") {
			t.Fatalf("a response contains something that looks like a token: %s", b)
		}
	}
}

func TestRevokeSessionRevokesItsBranch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	// u1's human session delegated userBot. Delegate a sub-agent from it,
	// and a second branch from the human session.
	botP, err := e.svc.Authenticate(ctx, e.userBot.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	_, sub, err := e.svc.Delegate(ctx, botP, auth.DelegateSpec{Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := e.svc.Delegate(ctx, e.userP, auth.DelegateSpec{Agent: e.userAgent.ID, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	tree := e.expect("GET", "/v1/users/u1/sessions/"+string(e.userP.Session), e.admin, http.StatusOK, "")
	if n := len(list(e.t, tree.body["descendants"])); n != 3 {
		t.Fatalf("the human session has %d descendants, want 3: %s", n, tree.raw)
	}
	path := "/v1/users/u1/sessions/" + string(botP.Session)
	// The session must belong to the user in the path.
	e.expect("POST", "/v1/users/admin/sessions/"+string(botP.Session)+"/revoke", e.admin, http.StatusNotFound, "not_found")
	e.expect("POST", "/v1/users/u1/sessions/ses_missing/revoke", e.admin, http.StatusNotFound, "not_found")
	r := e.expect("POST", path+"/revoke", e.admin, http.StatusOK, "")
	if obj(e.t, r.body["session"])["state"] != "revoked" {
		t.Fatalf("revoked session reads back as %v", r.body["session"])
	}
	desc := list(e.t, r.body["descendants"])
	if len(desc) != 1 || desc[0]["id"] != string(sub.Session) || desc[0]["state"] != "revoked" {
		t.Fatalf("descendants after revoke = %v, want the revoked sub-agent", desc)
	}
	if !e.live(e.userP.Session) || !e.live(other.Session) || e.live(sub.Session) {
		t.Fatal("revoking a branch changed sessions outside it")
	}
	// Revoking again succeeds and changes nothing.
	e.expect("POST", path+"/revoke", e.admin, http.StatusOK, "")
}

func TestRevokeUserAndAgent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.expect("POST", "/v1/agents/"+string(e.userAgent.ID)+"/revoke", e.admin, http.StatusOK, "")
	agent := obj(e.t, r.body["agent"])
	if agent["state"] != "disabled" || agent["owner_id"] != "u1" || agent["disabled_at"] == nil {
		t.Fatalf("revoked agent = %v", agent)
	}
	if s := list(e.t, r.body["sessions"]); len(s) != 1 || s[0]["state"] != "revoked" {
		t.Fatalf("revoked agent's sessions = %v", s)
	}
	r = e.expect("POST", "/v1/users/u1/revoke", e.admin, http.StatusOK, "")
	if u := obj(e.t, r.body["user"]); u["live_sessions"] != 0.0 || u["active_agents"] != 0.0 {
		t.Fatalf("revoked user = %v", u)
	}
	if e.live(e.userP.Session) {
		t.Fatal("POST /v1/users/u1/revoke left a live session")
	}
	e.expect("POST", "/v1/users/nobody/revoke", e.admin, http.StatusNotFound, "not_found")
	e.expect("POST", "/v1/agents/agt_missing/revoke", e.admin, http.StatusNotFound, "not_found")
}

func TestUsersAndSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.expect("GET", "/v1/users/u1", e.admin, http.StatusOK, "")
	u := obj(e.t, r.body["user"])
	if u["id"] != "u1" || u["live_sessions"] != 2.0 || u["active_agents"] != 1.0 || u["last_seen_at"] != t0.Format(time.RFC3339) {
		t.Fatalf("GET /v1/users/u1 = %v", u)
	}
	r = e.expect("GET", "/v1/users/u1/sessions", e.admin, http.StatusOK, "")
	sessions := list(e.t, r.body["sessions"])
	if len(sessions) != 2 {
		t.Fatalf("u1 has %d sessions, want 2", len(sessions))
	}
	human, bot := sessions[0], sessions[1]
	if human["kind"] != "human" {
		human, bot = bot, human
	}
	if human["kind"] != "human" || human["state"] != "live" || human["parent_id"] != nil ||
		bot["kind"] != "agent" || bot["parent_id"] != human["id"] || bot["agent_id"] != string(e.userAgent.ID) ||
		bot["depth"] != 1.0 || bot["idle_timeout_seconds"] != auth.DefaultPolicy().AgentIdle.Seconds() {
		t.Fatalf("GET /v1/users/u1/sessions = %v", sessions)
	}
	e.expect("GET", "/v1/users/nobody", e.admin, http.StatusNotFound, "not_found")
	e.expect("GET", "/v1/users/nobody/sessions", e.admin, http.StatusNotFound, "not_found")
	e.expect("GET", "/v1/users/u1/sessions/ses_missing", e.admin, http.StatusNotFound, "not_found")
	e.expect("GET", "/v1/agents/agt_missing", e.admin, http.StatusNotFound, "not_found")
	r = e.expect("GET", "/v1/agents?owner=u1", e.admin, http.StatusOK, "")
	if agents := list(e.t, r.body["agents"]); len(agents) != 1 || agents[0]["state"] != "active" {
		t.Fatalf("GET /v1/agents?owner=u1 = %v", agents)
	}
}

// pageAll follows next_cursor from path and returns the IDs of key's
// items.
func (e *env) pageAll(path, key, id string) []string {
	e.t.Helper()
	var ids []string
	next := path
	for {
		r := e.expect("GET", next, e.admin, http.StatusOK, "")
		for _, it := range list(e.t, r.body[key]) {
			ids = append(ids, fmt.Sprint(it[id]))
		}
		c, ok := r.body["next_cursor"].(string)
		if !ok {
			return ids
		}
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		next = path + sep + "cursor=" + url.QueryEscape(c)
	}
}

func TestPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := range 5 {
		e.human(auth.UserID(fmt.Sprint("p", i)))
	}
	users := e.pageAll("/v1/users?limit=2", "users", "id")
	if !slices.Equal(users, []string{"admin", "p0", "p1", "p2", "p3", "p4", "u1"}) {
		t.Fatalf("paged users = %v", users)
	}
	agents := e.pageAll("/v1/agents?limit=1", "agents", "id")
	if len(agents) != 2 || !slices.IsSorted(agents) {
		t.Fatalf("paged agents = %v", agents)
	}
	all := e.events(auth.EventFilter{})
	desc := e.pageAll("/v1/events?limit=3", "events", "seq")
	asc := e.pageAll("/v1/events?limit=4&order=asc", "events", "seq")
	if len(desc) != len(all) || len(asc) != len(all) {
		t.Fatalf("paged %d events newest first and %d oldest first, want %d", len(desc), len(asc), len(all))
	}
	slices.Reverse(desc)
	if !slices.Equal(desc, asc) || asc[0] != strconv.FormatInt(all[0].Seq, 10) {
		t.Fatalf("newest-first pages %v don't reverse oldest-first pages %v", desc, asc)
	}
	started := e.pageAll("/v1/events?kind=session_started&user=p1", "events", "kind")
	if !slices.Equal(started, []string{"session_started"}) {
		t.Fatalf("filtered events = %v", started)
	}
	both := e.pageAll("/v1/events?kind=session_started,agent_created&kind=session_delegated&user=u1", "events", "kind")
	if len(both) != 3 {
		t.Fatalf("events of three kinds for u1 = %v", both)
	}
}

func TestBadRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.expect("GET", "/v1/users?limit=1", e.admin, http.StatusOK, "")
	usersCursor := str(t, r.body["next_cursor"])
	r = e.expect("GET", "/v1/events?limit=1", e.admin, http.StatusOK, "")
	descCursor := str(t, r.body["next_cursor"])
	for _, path := range []string{
		"/v1/agents?cursor=" + usersCursor,
		"/v1/events?cursor=" + usersCursor,
		"/v1/events?order=asc&cursor=" + descCursor,
		"/v1/users?cursor=not-base64!",
		"/v1/users?cursor=" + url.QueryEscape("dXNlcnM"),
	} {
		e.expect("GET", path, e.admin, http.StatusBadRequest, "invalid_cursor")
	}
	for _, path := range []string{
		"/v1/users?limit=0", "/v1/users?limit=201", "/v1/users?limit=x", "/v1/users?limit=1&limit=2",
		"/v1/users?filter=x", "/v1/events?order=up", "/v1/events?kind=Bad-Kind", "/v1/alerts?since=yesterday",
		"/v1/alerts?since=2020-01-01T00:00:00Z", "/v1/agents?owner=a%20b", "/v1/users/a%00b",
	} {
		e.expect("GET", path, e.admin, http.StatusBadRequest, "invalid_request")
	}
	e.expect("GET", "/v1/nothing", e.admin, http.StatusNotFound, "not_found")
	e.expect("GET", "/v1/nothing", e.user, http.StatusForbidden, "forbidden")
	e.expect("GET", "/v2/users", e.admin, http.StatusNotFound, "not_found")
	r = e.expect("DELETE", "/v1/users/u1", e.admin, http.StatusMethodNotAllowed, "method_not_allowed")
	if r.header.Get("Allow") != "GET" {
		t.Fatalf("Allow = %q, want GET", r.header.Get("Allow"))
	}
	r = e.expect("GET", "/v1/agents/x/revoke", e.admin, http.StatusMethodNotAllowed, "method_not_allowed")
	if r.header.Get("Allow") != "POST" {
		t.Fatalf("Allow = %q, want POST", r.header.Get("Allow"))
	}
}

func TestAddedRoutesPassTheSamePipeline(t *testing.T) {
	t.Parallel()
	var got auth.Actor
	e := newEnv(t, authadmin.WithRoutes(
		authadmin.Route{
			Method: "GET", Path: "/v1/settings/signup", Action: "admin.get_signup",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if err := authadmin.WriteJSON(w, http.StatusOK, map[string]bool{"open": true}); err != nil {
					t.Error(err)
				}
			}),
		},
		authadmin.Route{
			Method: "POST", Path: "/v1/settings/signup", Action: "admin.update_signup", Changes: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = auth.ActorFrom(r.Context())
				if err := authadmin.WriteError(w, &authadmin.Error{Status: http.StatusConflict, Code: "invalid_request", Message: "test"}); err != nil {
					t.Error(err)
				}
			}),
		},
	))
	e.expect("GET", "/v1/settings/signup", e.adminBot, http.StatusOK, "")
	e.expect("GET", "/v1/settings/signup", e.user, http.StatusForbidden, "forbidden")
	e.expect("POST", "/v1/settings/signup", e.adminBot, http.StatusForbidden, "human_required")
	if !got.IsZero() {
		t.Fatal("an added change ran for an agent")
	}
	e.expect("POST", "/v1/settings/signup", e.admin, http.StatusConflict, "invalid_request")
	if got.User != "admin" {
		t.Fatalf("added change ran with actor %+v, want admin", got)
	}
	e.limiter.mu.Lock()
	defer e.limiter.mu.Unlock()
	if len(e.limiter.attempts) != 1 || e.limiter.attempts[0].Action != "admin.update_signup" {
		t.Fatalf("limiter saw %+v", e.limiter.attempts)
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	h := http.NotFoundHandler()
	bad := map[string]struct {
		svc  *auth.Service
		auth authadmin.Authorizer
		opts []authadmin.Option
	}{
		"no service":     {nil, isAdmin, nil},
		"no authorizer":  {svc, nil, nil},
		"zero freshness": {svc, isAdmin, []authadmin.Option{authadmin.WithFreshness(0)}},
		"bad policy":     {svc, isAdmin, []authadmin.Option{authadmin.WithAlertPolicy(authadmin.AlertPolicy{})}},
		"route outside v1": {svc, isAdmin, []authadmin.Option{authadmin.WithRoutes(authadmin.Route{
			Method: "GET", Path: "/x", Action: "a", Handler: h,
		})}},
		"duplicate route": {svc, isAdmin, []authadmin.Option{authadmin.WithRoutes(authadmin.Route{
			Method: "GET", Path: "/v1/users", Action: "a", Handler: h,
		})}},
	}
	for name, tt := range bad {
		if _, err := authadmin.New(tt.svc, tt.auth, tt.opts...); err == nil {
			t.Errorf("New with %s succeeded", name)
		}
	}
}

func TestUnclaimedAgents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reg, err := e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Signed up", Type: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	r := e.expect("GET", "/v1/agents?unclaimed=true", e.admin, http.StatusOK, "")
	agents := list(t, r.body["agents"])
	if len(agents) != 1 {
		t.Fatalf("unclaimed agents = %v, want 1", agents)
	}
	a := agents[0]
	if a["id"] != string(reg.Agent.ID) || a["state"] != "unclaimed" || a["owner_id"] != nil ||
		a["claimed_type"] != "claude-code" || a["type_verified"] != false ||
		a["claim_by"] != reg.Agent.ClaimBy.UTC().Format(time.RFC3339) {
		t.Fatalf("unclaimed agent = %v", a)
	}
	// Its signup sessions belong to no user, so they aren't listed, and the
	// empty user never appears among users.
	r = e.expect("GET", "/v1/agents/"+string(reg.Agent.ID), e.admin, http.StatusOK, "")
	if s := list(t, r.body["sessions"]); len(s) != 0 {
		t.Fatalf("unclaimed agent's sessions = %v", s)
	}
	for _, u := range list(t, e.expect("GET", "/v1/users", e.admin, http.StatusOK, "").body["users"]) {
		if u["id"] == "" {
			t.Fatal("GET /v1/users lists the empty user")
		}
	}
	// The unclaimed agent itself isn't an administrator.
	e.expect("GET", "/v1/users", reg.Token, http.StatusForbidden, "forbidden")
	e.expect("GET", "/v1/agents?unclaimed=true&owner=u1", e.admin, http.StatusBadRequest, "invalid_request")
	e.expect("GET", "/v1/agents?unclaimed=yes", e.admin, http.StatusBadRequest, "invalid_request")
	if n := len(list(t, e.expect("GET", "/v1/agents?unclaimed=false", e.admin, http.StatusOK, "").body["agents"])); n != 3 {
		t.Fatalf("unclaimed=false listed %d agents, want all 3", n)
	}
	// Revoking it disables it and ends its signup session.
	r = e.expect("POST", "/v1/agents/"+string(reg.Agent.ID)+"/revoke", e.admin, http.StatusOK, "")
	if obj(t, r.body["agent"])["state"] != "disabled" {
		t.Fatalf("revoked unclaimed agent = %v", r.body["agent"])
	}
	if _, err := e.svc.Authenticate(t.Context(), reg.Token.Reveal()); err == nil {
		t.Fatal("a revoked unclaimed agent's token still authenticates")
	}
}

func TestSignupSettingsShowThePolicyInEffect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.expect("GET", "/v1/signup/settings", e.admin, http.StatusOK, "")
	b := r.body
	if b["enabled"] != true || b["source"] != "code" || b["claim_window_seconds"] != 604800.0 ||
		b["session_idle_seconds"] != 86400.0 || b["max_unclaimed"] != 10000.0 || b["require_verified_type"] != false {
		t.Fatalf("signup settings = %v", b)
	}
	if scopes, ok := b["scopes"].([]any); !ok || len(scopes) != 1 || scopes[0] != "read" {
		t.Fatalf("scopes = %v, want [read]", b["scopes"])
	}
	hooks, ok := b["hooks"].(map[string]any)
	if !ok || hooks["verifier"] != false || hooks["work_check"] != false || hooks["admit"] != false {
		t.Fatalf("hooks = %v", b["hooks"])
	}
	// Agents read it too, and non-admins can't.
	e.expect("GET", "/v1/signup/settings", e.adminBot, http.StatusOK, "")
	e.expect("GET", "/v1/signup/settings", e.user, http.StatusForbidden, "forbidden")
}

func TestSignupSettingsWhenSignupIsOff(t *testing.T) {
	t.Parallel()
	store := memstore.New()
	svc, err := auth.New(store)
	if err != nil {
		t.Fatal(err)
	}
	h, err := authadmin.New(svc, isAdmin)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "admin", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/signup/settings", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	rec := httptest.NewRecorder()
	authhttp.Middleware(svc)(h).ServeHTTP(rec, req)
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || got["enabled"] != false {
		t.Fatalf("signup settings with signup off = %d %s", rec.Code, rec.Body)
	}
	if scopes, ok := got["scopes"].([]any); !ok || len(scopes) != 0 {
		t.Fatalf("scopes = %v, want []", got["scopes"])
	}
}

// send makes a request with a JSON body and headers.
func (e *env) send(method, path string, tok auth.Token, body string, header map[string]string) *response {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.server.ServeHTTP(rec, req)
	out := &response{status: rec.Code, header: rec.Header(), raw: rec.Body.String()}
	if err := json.Unmarshal(rec.Body.Bytes(), &out.body); err != nil {
		e.t.Fatalf("%s %s: response isn't a JSON object: %v: %q", method, path, err, out.raw)
	}
	return out
}

// mfaAdmin starts an admin session that signed in with a passkey just now.
func (e *env) mfaAdmin() auth.Token {
	e.t.Helper()
	tok, _, err := e.svc.StartSession(e.t.Context(), "admin", auth.StartOptions{
		Scopes: []string{"read", "write"},
		Proofs: []auth.Proof{{User: "admin", Method: auth.MethodPasskey, Factor: "passkey:1", At: e.clock.Now(), UserVerified: true}},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func TestSignupOverrideThroughTheAPI(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, []auth.Option{auth.WithSignupOverrides()})
	r := e.expect("GET", "/v1/signup/settings", e.admin, http.StatusOK, "")
	if r.body["source"] != "code_and_override" || r.body["version"] != 0.0 || r.header.Get("ETag") != `"0"` || r.body["code"] == nil {
		t.Fatalf("settings with overrides on = %v (ETag %q)", r.body, r.header.Get("ETag"))
	}
	put := func(tok auth.Token, body, ifMatch string) *response {
		h := map[string]string{}
		if ifMatch != "" {
			h["If-Match"] = ifMatch
		}
		return e.send("PUT", "/v1/signup/settings", tok, body, h)
	}
	admin := e.mfaAdmin()
	pause := `{"paused":true,"max_unclaimed":3,"claim_window_seconds":0,"scopes":null,"deny_types":["bad-bot"],"require_verified_type":false}`
	for _, c := range []struct {
		name, body, ifMatch, code string
		tok                       auth.Token
		status                    int
	}{
		{"no If-Match", pause, "", "precondition_required", admin, http.StatusPreconditionRequired},
		{"single-factor admin", pause, `"0"`, "stronger_factor_required", e.admin, http.StatusForbidden},
		{"an agent", pause, `"0"`, "human_required", e.adminBot, http.StatusForbidden},
		{"not an admin", pause, `"0"`, "forbidden", e.user, http.StatusForbidden},
		{"widening the quota", `{"max_unclaimed":99999999}`, `"0"`, "invalid_request", admin, http.StatusBadRequest},
		{"a scope outside the code", `{"scopes":["admin"]}`, `"0"`, "invalid_request", admin, http.StatusBadRequest},
		{"an unknown field", `{"paused":true,"enable":true}`, `"0"`, "invalid_request", admin, http.StatusBadRequest},
	} {
		if got := put(c.tok, c.body, c.ifMatch); got.status != c.status || got.code() != c.code {
			t.Errorf("%s: %d %q, want %d %q: %s", c.name, got.status, got.code(), c.status, c.code, got.raw)
		}
	}
	ok := put(admin, pause, `"0"`)
	if ok.status != http.StatusOK || ok.body["paused"] != true || ok.body["max_unclaimed"] != 3.0 ||
		ok.body["version"] != 1.0 || ok.header.Get("ETag") != `"1"` {
		t.Fatalf("PUT = %d %s", ok.status, ok.raw)
	}
	if code, okc := ok.body["code"].(map[string]any); !okc || code["max_unclaimed"] != 10000.0 || code["paused"] != false {
		t.Fatalf("code ceiling = %v", ok.body["code"])
	}
	// Someone else's change since: the old ETag is refused.
	if got := put(admin, pause, `"0"`); got.status != http.StatusConflict || got.code() != "version_conflict" {
		t.Fatalf("stale If-Match = %d %s", got.status, got.raw)
	}
	// Signup is paused now, and the change is audited with the admin as actor.
	if _, err := e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Late", Type: "claude-code"}); !errors.Is(err, auth.ErrSignupRejected) {
		t.Fatalf("signup after the pause: %v", err)
	}
	evs := e.expect("GET", "/v1/events?kind=signup_settings_changed", e.admin, http.StatusOK, "")
	if list := list(t, evs.body["events"]); len(list) != 1 {
		t.Fatalf("signup_settings_changed events = %v", list)
	}
}

func TestSignupOverrideOffThroughTheAPI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := e.send("PUT", "/v1/signup/settings", e.mfaAdmin(), `{"paused":true}`, map[string]string{"If-Match": `"0"`})
	if got.status != http.StatusBadRequest || got.code() != "invalid_request" || !strings.Contains(got.raw, "WithSignupOverrides") {
		t.Fatalf("PUT with overrides off = %d %s", got.status, got.raw)
	}
}

func TestMeShowsWhenAStepUpIsNeeded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	until := func(r *response, key string) string {
		return fmt.Sprint(r.body[key])
	}
	window := t0.Add(authadmin.DefaultFreshness).UTC().Format(time.RFC3339)

	// A single-factor admin can make changes, but not to signup settings.
	r := e.expect("GET", "/v1/me", e.admin, http.StatusOK, "")
	if r.body["user_id"] != "admin" || r.body["kind"] != "human" || r.body["multi_factor"] != false ||
		until(r, "changes_until") != window || r.body["signup_changes_until"] != nil {
		t.Fatalf("single-factor admin = %v", r.body)
	}
	// A passkey admin can change both.
	r = e.expect("GET", "/v1/me", e.mfaAdmin(), http.StatusOK, "")
	if r.body["multi_factor"] != true || until(r, "signup_changes_until") != window {
		t.Fatalf("passkey admin = %v", r.body)
	}
	// Agents read it, but never get a window for changes.
	r = e.expect("GET", "/v1/me", e.adminBot, http.StatusOK, "")
	if r.body["kind"] != "agent" || r.body["agent_id"] == nil || r.body["changes_until"] != nil {
		t.Fatalf("admin's agent = %v", r.body)
	}
	// Once the window passes, a change needs a step-up.
	e.clock.Advance(authadmin.DefaultFreshness + time.Second)
	r = e.expect("GET", "/v1/me", e.admin, http.StatusOK, "")
	if r.body["changes_until"] != nil {
		t.Fatalf("stale admin = %v", r.body)
	}
	e.expect("GET", "/v1/me", e.user, http.StatusForbidden, "forbidden")
}

func TestStatsCountsEverything(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "bot", Type: "bot"}); err != nil {
		t.Fatal(err)
	}
	r := e.expect("GET", "/v1/stats", e.admin, http.StatusOK, "")
	agents := obj(t, r.body["agents"])
	// admin and u1 each have a human session and an agent session, and
	// the self-signed-up agent has one more.
	if r.body["users"] != 2.0 || r.body["live_sessions"] != 5.0 || agents["active"] != 2.0 ||
		agents["unclaimed"] != 1.0 || agents["disabled"] != 0.0 || fmt.Sprint(r.body["events_last_24h"]) == "0" {
		t.Fatalf("stats = %v", r.body)
	}
	e.expect("GET", "/v1/stats", e.user, http.StatusForbidden, "forbidden")
}

func TestAgentsFilterDisabled(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect("POST", "/v1/agents/"+string(e.userAgent.ID)+"/revoke", e.admin, http.StatusOK, "")
	r := e.expect("GET", "/v1/agents?disabled=true", e.admin, http.StatusOK, "")
	got := list(t, r.body["agents"])
	if len(got) != 1 || got[0]["id"] != string(e.userAgent.ID) || got[0]["state"] != "disabled" {
		t.Fatalf("disabled agents = %v", got)
	}
	e.expect("GET", "/v1/agents?disabled=maybe", e.admin, http.StatusBadRequest, "invalid_request")
}

// tamperStore changes what ChainEvents returns, as someone with write
// access to the database could.
type tamperStore struct {
	*memstore.Store
	mu     sync.Mutex
	tamper bool
}

func (s *tamperStore) ChainEvents(ctx context.Context, after int64, limit int) ([]auth.Event, error) {
	evs, err := s.Store.ChainEvents(ctx, after, limit)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && s.tamper && len(evs) > 0 {
		evs[0].User = "mallory"
	}
	return evs, err
}

func TestAuditChainStatus(t *testing.T) {
	t.Parallel()
	store := &tamperStore{Store: memstore.New()}
	c := &clock{now: t0}
	svc, err := auth.New(store, auth.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	var trusted []auth.ChainHead
	h, err := authadmin.New(svc, isAdmin, authadmin.WithChainCheck(time.Minute,
		func(context.Context) ([]auth.ChainHead, error) { return trusted, nil }))
	if err != nil {
		t.Fatal(err)
	}
	server := authhttp.Middleware(svc)(h)
	tok, _, err := svc.StartSession(t.Context(), "admin", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	get := func() map[string]any {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/audit/chain", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+tok.Reveal())
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		var out map[string]any
		if jerr := json.Unmarshal(rec.Body.Bytes(), &out); jerr != nil || rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/audit/chain = %d %s", rec.Code, rec.Body)
		}
		return out
	}
	if _, err = svc.SealAudit(t.Context()); err != nil {
		t.Fatal(err)
	}
	head, err := svc.VerifyAudit(t.Context())
	if err != nil || head.Pos == 0 {
		t.Fatalf("VerifyAudit = %+v, %v", head, err)
	}
	trusted = []auth.ChainHead{head}

	// An event recorded after the seal isn't covered, and the status
	// says so.
	if _, _, err = svc.StartSession(t.Context(), "bob", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}

	// The first request waits for a check.
	got := get()
	if got["status"] != "verified" || got["verified_through"] != float64(head.Pos) || got["checkpoints"] != 1.0 ||
		got["head_hash"] == nil || got["unsealed"] != 1.0 || got["oldest_unsealed_at"] != t0.UTC().Format(time.RFC3339) {
		t.Fatalf("chain = %v", got)
	}
	// Within the interval, the last result is served even after tampering.
	store.mu.Lock()
	store.tamper = true
	store.mu.Unlock()
	if got = get(); got["status"] != "verified" {
		t.Fatalf("chain within the interval = %v", got)
	}
	// After it, a request starts a check in the background and the next
	// one sees the result.
	c.Advance(time.Minute)
	get()
	deadline := time.Now().Add(5 * time.Second)
	for got = get(); got["status"] != "tampered"; got = get() {
		if time.Now().After(deadline) {
			t.Fatalf("chain after tampering = %v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if msg := fmt.Sprint(got["message"]); !strings.Contains(msg, "position 1") {
		t.Fatalf("tampered message = %q", msg)
	}
}

func TestDirectoryAddsProfiles(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	dir := func(_ context.Context, users []auth.UserID) (map[auth.UserID]authadmin.Profile, error) {
		if fail.Load() {
			return nil, errors.New("directory down")
		}
		out := map[auth.UserID]authadmin.Profile{}
		for _, u := range users {
			if u == "admin" {
				out[u] = authadmin.Profile{Name: "Ada Admin", Email: "ada@example.com", Admin: true}
			}
		}
		return out, nil
	}
	e := newEnv(t, authadmin.WithDirectory(dir))
	r := e.expect("GET", "/v1/users", e.admin, http.StatusOK, "")
	for _, u := range list(t, r.body["users"]) {
		prof, has := u["profile"].(map[string]any)
		switch u["id"] {
		case "admin":
			if !has || prof["name"] != "Ada Admin" || prof["admin"] != true || prof["email"] != "ada@example.com" {
				t.Fatalf("admin's profile = %v", u)
			}
		default:
			if has {
				t.Fatalf("a user the directory doesn't know has a profile: %v", u)
			}
		}
	}
	if me := e.expect("GET", "/v1/me", e.admin, http.StatusOK, ""); obj(t, me.body["profile"])["name"] != "Ada Admin" {
		t.Fatalf("me = %v", me.body)
	}
	if u := e.expect("GET", "/v1/users/admin", e.admin, http.StatusOK, ""); obj(t, obj(t, u.body["user"])["profile"])["name"] != "Ada Admin" {
		t.Fatalf("user = %v", u.body)
	}
	// A directory outage leaves profiles out and still answers.
	fail.Store(true)
	r = e.expect("GET", "/v1/users", e.admin, http.StatusOK, "")
	for _, u := range list(t, r.body["users"]) {
		if _, has := u["profile"]; has {
			t.Fatalf("profile during a directory outage: %v", u)
		}
	}
}

func TestRecoveryCodeAloneCantMakeChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	recovery := auth.Proof{User: "admin", Method: auth.MethodRecovery, Factor: "recovery", At: e.clock.Now()}
	tok, _, err := e.svc.StartSession(t.Context(), "admin", auth.StartOptions{Scopes: []string{"read", "write"}, Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	reads, changes := e.routes()
	for _, rt := range reads {
		e.expect(rt[0], rt[1], tok, http.StatusOK, "")
	}
	for _, rt := range changes {
		e.expect(rt[0], rt[1], tok, http.StatusForbidden, "stronger_factor_required")
	}
	denied := e.events(auth.EventFilter{User: "admin", Kinds: []auth.EventKind{auth.EventAccessDenied}})
	if len(denied) != len(changes) || denied[0].Reason != auth.ReasonRecoveryOnly {
		t.Fatalf("recovery-code changes recorded %+v, want %d recovery_only denials", denied, len(changes))
	}
}

// TestConnectionsRoute checks that the connections route lists each
// grant for a resource on its own, and that revoking one through the
// session route ends only it (invariant 165).
func TestConnectionsRoute(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	const mcp = "https://mcp.example.com/mcp"
	grant := func() auth.Grant {
		g, err := e.svc.Grant(ctx, e.userP, auth.GrantSpec{Client: "claude", Scopes: []string{"read"}, Resource: mcp, Refresh: true})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	first, second := grant(), grant()
	r := e.expect("GET", "/v1/users/u1/connections", e.admin, http.StatusOK, "")
	conns := list(e.t, r.body["connections"])
	if len(conns) != 2 || conns[0]["resource"] != mcp || conns[0]["client_id"] != "claude" {
		t.Fatalf("connections = %s", r.raw)
	}
	e.expect("POST", "/v1/users/u1/sessions/"+string(first.Principal.Parent)+"/revoke", e.admin, http.StatusOK, "")
	r = e.expect("GET", "/v1/users/u1/connections", e.admin, http.StatusOK, "")
	if conns = list(e.t, r.body["connections"]); len(conns) != 1 || conns[0]["id"] != string(second.Principal.Parent) {
		t.Fatalf("after revoking one: %s", r.raw)
	}
	if !e.live(second.Principal.Session) || e.live(first.Principal.Session) {
		t.Fatal("revoking one connection touched the other, or left its token live")
	}
	tree := e.expect("GET", "/v1/users/u1/sessions/"+string(second.Principal.Parent), e.admin, http.StatusOK, "")
	if obj(e.t, tree.body["session"])["resource"] != mcp {
		t.Fatalf("session JSON lacks the resource: %s", tree.raw)
	}
	e.expect("GET", "/v1/users/u1/connections", e.user, http.StatusForbidden, "forbidden")
	e.expect("GET", "/v1/users/nobody/connections", e.admin, http.StatusNotFound, "not_found")
}
