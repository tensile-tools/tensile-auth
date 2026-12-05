package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/sqlitestore"
)

// callWith sends body to path with the app key and extra headers.
func (s *v1Server) callWith(t *testing.T, method, path string, body any, headers map[string]string) (status int, out []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), method, s.url+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(AppKeyHeader, s.key)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(res.Body); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b.Bytes()
}

func subjectHeader(t *testing.T, c map[string]string) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func problemCode(t *testing.T, body []byte) string {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return p.Code
}

func TestAnAppKeyAloneActsForNobody(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	f := newAgentFixture(t, s)
	agentTok, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	humanTok, _, err := s.a.svc.StartSession(t.Context(), "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := dpop.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bound, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID, KeyThumbprint: jkt})
	if err != nil {
		t.Fatal(err)
	}
	badSubjects := map[string]map[string]string{
		"none":                        {},
		"a wrong cookie":              {"cookie": "tss_nope"},
		"an agent token as a cookie":  {"cookie": agentTok.Reveal()},
		"a key-bound token":           {"authorization": "DPoP " + bound.Reveal()},
		"a cookie and a bearer token": {"cookie": humanTok.Reveal(), "authorization": "Bearer " + agentTok.Reveal()},
		"a bearer token with a proof": {"authorization": "Bearer " + agentTok.Reveal(), "dpop": "x"},
	}
	before, err := s.a.svc.Agents(t.Context(), auth.AgentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for name, subj := range badSubjects {
		calls := map[string]func() (int, []byte){
			"create agent": func() (int, []byte) {
				return s.callWith(t, "POST", "/v1/agents", map[string]any{"subject": subj, "name": "x"}, nil)
			},
			"delegate": func() (int, []byte) {
				return s.callWith(t, "POST", "/v1/agents/"+string(f.agent.ID)+"/delegate", map[string]any{"subject": subj}, nil)
			},
			"approval": func() (int, []byte) {
				return s.callWith(t, "POST", "/v1/approvals", map[string]any{"subject": subj, "action": map[string]string{"kind": "k", "summary": "s"}, "need": map[string]any{"action": "a", "human": true}}, nil)
			},
			"tree": func() (int, []byte) {
				return s.callWith(t, "GET", "/v1/sessions/tree", nil, map[string]string{SubjectHeader: subjectHeader(t, subj)})
			},
		}
		for call, do := range calls {
			if status, body := do(); status != http.StatusUnauthorized || problemCode(t, body) != "unauthenticated" {
				t.Errorf("%s with %s: %d %s", call, name, status, body)
			}
		}
	}
	// Without the app key, a valid subject gets app_key_invalid.
	status, body := s.call(t, "POST", "/v1/agents", "", map[string]any{"subject": map[string]string{"cookie": humanTok.Reveal()}, "name": "x"})
	if status != http.StatusUnauthorized || problemCode(t, body) != "app_key_invalid" {
		t.Errorf("without the app key: %d %s", status, body)
	}
	after, err := s.a.svc.Agents(t.Context(), auth.AgentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("refused calls created agents: %d, then %d", len(before), len(after))
	}
}

func TestPersonRoutesActAsTheSubject(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	humanTok, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	subj := map[string]string{"cookie": humanTok.Reveal()}
	status, body := s.callWith(t, "POST", "/v1/agents", map[string]any{"subject": subj, "name": "Claude Code", "scopes": []string{"repo:read"}}, nil)
	var ag agentJSON
	if status != http.StatusCreated || json.Unmarshal(body, &ag) != nil || ag.Owner != "usr_ada" {
		t.Fatalf("create agent: %d %s", status, body)
	}
	status, body = s.callWith(t, "POST", "/v1/agents/"+ag.ID+"/delegate", map[string]any{"subject": subj, "scopes": []string{"repo:read"}}, nil)
	var del delegatedJSON
	if status != http.StatusCreated || json.Unmarshal(body, &del) != nil || !strings.HasPrefix(del.Token, "tsa_") {
		t.Fatalf("delegate: %d %s", status, body)
	}
	if got := s.check(t, map[string]any{"credential": map[string]string{"authorization": "Bearer " + del.Token}, "request": map[string]string{"url": appOrigin + "/"}}); !got.Allowed || got.Principal.Kind != "agent" {
		t.Fatalf("the delegated token: %+v", got)
	}
	status, body = s.callWith(t, "GET", "/v1/sessions/tree", nil, map[string]string{SubjectHeader: subjectHeader(t, subj)})
	if status != http.StatusOK || !strings.Contains(string(body), del.Session) {
		t.Fatalf("tree: %d %s", status, body)
	}
	// The agent asks for an approval twice: one approval, with its TTL.
	agentSubj := map[string]string{"authorization": "Bearer " + del.Token}
	ask := map[string]any{
		"subject": agentSubj, "action": map[string]string{"kind": "repo.delete", "resource": "7", "summary": "Delete 7"},
		"need": map[string]any{"action": "repo.delete", "human": true, "approval_ttl_seconds": 3600},
	}
	var first, second approvalOut
	for _, out := range []*approvalOut{&first, &second} {
		status, body = s.callWith(t, "POST", "/v1/approvals", ask, nil)
		if status != http.StatusCreated || json.Unmarshal(body, out) != nil {
			t.Fatalf("request approval: %d %s", status, body)
		}
	}
	if first.ID == "" || first.ID != second.ID || first.State != "pending" {
		t.Errorf("approvals %+v and %+v; want one pending approval", first, second)
	}
	if ttl := time.Until(first.ExpiresAt); ttl < 50*time.Minute || ttl > time.Hour+time.Minute {
		t.Errorf("approval lives %v; want an hour", ttl)
	}
	// A human session can't ask: approvals are for agents.
	status, _ = s.callWith(t, "POST", "/v1/approvals", map[string]any{"subject": subj, "action": ask["action"], "need": ask["need"]}, nil)
	if status < 400 || status == http.StatusUnauthorized {
		t.Errorf("a person asking for an approval: %d", status)
	}
}

// TestCheckHoldsARequestOnlyWithPrefer checks that a check without the
// Prefer header answers a pending approval at once, as an older SDK
// expects; TestCheckWaitsForTheDecision covers the header.
func TestCheckHoldsARequestOnlyWithPrefer(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	f := newAgentFixture(t, s)
	tok, _, err := s.a.svc.Delegate(t.Context(), f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	body := func(id string, ttl int) map[string]any {
		return map[string]any{
			"credential": map[string]string{"authorization": "Bearer " + tok.Reveal()},
			"request":    map[string]string{"method": "DELETE", "url": appOrigin + "/repos/7"},
			"need":       map[string]any{"action": "repo.delete", "human": true, "approval_ttl_seconds": ttl},
			"approval":   map[string]any{"id": id, "action": map[string]string{"kind": "repo.delete", "resource": "7", "summary": "Delete 7"}},
		}
	}
	_, out := s.call(t, "POST", "/v1/check", s.key, body("", 0))
	var first struct {
		Problem struct {
			Challenge struct {
				Approval struct {
					ID string `json:"id"`
				} `json:"approval"`
			} `json:"challenge"`
		} `json:"problem"`
	}
	if err := json.Unmarshal(out, &first); err != nil || first.Problem.Challenge.Approval.ID == "" {
		t.Fatalf("first check: %s", out)
	}
	// A pending approval answers at once: the check has no Prefer to wait,
	// and the refusal offered no wait.
	if strings.Contains(string(out), "wait_hint") {
		t.Errorf("a check without Prefer offered a wait: %s", out)
	}
	start := time.Now()
	_, out = s.call(t, "POST", "/v1/check", s.key, body(first.Problem.Challenge.Approval.ID, 0))
	if took := time.Since(start); took > 2*time.Second || !strings.Contains(string(out), "approval_pending") {
		t.Fatalf("pending check took %v: %s", took, out)
	}
	// A TTL out of range is a bad request, never a panic.
	for _, ttl := range []int{1, 86401} {
		if status, out := s.call(t, "POST", "/v1/check", s.key, body("", ttl)); status != http.StatusBadRequest {
			t.Errorf("TTL %d: %d %s", ttl, status, out)
		}
	}
}

func TestUsersRouteAnswersAddressOrNull(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	if _, _, err := s.a.svc.StartSession(ctx, "usr_nomail", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := sqlitestore.New(ctx, s.a.deps.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	imp := auth.Import{Users: []auth.UserExport{{User: "usr_mail", Email: &auth.EmailRecord{Key: "m@example.com", Address: "M@example.com", User: "usr_mail", CreatedAt: exportAt, VerifiedAt: exportAt}}}}
	if _, err := st.ImportUsers(ctx, imp, auth.Event{Kind: auth.EventUsersImported, At: exportAt}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"usr_nomail": `"email":null`, "usr_mail": `"email":"M@example.com","email_verified":true`} {
		if status, body := s.callWith(t, "GET", "/v1/users/"+id, nil, nil); status != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("%s: %d %s", id, status, body)
		}
	}
	for _, id := range []string{"usr_nobody", strings.Repeat("x", 300)} {
		if status, body := s.callWith(t, "GET", "/v1/users/"+id, nil, nil); status != http.StatusNotFound || problemCode(t, body) != "not_found" {
			t.Errorf("%.12s: %d %s", id, status, body)
		}
	}
}

func TestBrowserPersonRoutesArePeopleOnlyAndScoped(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	ada, adaP, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	_, bobP, err := s.a.svc.StartSession(ctx, "usr_bob", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	bobAgent, err := s.a.svc.CreateAgent(ctx, bobP, auth.AgentSpec{Name: "bob's bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	adaAgent, err := s.a.svc.CreateAgent(ctx, adaP, auth.AgentSpec{Name: "ada's bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	agentTok, _, err := s.a.svc.Delegate(ctx, adaP, auth.DelegateSpec{Agent: adaAgent.ID})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, body, cookie, bearer string) int {
		req, err := http.NewRequestWithContext(ctx, method, s.url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-session", Value: cookie})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	// An agent can't use them, not even on its own human's account.
	for _, r := range (&browser{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		path = strings.ReplaceAll(path, "{id}", string(adaAgent.ID))
		if status := send(method, path, "{}", "", agentTok.Reveal()); status != http.StatusForbidden && status != http.StatusUnauthorized {
			t.Errorf("%s with an agent token: %d", r.pattern, status)
		}
	}
	// Ada can't revoke or delegate for Bob's agent.
	if status := send("POST", "/auth/agents/"+string(bobAgent.ID)+"/revoke", "", ada.Reveal(), ""); status < 400 {
		t.Errorf("revoking another person's agent: %d", status)
	}
	if status := send("POST", "/auth/agents/"+string(bobAgent.ID)+"/delegate", "{}", ada.Reveal(), ""); status < 400 {
		t.Errorf("delegating for another person's agent: %d", status)
	}
	if a, err := s.a.svc.Agent(ctx, bobAgent.ID); err != nil || !a.DisabledAt.IsZero() {
		t.Errorf("bob's agent after ada's calls: %+v %v", a, err)
	}
	// Ada manages her own.
	if status := send("POST", "/auth/agents", `{"name":"new bot","scopes":["repo:read"]}`, ada.Reveal(), ""); status != http.StatusCreated {
		t.Errorf("creating an agent: %d", status)
	}
	if status := send("POST", "/auth/agents/"+string(adaAgent.ID)+"/revoke", "", ada.Reveal(), ""); status != http.StatusNoContent {
		t.Errorf("revoking her own agent: %d", status)
	}
}

// TestServerBrowserRoutesMatchTheirDocument checks that each route the
// server adds for a person is documented with its action and a cookie.
func TestServerBrowserRoutesMatchTheirDocument(t *testing.T) {
	t.Parallel()
	var doc struct {
		Paths map[string]map[string]struct {
			Security []map[string][]string `json:"security"`
			Action   string                `json:"x-tensile-action"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(authOpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range (&browser{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		op, ok := doc.Paths[path][strings.ToLower(method)]
		if !ok || op.Action != r.action || len(op.Security) != 1 {
			t.Errorf("%s: documented as %+v, want action %s with the session cookie", r.pattern, op, r.action)
		}
	}
}
