package authroutes_test

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/totp"
)

// second returns another person in a's server: a new browser with its
// own passkey and cookies, signed up.
func (a *app) second() *app {
	a.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		a.t.Fatal(err)
	}
	client := *a.server.Client() // the server's client is shared: copy it
	client.Jar = jar
	b := *a
	b.client = &client
	b.device = virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{})
	b.cred = virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	b.signUp()
	return &b
}

// agentAsking gives the signed-in person of a an agent, and has it ask
// for approval of act. It returns the agent's token and the approval.
func (a *app) agentAsking(act auth.Action) (string, auth.Approval) {
	a.t.Helper()
	ctx := a.t.Context()
	me := a.must(a.do(http.MethodGet, "/auth/me", http.NoBody))
	user, ok := me["user"].(string)
	if !ok {
		a.t.Fatalf("/auth/me: %v", me)
	}
	_, human, err := a.svc.StartSession(ctx, auth.UserID(user), auth.StartOptions{})
	if err != nil {
		a.t.Fatal(err)
	}
	ag, err := a.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "Claude Code"})
	if err != nil {
		a.t.Fatal(err)
	}
	tok, agent, err := a.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: ag.ID})
	if err != nil {
		a.t.Fatal(err)
	}
	ap, err := a.svc.RequestApproval(ctx, agent, act, auth.Need{Human: true})
	if err != nil {
		a.t.Fatal(err)
	}
	return tok.Reveal(), ap
}

// bearer sends a GET with token and no cookies.
func (a *app) bearer(path, token string) int {
	a.t.Helper()
	req, err := http.NewRequestWithContext(a.t.Context(), http.MethodGet, a.server.URL+path, http.NoBody)
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := a.server.Client().Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// get reads path as a's person and decodes the 200 JSON answer.
func get[T any](a *app, path string) T {
	a.t.Helper()
	t := a.t
	status, body := a.do(http.MethodGet, path, http.NoBody)
	var v T
	if status != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", status, body)
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return v
}

type approvalList struct {
	Items []struct {
		ID     string `json:"id"`
		State  string `json:"state"`
		Agent  struct{ ID, Name string }
		Action auth.Action `json:"action"`
	} `json:"items"`
}

func TestApprovalRoutesArePeopleOnlyAndScoped(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	bob := alice.second()
	act := auth.Action{Kind: "invoice.pay", Summary: "Pay $31.40 to Hollis Paper Co."}
	agentToken, ap := alice.agentAsking(act)

	// Alice sees the request, with the agent's name; Bob sees nothing.
	list := get[approvalList](alice, "/auth/approvals")
	if len(list.Items) != 1 || list.Items[0].ID != ap.ID || list.Items[0].Agent.Name != "Claude Code" || list.Items[0].Action.Summary != act.Summary {
		t.Fatalf("Alice's approvals = %+v", list)
	}
	if list = get[approvalList](bob, "/auth/approvals"); len(list.Items) != 0 {
		t.Fatalf("Bob's approvals = %+v", list)
	}
	for _, path := range []string{"/auth/approvals/" + ap.ID} {
		if status, _ := bob.do(http.MethodGet, path, http.NoBody); status != http.StatusNotFound {
			t.Errorf("Bob reads Alice's approval: %d, want 404", status)
		}
	}
	for _, path := range []string{"/begin", "/deny"} {
		if status, _ := bob.post("/auth/approvals/"+ap.ID+path, nil); status != http.StatusNotFound {
			t.Errorf("Bob posts %s on Alice's approval: %d, want 404", path, status)
		}
	}

	// The agent can't read or decide approvals, its own included.
	for _, path := range []string{"/auth/approvals", "/auth/approvals/" + ap.ID, "/auth/activity", "/auth/sessions"} {
		if status := alice.bearer(path, agentToken); status == http.StatusOK {
			t.Errorf("the agent reads %s: %d", path, status)
		}
	}

	// Alice approves with her passkey.
	_, opts := alice.post("/auth/approvals/"+ap.ID+"/begin", nil)
	pa, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil {
		t.Fatalf("parsing %s: %v", opts, err)
	}
	alice.device.Credentials[0].Counter++
	resp := virtualwebauthn.CreateAssertionResponse(rp, alice.device, alice.device.Credentials[0], *pa)
	if m := alice.must(alice.post("/auth/approvals/"+ap.ID+"/finish", []byte(resp))); m["state"] != "approved" {
		t.Fatalf("finish: %v", m)
	}
	if m := alice.must(alice.do(http.MethodGet, "/auth/approvals/"+ap.ID, http.NoBody)); m["state"] != "approved" {
		t.Fatalf("after approving: %v", m)
	}
	if list = get[approvalList](alice, "/auth/approvals"); len(list.Items) != 0 {
		t.Fatalf("the inbox after approving = %+v", list)
	}

	// Alice declines another.
	_, next := alice.agentAsking(auth.Action{Kind: "member.remove", Summary: "Remove Ravi Patel"})
	if m := alice.must(alice.post("/auth/approvals/"+next.ID+"/deny", nil)); m["state"] != "denied" {
		t.Fatalf("deny: %v", m)
	}
}

type sessionTree struct {
	Current string        `json:"current"`
	Items   []sessionNode `json:"items"`
}

type sessionNode struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Agent    *struct{ ID, Name string }
	Children []sessionNode `json:"children"`
}

func TestSessionRoutesAreScopedToThePerson(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	bob := alice.second()
	agentToken, _ := alice.agentAsking(auth.Action{Kind: "invoice.pay", Summary: "Pay"})

	tree := get[sessionTree](alice, "/auth/sessions")
	var agentSession string
	var walk func([]sessionNode)
	walk = func(ns []sessionNode) {
		for _, n := range ns {
			if n.Agent != nil && n.Agent.Name == "Claude Code" {
				agentSession = n.ID
			}
			walk(n.Children)
		}
	}
	walk(tree.Items)
	if tree.Current == "" || agentSession == "" {
		t.Fatalf("Alice's tree = %+v", tree)
	}
	if _, raw := bob.do(http.MethodGet, "/auth/sessions", http.NoBody); strings.Contains(string(raw), agentSession) {
		t.Fatalf("Bob's tree shows Alice's agent: %s", raw)
	}

	// Bob can't revoke Alice's agent; Alice can, and its token dies.
	if status, _ := bob.post("/auth/sessions/"+agentSession+"/revoke", nil); status != http.StatusNotFound {
		t.Fatalf("Bob revokes Alice's agent: %d, want 404", status)
	}
	if status := alice.bearer("/auth/me", agentToken); status == http.StatusUnauthorized {
		t.Fatal("the agent's token died before the revoke")
	}
	alice.must(alice.post("/auth/sessions/"+agentSession+"/revoke", nil))
	if status := alice.bearer("/auth/me", agentToken); status != http.StatusUnauthorized {
		t.Fatalf("the revoked agent's token: %d, want 401", status)
	}

	// Signing out other devices keeps this one. The others are the
	// session agentAsking started and the second browser.
	other := *alice
	client := *alice.server.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	other.client = &client
	other.signIn()
	m := alice.must(alice.post("/auth/sessions/revoke-others", nil))
	if m["revoked"] != float64(2) {
		t.Fatalf("revoke-others: %v", m)
	}
	alice.must(alice.do(http.MethodGet, "/auth/me", http.NoBody))
	if status, _ := other.do(http.MethodGet, "/auth/me", http.NoBody); status != http.StatusUnauthorized {
		t.Fatalf("the other device after revoke-others: %d", status)
	}
}

type activity struct {
	Items []struct {
		Kind  string `json:"kind"`
		Agent *struct{ ID, Name string }
	} `json:"items"`
	Chain struct {
		Verified bool `json:"verified"`
		Sealed   int  `json:"sealed"`
		Total    int  `json:"total"`
	} `json:"chain"`
}

func TestActivityShowsOnlyYourEventsAndTheChain(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	bob := alice.second()
	alice.agentAsking(auth.Action{Kind: "invoice.pay", Summary: "Pay"})
	if _, err := alice.svc.SealAudit(t.Context()); err != nil {
		t.Fatal(err)
	}

	got := get[activity](alice, "/auth/activity")
	kinds := map[string]bool{}
	for _, ev := range got.Items {
		kinds[ev.Kind] = true
	}
	if !kinds["approval_requested"] || !kinds["agent_created"] || !got.Chain.Verified || got.Chain.Sealed != got.Chain.Total {
		t.Fatalf("Alice's activity = %+v", got)
	}
	for _, ev := range get[activity](bob, "/auth/activity").Items {
		if ev.Agent != nil || ev.Kind == "approval_requested" {
			t.Fatalf("Bob's activity shows Alice's event %+v", ev)
		}
	}
	if status, _ := alice.do(http.MethodGet, "/auth/activity?before=x", http.NoBody); status != http.StatusBadRequest {
		t.Fatalf("a bad before: %d, want 400", status)
	}
}

func TestUndoRecoveryRefusesSessionsThatArentYours(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	bob := alice.second()
	tree := get[sessionTree](alice, "/auth/sessions")
	if status, _ := bob.post("/auth/recovery/undo", map[string]string{"session": tree.Current}); status != http.StatusNotFound {
		t.Fatalf("Bob undoes Alice's session: %d, want 404", status)
	}
	list := get[map[string][]any](alice, "/auth/recovery/sign-ins")
	if len(list["items"]) != 0 {
		t.Fatalf("sign-ins without a recovery: %v", list)
	}
}

func TestARecoveryCodeCantSignTheOwnerOut(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	gen := alice.must(alice.post("/auth/recovery/generate", nil))
	codes, ok := gen["codes"].([]any)
	if !ok || len(codes) == 0 {
		t.Fatalf("generate: %v", gen)
	}
	owner := get[sessionTree](alice, "/auth/sessions").Current

	// Someone with a stolen code signs in on another browser.
	thief := *alice
	client := *alice.server.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	thief.client = &client
	thief.must(thief.post("/auth/recovery/sign-in", map[string]any{"code": codes[0]}))
	status, body := thief.post("/auth/sessions/"+owner+"/revoke", nil)
	if status != http.StatusForbidden || !strings.Contains(string(body), "stronger_factor_required") {
		t.Fatalf("recovery mode revoking the owner's device: %d %s", status, body)
	}
	alice.must(alice.do(http.MethodGet, "/auth/me", http.NoBody))

	// It can end itself.
	mine := get[sessionTree](&thief, "/auth/sessions").Current
	thief.must(thief.post("/auth/sessions/"+mine+"/revoke", nil))
}

func TestTheElementsAndTheirFontsAreServed(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	for path, want := range map[string]string{
		"/auth/client/elements/index.js": "text/javascript",
		"/auth/client/elements/base.js":  "text/javascript",
		"/auth/client/fonts/geist.woff2": "font/woff2",
		"/auth/client/fonts/inter.woff2": "font/woff2",
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, a.server.URL+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		res, err := a.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), want) || res.Header.Get("ETag") == "" {
			t.Errorf("%s: %d %q", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
}

type totpStatus struct {
	Enrolled  bool   `json:"enrolled"`
	Confirmed bool   `json:"confirmed"`
	Locked    bool   `json:"locked"`
	Since     string `json:"since"`
}

// turnOnTOTP enrolls and confirms TOTP for a's person, through the routes.
func (a *app) turnOnTOTP() {
	a.t.Helper()
	enrolled := a.must(a.post("/auth/totp/enroll", nil))
	uri, ok := enrolled["uri"].(string)
	if !ok {
		a.t.Fatalf("enroll: %v", enrolled)
	}
	u, err := url.Parse(uri)
	if err != nil {
		a.t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		a.t.Fatal(err)
	}
	a.must(a.post("/auth/totp/confirm", map[string]string{"code": a.code(secret)}))
}

func TestTOTPStatusIsThePersonsOwnAndPeopleOnly(t *testing.T) {
	t.Parallel()
	alice := newApp(t)
	alice.signUp()
	bob := alice.second()
	if got := get[totpStatus](alice, "/auth/totp/status"); got != (totpStatus{}) {
		t.Fatalf("before setup: %+v", got)
	}
	alice.turnOnTOTP()
	if got := get[totpStatus](alice, "/auth/totp/status"); !got.Enrolled || !got.Confirmed || got.Locked || got.Since == "" {
		t.Fatalf("after setup: %+v", got)
	}

	// Bob reads only his own status, whatever the request names.
	me := alice.must(alice.do(http.MethodGet, "/auth/me", http.NoBody))
	for _, path := range []string{"/auth/totp/status", "/auth/totp/status?user=" + url.QueryEscape(fmt.Sprint(me["user"]))} {
		if got := get[totpStatus](bob, path); got != (totpStatus{}) {
			t.Fatalf("Bob reads %s: %+v", path, got)
		}
	}
	// Bob's remove finds no factor of his own, and leaves Alice's alone.
	if status, _ := bob.post("/auth/totp/remove", nil); status != http.StatusNotFound {
		t.Fatalf("Bob's remove: %d, want 404", status)
	}
	if got := get[totpStatus](alice, "/auth/totp/status"); !got.Confirmed {
		t.Fatalf("after Bob's remove, Alice's status: %+v", got)
	}

	// Alice's agent can't read or remove it.
	agentToken, _ := alice.agentAsking(auth.Action{Kind: "invoice.pay", Summary: "Pay"})
	if status := alice.bearer("/auth/totp/status", agentToken); status != http.StatusForbidden {
		t.Errorf("the agent reads the status: %d, want 403", status)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, alice.server.URL+"/auth/totp/remove", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentToken)
	res, err := alice.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("the agent removes the authenticator app: %d, want 403", res.StatusCode)
	}

	// Removing needs a fresh sign-in, as totp.NeedRemove says.
	alice.clock.Advance(totp.FreshFor + time.Minute)
	if status, body := alice.post("/auth/totp/remove", nil); status != http.StatusForbidden || !strings.Contains(string(body), "step_up_required") {
		t.Fatalf("a stale remove: %d %s", status, body)
	}
	if got := get[totpStatus](alice, "/auth/totp/status"); !got.Confirmed {
		t.Fatalf("a refused remove turned it off: %+v", got)
	}
	alice.signIn()
	if got := alice.must(alice.post("/auth/totp/remove", nil)); got["enrolled"] != false {
		t.Fatalf("remove: %v", got)
	}
	if got := get[totpStatus](alice, "/auth/totp/status"); got != (totpStatus{}) {
		t.Fatalf("after remove: %+v", got)
	}
}
