package main

// tour_test.go runs the tour in README.md with a virtual passkey: sign up,
// create an agent, approve its payment, sign in the CLI with the device
// flow, revoke the agent, and read the audit log.

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// tourOrigin is the origin the virtual passkey signs for. The browser in
// this test dials the TLS test server whatever the origin names.
const tourOrigin = "https://errands.test"

// browser is a cookie-keeping client with one virtual passkey.
type browser struct {
	t      *testing.T
	srv    *httptest.Server
	client *http.Client
	rp     virtualwebauthn.RelyingParty
	device virtualwebauthn.Authenticator
	cred   virtualwebauthn.Credential
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	app, mux, err := newApp(t.Context(), tourOrigin, t.TempDir(), io.Discard, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := app.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	client.Jar = jar
	return &browser{
		t: t, srv: srv, client: client,
		rp:     virtualwebauthn.RelyingParty{ID: "errands.test", Name: "Errands", Origin: tourOrigin},
		device: virtualwebauthn.NewAuthenticator(),
		cred:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

// send sends a request with the browser's cookies, plus a bearer token
// when token isn't empty, and returns the status and body.
func (b *browser) send(method, path, token string, header http.Header, body []byte) (status int, data []byte) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header[k] = v
	}
	client := b.client
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		client = b.srv.Client() // an agent or the CLI has no cookies
	}
	resp, err := client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return resp.StatusCode, data
}

// must sends a JSON body and fails the test unless the status is want.
func (b *browser) must(method, path, token string, body any, want int, out any) []byte {
	b.t.Helper()
	raw, ok := body.([]byte)
	if !ok && body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			b.t.Fatal(err)
		}
	}
	code, data := b.send(method, path, token, nil, raw)
	if code != want {
		b.t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			b.t.Fatalf("decode %s: %v", data, err)
		}
	}
	return data
}

// form posts a form with the browser's cookies.
func (b *browser) form(path string, values url.Values) (status int, data []byte) {
	b.t.Helper()
	return b.send(http.MethodPost, path, "", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(values.Encode()))
}

func TestTour(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)

	// 1. Sign up with a passkey.
	opts := b.must(http.MethodPost, "/auth/passkey/sign-up/begin", "", map[string]string{"name": "Alice"}, http.StatusOK, nil)
	att, err := virtualwebauthn.ParseAttestationOptions(string(opts))
	if err != nil {
		t.Fatal(err)
	}
	b.device.Options.UserHandle = []byte(att.UserID)
	resp := virtualwebauthn.CreateAttestationResponse(b.rp, b.device, b.cred, *att)
	b.device.AddCredential(b.cred)
	b.must(http.MethodPost, "/auth/passkey/sign-up/finish", "", []byte(resp), http.StatusOK, nil)
	b.must(http.MethodGet, "/", "", nil, http.StatusOK, nil)

	// 2. Create a household, a task with an amount, and an agent.
	var h Household
	b.must(http.MethodPost, "/api/v1/households", "", map[string]string{"name": "Home"}, http.StatusCreated, &h)
	var task Task
	b.must(http.MethodPost, "/api/v1/households/"+itoa(h.ID)+"/tasks", "",
		map[string]any{"title": "Pay the plumber", "amount_cents": 12000}, http.StatusCreated, &task)
	var agent struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"token"`
	}
	b.must(http.MethodPost, "/api/v1/agents", "", map[string]any{
		"name": "Errands bot", "household_id": h.ID, "scopes": []string{ScopeRead, ScopeWrite, ScopePay},
	}, http.StatusCreated, &agent)

	// The agent works in its household only.
	var other Household
	b.must(http.MethodPost, "/api/v1/households", "", map[string]string{"name": "Office"}, http.StatusCreated, &other)
	if code, data := b.send(http.MethodGet, "/api/v1/households/"+itoa(other.ID)+"/tasks", agent.Token, nil, nil); code != http.StatusForbidden || !strings.Contains(string(data), "different household") {
		t.Errorf("the agent lists another household's tasks = %d: %s", code, data)
	}

	// 3. The agent asks to pay the task, as errands pay does: it gets a
	// link, shows it, and retries once with Prefer: wait=60, which the
	// server holds until the person taps their passkey. The route runs
	// once.
	taskPath := "/api/v1/tasks/" + itoa(task.ID)
	b.must(http.MethodPost, taskPath+"/complete", agent.Token, nil, http.StatusOK, nil)
	var prob auth.Problem
	b.must(http.MethodPost, taskPath+"/paid", agent.Token, nil, http.StatusForbidden, &prob)
	if prob.Code != auth.CodeHumanRequired || prob.Challenge == nil || prob.Challenge.Approval == nil {
		t.Fatalf("the agent's refusal has no approval: %+v", prob)
	}
	approval := prob.Challenge.Approval.ID
	// The link is absolute, on the app's origin, for the agent to show.
	link, ok := strings.CutPrefix(prob.Challenge.Approval.URL, tourOrigin)
	if !ok || prob.Challenge.Approval.WaitHint != "wait=60" || !strings.Contains(prob.Fix, prob.Challenge.Approval.URL) {
		t.Fatalf("the approval's link, wait hint, and fix: %+v, %q", prob.Challenge.Approval, prob.Fix)
	}
	if page := b.must(http.MethodGet, link, "", nil, http.StatusOK, nil); !strings.Contains(string(page), `<tensile-approval approval-id="`+approval+`"`) {
		t.Fatalf("the approval page has no element for %s: %s", approval, page)
	}
	// Asking again shows the same request, not a second one.
	var again auth.Problem
	b.must(http.MethodPost, taskPath+"/paid", agent.Token, nil, http.StatusForbidden, &again)
	if again.Challenge == nil || again.Challenge.Approval == nil || again.Challenge.Approval.ID != approval {
		t.Fatalf("asking again made another approval: %+v", again.Challenge)
	}
	// The person's inbox, which <tensile-approvals> shows, lists it as a
	// payment, which <tensile-approval> shows with the amount large.
	var inbox struct {
		Items []struct {
			ID     string      `json:"id"`
			Action auth.Action `json:"action"`
		} `json:"items"`
	}
	b.must(http.MethodGet, "/auth/approvals", "", nil, http.StatusOK, &inbox)
	if len(inbox.Items) != 1 || inbox.Items[0].ID != approval {
		t.Fatalf("the inbox: %+v, want only %s", inbox.Items, approval)
	}
	if p := inbox.Items[0].Action.Params; p["amount"] != "120.00" || p["currency"] != "USD" || p["for"] != "“Pay the plumber”" || p["payee"] != "Home" {
		t.Fatalf("the payment's params: %v", p)
	}
	held := make(chan int, 1)
	go func() {
		code, _ := b.send(http.MethodPost, taskPath+"/paid", agent.Token,
			http.Header{authhttp.ApprovalHeader: {approval}, "Prefer": {"wait=60"}}, nil)
		held <- code
	}()
	time.Sleep(100 * time.Millisecond)
	select {
	case code := <-held:
		t.Fatalf("the held retry answered %d before the tap", code)
	default:
	}
	b.approve(approval)
	select {
	case code := <-held:
		if code != http.StatusOK {
			t.Fatalf("the held retry after the tap = %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the held retry didn't return after the tap")
	}
	retry := http.Header{authhttp.ApprovalHeader: {approval}}
	if code, _ := b.send(http.MethodPost, taskPath+"/paid", agent.Token, retry, nil); code == http.StatusOK {
		t.Error("the approval ran twice")
	}

	// The same flow over MCP: task_mark_paid returns the link, and its
	// second call waits for the tap.
	b.payOverMCP(h.ID, other.ID, agent.Token)

	// The household's activity says the agent did the work, by name, and
	// that Alice approved each payment.
	b.checkAgentActivity(h.ID)

	// 4. Sign in the CLI with the device flow.
	var dc deviceCodeResponse
	code, data := b.send(http.MethodPost, "/login/device/code", "",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		[]byte(url.Values{"client_id": {cliClientID}, "scope": {"errands:read errands:write"}}.Encode()))
	if code != http.StatusOK || json.Unmarshal(data, &dc) != nil {
		t.Fatalf("device code = %d: %s", code, data)
	}
	if code, data = b.form("/login/device", url.Values{"user_code": {dc.UserCode}}); code != http.StatusOK || !strings.Contains(string(data), "Errands CLI") {
		t.Fatalf("the device page = %d: %s", code, data)
	}
	if code, data = b.form("/login/device", url.Values{"user_code": {dc.UserCode}, "decision": {"approve"}}); code != http.StatusOK || !strings.Contains(string(data), "Your device is connected.") {
		t.Fatalf("approving the device = %d: %s", code, data)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	code, data = b.send(http.MethodPost, "/login/oauth/access_token", "",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}},
		[]byte(url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {dc.DeviceCode}, "client_id": {cliClientID},
		}.Encode()))
	if code != http.StatusOK || json.Unmarshal(data, &tok) != nil || tok.AccessToken == "" {
		t.Fatalf("the token poll = %d: %s", code, data)
	}
	b.must(http.MethodGet, "/api/v1/households/"+itoa(h.ID)+"/tasks", tok.AccessToken, nil, http.StatusOK, nil)

	// 6. Revoke the agent; its token dies at once.
	b.must(http.MethodPost, "/api/v1/agents/"+agent.AgentID+"/revoke", "", nil, http.StatusOK, nil)
	if code, _ := b.send(http.MethodGet, "/api/v1/households/"+itoa(h.ID)+"/tasks", agent.Token, nil, nil); code != http.StatusUnauthorized {
		t.Errorf("the revoked agent's token = %d, want 401", code)
	}

	// 7. The account page shows the sessions and the activity, through the
	// elements and the routes they call.
	if page := b.must(http.MethodGet, "/account", "", nil, http.StatusOK, nil); !strings.Contains(string(page), "<tensile-activity ") {
		t.Fatalf("the account page has no activity element: %s", page)
	}
	b.must(http.MethodGet, "/auth/sessions", "", nil, http.StatusOK, nil)
	var activity struct {
		Items []struct {
			Kind string `json:"kind"`
		} `json:"items"`
	}
	b.must(http.MethodGet, "/auth/activity", "", nil, http.StatusOK, &activity)
	if len(activity.Items) == 0 {
		t.Error("the activity route lists nothing")
	}

	// The audit log shows what happened.
	var audit struct {
		Items []auditEvent `json:"items"`
	}
	b.must(http.MethodGet, "/api/v1/audit", "", nil, http.StatusOK, &audit)
	kinds := map[auth.EventKind]bool{}
	for _, ev := range audit.Items {
		kinds[auth.EventKind(ev.Kind)] = true
	}
	for _, want := range []auth.EventKind{
		auth.EventAgentCreated, auth.EventApprovalRequested, auth.EventApprovalGranted,
		auth.EventApprovalRedeemed, auth.EventDeviceApproved, auth.EventAccessDenied, auth.EventAgentRevoked,
	} {
		if !kinds[want] {
			t.Errorf("the audit log has no %s event; it has %v", want, kinds)
		}
	}
}

// approve approves approval id with the browser's passkey, as the
// <tensile-approval> page does.
func (b *browser) approve(id string) {
	b.t.Helper()
	opts := b.must(http.MethodPost, "/auth/approvals/"+id+"/begin", "", nil, http.StatusOK, nil)
	asr, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil {
		b.t.Fatal(err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(b.rp, b.device, b.device.Credentials[0], *asr)
	b.must(http.MethodPost, "/auth/approvals/"+id+"/finish", "", []byte(assertion), http.StatusOK, nil)
}

// bearer adds a bearer token to every request.
type bearer struct {
	token string
	base  http.RoundTripper
}

func (t bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r)
}

// payOverMCP connects to /mcp as the agent, asks to pay a new task with
// task_mark_paid, approves the link, and checks that the second call
// waited for the tap and paid the task once. The agent can't reach
// household other there.
func (b *browser) payOverMCP(household, other int64, agentToken string) {
	t := b.t
	t.Helper()
	ctx := t.Context()
	var task Task
	b.must(http.MethodPost, "/api/v1/households/"+itoa(household)+"/tasks", "",
		map[string]any{"title": "Pay the window cleaner", "amount_cents": 4550}, http.StatusCreated, &task)
	s, err := mcp.NewClient(&mcp.Implementation{Name: "tour", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: b.srv.URL + "/mcp", HTTPClient: &http.Client{
			Transport: bearer{token: agentToken, base: b.srv.Client().Transport},
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func(args map[string]any) string {
		t.Helper()
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "task_mark_paid", Arguments: args})
		if err != nil || len(res.Content) == 0 {
			t.Fatalf("task_mark_paid(%v) = %+v, %v", args, res, err)
		}
		text, ok := res.Content[0].(*mcp.TextContent)
		if res.IsError || !ok {
			t.Fatalf("task_mark_paid(%v) failed: %+v", args, res.Content[0])
		}
		return text.Text
	}
	if res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "task_complete", Arguments: map[string]any{"task_id": task.ID}}); err != nil || res.IsError {
		t.Fatalf("task_complete = %+v, %v", res, err)
	}
	asked := call(map[string]any{"task_id": task.ID})
	_, rest, ok := strings.Cut(asked, tourOrigin+"/approve/")
	id, _, _ := strings.Cut(rest, "\n")
	if !ok || !strings.HasPrefix(id, "apr_") || !strings.Contains(asked, "Pay the window cleaner") {
		t.Fatalf("the first call's answer has no link: %q", asked)
	}
	done := make(chan string, 1)
	go func() { done <- call(map[string]any{"task_id": task.ID, "approval_id": id}) }()
	time.Sleep(100 * time.Millisecond)
	b.approve(id)
	select {
	case text := <-done:
		if !strings.Contains(text, "is paid") {
			t.Fatalf("the second call after the tap: %q", text)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second call didn't return after the tap")
	}
	var list struct {
		Items []Task `json:"items"`
	}
	b.must(http.MethodGet, "/api/v1/households/"+itoa(household)+"/tasks", "", nil, http.StatusOK, &list)
	paid := false
	for i := range list.Items {
		paid = paid || (list.Items[i].ID == task.ID && list.Items[i].Status == "paid")
	}
	if !paid {
		t.Fatalf("the task isn't paid after the MCP payment: %+v", list.Items)
	}
	// The agent's token works on /mcp only in its own household.
	if res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "tasks_list", Arguments: map[string]any{"household_id": other}}); err == nil && !res.IsError {
		t.Fatalf("the agent listed another household's tasks over MCP: %+v", res.Content)
	}
}

// deviceCodeResponse is the device authorization response.
type deviceCodeResponse struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
}

// checkAgentActivity checks that the household's feed, as the API and the
// household page show it, names the agent for the work it did and Alice
// for what she approved.
func (b *browser) checkAgentActivity(household int64) {
	t := b.t
	t.Helper()
	var feed struct {
		Items []Activity `json:"items"`
	}
	b.must(http.MethodGet, "/api/v1/households/"+itoa(household)+"/activity", "", nil, http.StatusOK, &feed)
	var alice int64
	for i := range feed.Items {
		it := &feed.Items[i]
		if it.Action == "household.created" && it.PersonID != nil {
			alice = *it.PersonID
		}
	}
	byAgent := map[string]int{}
	for i := range feed.Items {
		it := &feed.Items[i]
		switch it.Action {
		case "task.created", "agent.created", "household.created":
			if it.AgentID != "" {
				t.Errorf("Alice's %s is recorded as the agent's: %+v", it.Action, it)
			}
		case "task.completed", "task.paid":
			if it.AgentID == "" || it.AgentName != "Errands bot" {
				t.Errorf("the agent's %s is recorded as Alice's: %+v", it.Action, it)
				continue
			}
			byAgent[it.Action]++
			approved := it.ApprovedBy != nil && *it.ApprovedBy == alice
			if approved != (it.Action == "task.paid") {
				t.Errorf("%s approved by %v, want Alice only for a payment", it.Action, it.ApprovedBy)
			}
		}
	}
	// Two tasks, one completed and paid over the API and one over MCP.
	if byAgent["task.completed"] != 2 || byAgent["task.paid"] != 2 {
		t.Errorf("the agent's entries: %v, want 2 of each", byAgent)
	}
	page := string(b.must(http.MethodGet, "/ui/households/"+itoa(household), "", nil, http.StatusOK, nil))
	for _, want := range []string{
		`<b class="agent">Errands bot</b> completed “Pay the plumber”.`,
		`<b class="agent">Errands bot</b> marked “Pay the plumber” paid, $120.00, approved by you.`,
		`<b class="agent">Errands bot</b> marked “Pay the window cleaner” paid, $45.50, approved by you.`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the household page lacks %s", want)
		}
	}
	if strings.Contains(page, "<b>You</b> completed") || strings.Contains(page, "<b>You</b> marked") {
		t.Error("the household page says Alice did the agent's work")
	}
}
