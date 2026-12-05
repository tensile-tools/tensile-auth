package main

import (
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"tensile.tools/auth/authhttp"
)

// TestTemplatesDontParseHTML keeps request data out of the HTML parser.
// Approval summaries, task titles, and agent names come from people and
// agents, so the pages set them with textContent or DOM nodes, never with
// innerHTML or friends.
func TestTemplatesDontParseHTML(t *testing.T) {
	t.Parallel()
	names, err := fs.Glob(templates, "templates/*.html")
	if err != nil || len(names) == 0 {
		t.Fatalf("templates: %v, %d files", err, len(names))
	}
	for _, name := range names {
		b, err := templates.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, sink := range []string{".innerHTML =", ".outerHTML", "insertAdjacentHTML", "document.write"} {
			if strings.Contains(string(b), sink) {
				t.Errorf("%s uses %s; set text with textContent or build DOM nodes", name, sink)
			}
		}
	}
}

const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

// page is what a browser got for a navigation.
type page struct {
	status   int
	location string
	body     string
}

// open sends a GET as a browser's navigation would, with the session
// cookie when token isn't empty, and doesn't follow redirects.
func (ta *testApp) open(path, token string) page {
	ta.t.Helper()
	req, err := http.NewRequestWithContext(ta.t.Context(), http.MethodGet, ta.srv.URL+path, http.NoBody)
	if err != nil {
		ta.t.Fatal(err)
	}
	req.Header.Set("Accept", browserAccept)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: token})
	}
	c := *ta.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		ta.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		ta.t.Fatal(err)
	}
	return page{status: resp.StatusCode, location: resp.Header.Get("Location"), body: string(b)}
}

func TestASignedOutApprovalLinkGoesToSignInAndBack(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	resp := ta.open("/approve/apr_abc", "")
	if resp.status != http.StatusSeeOther || resp.location != "/signin?return_to=%2Fapprove%2Fapr_abc" {
		t.Fatalf("got %d, Location %q", resp.status, resp.location)
	}
	signIn := ta.open(resp.location, "")
	if signIn.status != http.StatusOK || !strings.Contains(signIn.body, "Sign in to review this request.") {
		t.Errorf("the sign-in page doesn't say why: %d\n%s", signIn.status, signIn.body)
	}
	// An API client still gets the problem.
	if code := ta.status(http.MethodGet, "/approve/apr_abc", ""); code != http.StatusUnauthorized {
		t.Errorf("an API client got %d, want 401", code)
	}
}

func TestASignedOutConsentPageGoesToSignIn(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	resp := ta.open("/login/oauth/consent?request=req_abc", "")
	if resp.status != http.StatusSeeOther || resp.location != "/signin?return_to=%2Flogin%2Foauth%2Fconsent%3Frequest%3Dreq_abc" {
		t.Fatalf("got %d, Location %q", resp.status, resp.location)
	}
}

func TestTheSignInPageIgnoresAReturnToOffTheOrigin(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	for _, rt := range []string{"//evil.example/approve/x", "https://evil.example/approve/x", `/\evil.example/approve/x`} {
		got := ta.open("/signin?return_to="+url.QueryEscape(rt), "").body
		if strings.Contains(got, "evil.example") || strings.Contains(got, "review this request") {
			t.Errorf("return_to %q reached the page:\n%s", rt, got)
		}
	}
}

func TestTheDevicePageAsksASignedOutPersonToSignInFirst(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	resp := ta.open("/login/device?user_code=ABCD-EFGH", "")
	got := resp.body
	if resp.status != http.StatusOK ||
		!strings.Contains(got, "Sign in first. You come back here to enter the code.") ||
		!strings.Contains(got, `href="/signin?return_to=%2Flogin%2Fdevice%3Fuser_code%3DABCD-EFGH"`) {
		t.Fatalf("got %d:\n%s", resp.status, got)
	}
	if strings.Contains(got, `name="user_code"`) {
		t.Error("the signed-out device page shows the code form")
	}

	// Signed in, the same page asks for the code.
	_, alice := ta.seedPerson("alice@example.com", "Alice")
	got = ta.open("/login/device?user_code=ABCD-EFGH", ta.token(alice)).body
	if !strings.Contains(got, `name="user_code"`) || !strings.Contains(got, `value="ABCD-EFGH"`) || strings.Contains(got, "Sign in first") {
		t.Errorf("signed in:\n%s", got)
	}

	// Only a signed-in person may submit a code.
	if code := ta.status(http.MethodPost, "/login/device", ""); code != http.StatusUnauthorized {
		t.Errorf("an anonymous POST got %d, want 401", code)
	}
}

func TestTheHouseholdPageListsTasksInATable(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	household, alice, _, _ := ta.seedHousehold()
	ta.newTask(household, ta.tokenOf(alice), "Pay the plumber")
	got := ta.open("/ui/households/"+strconv.FormatInt(household, 10), ta.tokenOf(alice)).body
	for _, want := range []string{
		`<html lang="en">`,
		`<table class="stack" aria-labelledby="tasks">`,
		`<th scope="col">Task</th>`,
		`<th scope="row">Pay the plumber</th>`,
		`aria-label="Mark done: Pay the plumber"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the household page lacks %s", want)
		}
	}
}

func TestPagesShowMoneyAndActivityAsPeopleReadThem(t *testing.T) {
	t.Parallel()
	for cents, want := range map[int64]string{0: "$0.00", 5: "$0.05", 12000: "$120.00", 14892000: "$148,920.00", -150: "−$1.50"} {
		if got := money(cents); got != want {
			t.Errorf("money(%d) = %q, want %q", cents, got, want)
		}
	}
	me := int64(1)
	other := int64(2)
	got := activityLines([]Activity{
		{PersonID: &me, PersonName: "pat@example.com", Action: "task.paid", Detail: "Pay the plumber (12000 cents)"},
		{PersonID: &other, PersonName: "Sam", Action: "agent.created", Detail: "Tour Bot (agt_abc, scopes [errands:read])"},
	}, me)
	if got[0].Who != "You" || got[0].What != "marked “Pay the plumber” paid, $120.00." {
		t.Errorf("task.paid: %+v", got[0])
	}
	if got[1].Who != "Sam" || got[1].What != "gave the agent “Tour Bot” access." {
		t.Errorf("agent.created: %+v", got[1])
	}
	if got[0].Agent || got[1].Agent {
		t.Errorf("a person's entry reads as an agent's: %+v", got[:2])
	}

	// An agent's work names the agent, not its person, and an action the
	// person approved says who approved it.
	got = activityLines([]Activity{
		{PersonID: &me, PersonName: "Pat", AgentID: "agt_1", AgentName: "Claude Code", Action: "task.completed", Detail: "Pay the plumber"},
		{PersonID: &me, PersonName: "Pat", AgentID: "agt_1", AgentName: "Claude Code", ApprovedBy: &me, ApprovedByName: "Pat", Action: "task.paid", Detail: "Pay the plumber (12000 cents)"},
		{PersonID: &other, PersonName: "Sam", AgentID: "agt_2", AgentName: "Sam’s bot", ApprovedBy: &other, ApprovedByName: "Sam", Action: "task.paid", Detail: "Rent (5 cents)"},
		{PersonID: &me, AgentID: "agt_3", Action: "task.completed", Detail: "Walk the dog"},
	}, me)
	for i, want := range []activityLine{
		{Who: "Claude Code", What: "completed “Pay the plumber”.", Agent: true},
		{Who: "Claude Code", What: "marked “Pay the plumber” paid, $120.00, approved by you.", Agent: true},
		{Who: "Sam’s bot", What: "marked “Rent” paid, $0.05, approved by Sam.", Agent: true},
		{Who: "An agent", What: "completed “Walk the dog”.", Agent: true},
	} {
		if got[i] != want {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want)
		}
	}
}
