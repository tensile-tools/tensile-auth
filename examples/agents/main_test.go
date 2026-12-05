package main

// main_test.go builds a fully wired app for each test. Sessions come from
// svc.StartSession, the entry point that authtest uses too, and travel as
// bearer tokens, the way agents and scripts authenticate.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/sqlitestore"
)

const testOrigin = "http://localhost:8070"

// clock is a test clock that tests move forward.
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

// testApp is a fully wired app on temporary databases.
type testApp struct {
	t          *testing.T
	app        *App
	db         *sql.DB
	svc        *auth.Service
	store      *sqlitestore.Store
	mux        *authhttp.Mux
	srv        *httptest.Server
	clock      *clock
	authDBPath string
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	dir := t.TempDir()
	c := &clock{now: time.Now()}
	app, mux, err := newApp(t.Context(), testOrigin, dir, io.Discard, slog.New(slog.DiscardHandler), auth.WithClock(c.Now))
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &testApp{
		t: t, app: app, db: app.db, svc: app.svc, store: app.store, mux: mux, srv: srv,
		clock: c, authDBPath: filepath.Join(dir, "auth.db"),
	}
}

// seedPerson creates a persons row and its tensile-auth user ID.
func (ta *testApp) seedPerson(email, name string) (Person, auth.UserID) {
	ta.t.Helper()
	res, err := ta.db.ExecContext(ta.t.Context(), `INSERT INTO persons (auth_id, email, name) VALUES (?, ?, ?)`,
		"usr_"+email, email, name)
	if err != nil {
		ta.t.Fatalf("seed person: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		ta.t.Fatal(err)
	}
	return Person{ID: id, Email: email, Name: name}, auth.UserID("usr_" + email)
}

// token starts a session for u with a fresh passkey proof and every
// human scope.
func (ta *testApp) token(u auth.UserID) string {
	ta.t.Helper()
	tok, _ := ta.session(u, auth.StartOptions{
		Proofs: []auth.Proof{{User: u, Method: auth.MethodPasskey, Factor: "test", At: ta.svc.Runtime().Now()}},
		Scopes: allHumanScopes,
	})
	return tok
}

func (ta *testApp) session(u auth.UserID, opts auth.StartOptions) (string, auth.Principal) {
	ta.t.Helper()
	tok, p, err := ta.svc.StartSession(ta.t.Context(), u, opts)
	if err != nil {
		ta.t.Fatalf("start a session for %s: %v", u, err)
	}
	return tok.Reveal(), p
}

func (ta *testApp) authID(p Person) auth.UserID {
	ta.t.Helper()
	var id string
	if err := ta.db.QueryRowContext(ta.t.Context(), `SELECT auth_id FROM persons WHERE id = ?`, p.ID).Scan(&id); err != nil {
		ta.t.Fatalf("auth ID of person %d: %v", p.ID, err)
	}
	return auth.UserID(id)
}

// tokenOf returns a fresh session token for a person.
func (ta *testApp) tokenOf(p Person) string {
	ta.t.Helper()
	return ta.token(ta.authID(p))
}

// staleToken returns a token from a session that proved nothing and
// authenticated 30 minutes ago, so the risky needs refuse it.
func (ta *testApp) staleToken(p Person) string {
	ta.t.Helper()
	tok, _ := ta.session(ta.authID(p), auth.StartOptions{
		AuthenticatedAt: ta.svc.Runtime().Now().Add(-30 * time.Minute),
		Scopes:          allHumanScopes,
	})
	return tok
}

// sessionWithScopes starts a session for the person with exactly scopes.
func (ta *testApp) sessionWithScopes(p Person, scopes []string) (string, auth.Principal) {
	ta.t.Helper()
	u := ta.authID(p)
	return ta.session(u, auth.StartOptions{
		Proofs: []auth.Proof{{User: u, Method: auth.MethodPasskey, Factor: "test", At: ta.svc.Runtime().Now()}},
		Scopes: scopes,
	})
}

// principalOf reads the principal behind a live token.
func (ta *testApp) principalOf(token string) auth.Principal {
	ta.t.Helper()
	p, err := ta.svc.Authenticate(ta.t.Context(), token)
	if err != nil {
		ta.t.Fatalf("authenticate: %v", err)
	}
	return p
}

// seedHousehold creates alice (owner), bob (adult), and kid, who join
// alice's household through invites.
func (ta *testApp) seedHousehold() (householdID int64, alice, bob, kid Person) {
	ta.t.Helper()
	alice, aliceID := ta.seedPerson("alice@example.com", "Alice")
	bob, bobID := ta.seedPerson("bob@example.com", "Bob")
	kid, kidID := ta.seedPerson("kid@example.com", "Kid")
	h := ta.newHousehold(ta.token(aliceID), "Smith Family")
	for _, inv := range []struct {
		email, role string
		user        auth.UserID
	}{{"bob@example.com", "adult", bobID}, {"kid@example.com", "kid", kidID}} {
		var created struct {
			Token string `json:"token"`
		}
		ta.mustCall(http.MethodPost, "/api/v1/households/"+itoa(h.ID)+"/invites", ta.token(aliceID),
			map[string]string{"email": inv.email, "role": inv.role}, http.StatusCreated, &created)
		ta.mustCall(http.MethodPost, "/api/v1/invites/"+created.Token+"/accept", ta.token(inv.user), nil, http.StatusOK, nil)
	}
	return h.ID, alice, bob, kid
}

func (ta *testApp) newHousehold(token, name string) Household {
	ta.t.Helper()
	var h Household
	ta.mustCall(http.MethodPost, "/api/v1/households", token, map[string]string{"name": name}, http.StatusCreated, &h)
	return h
}

// newTask creates an open task and returns its ID.
func (ta *testApp) newTask(householdID int64, token, title string) int64 {
	ta.t.Helper()
	var t Task
	ta.mustCall(http.MethodPost, "/api/v1/households/"+itoa(householdID)+"/tasks", token,
		map[string]any{"title": title, "amount_cents": 1000}, http.StatusCreated, &t)
	return t.ID
}

// newDoneTask creates a task and completes it.
func (ta *testApp) newDoneTask(householdID int64, token, title string) int64 {
	ta.t.Helper()
	id := ta.newTask(householdID, token, title)
	ta.mustCall(http.MethodPost, "/api/v1/tasks/"+itoa(id)+"/complete", token, nil, http.StatusOK, nil)
	return id
}

// newAgent creates an agent for a household and returns its ID and token.
func (ta *testApp) newAgent(householdID int64, token string, scopes ...string) (id, agentToken string) {
	ta.t.Helper()
	var created struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"token"`
	}
	ta.mustCall(http.MethodPost, "/api/v1/agents", token, map[string]any{
		"name": "Errands bot", "household_id": householdID, "scopes": scopes,
	}, http.StatusCreated, &created)
	if created.Token == "" {
		ta.t.Fatal("the agent creation returned no token")
	}
	return created.AgentID, created.Token
}

// call sends a request with a bearer token, or none when token is empty.
func (ta *testApp) call(method, path, token string, body any) (status int, data []byte) {
	ta.t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			ta.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ta.t.Context(), method, ta.srv.URL+path, rdr)
	if err != nil {
		ta.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	return ta.do(req)
}

func (ta *testApp) do(req *http.Request) (status int, data []byte) {
	ta.t.Helper()
	resp, err := ta.srv.Client().Do(req)
	if err != nil {
		ta.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		ta.t.Fatal(err)
	}
	return resp.StatusCode, data
}

// status sends a request without a body and returns the status.
func (ta *testApp) status(method, path, token string) int {
	ta.t.Helper()
	code, _ := ta.call(method, path, token, nil)
	return code
}

// mustCall sends a request, fails the test unless the status is want,
// and decodes the body into out when out isn't nil.
func (ta *testApp) mustCall(method, path, token string, body any, want int, out any) {
	ta.t.Helper()
	code, data := ta.call(method, path, token, body)
	if code != want {
		ta.t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			ta.t.Fatalf("%s %s: decode %s: %v", method, path, data, err)
		}
	}
}

// upload attaches a file to a task and returns the status and body.
func (ta *testApp) upload(token string, taskID int64, name string, content []byte) (status int, data []byte) {
	ta.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		ta.t.Fatal(err)
	}
	if _, err = fw.Write(content); err != nil {
		ta.t.Fatal(err)
	}
	if err = mw.Close(); err != nil {
		ta.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ta.t.Context(), http.MethodPost,
		ta.srv.URL+"/api/v1/tasks/"+itoa(taskID)+"/attachments", &buf)
	if err != nil {
		ta.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return ta.do(req)
}

// pngHeader is the start of a PNG file, enough for content sniffing.
var pngHeader = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// timeAt is noon UTC on a date.
func timeAt(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 12, 0, 0, 0, time.UTC)
}
