package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// multiSession starts a session that signed in with a passkey that
// verified the user, which meets AssuranceMulti.
func multiSession(t *testing.T, s *v1Server, u auth.UserID) string {
	t.Helper()
	tok, _, err := s.a.svc.StartSession(t.Context(), u, auth.StartOptions{
		Proofs: []auth.Proof{{User: u, Method: auth.MethodPasskey, Factor: "passkey:1", At: time.Now(), UserVerified: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Reveal()
}

// accept posts an invitation code to the accept route.
func (s *v1Server) accept(t *testing.T, cookie, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/admin/invites/accept", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestTheAdminAPIIsForAdministratorsOnly(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	f := newAgentFixture(t, s)
	agentTok, _, err := s.a.svc.Delegate(ctx, f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	single, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	multi := multiSession(t, s, "usr_ada")
	if status, body := s.sendAs(t, "GET", "/admin/v1/me", "", ""); status != http.StatusUnauthorized {
		t.Errorf("signed out: %d %s", status, body)
	}
	if status, body := s.sendAs(t, "GET", "/admin/v1/me", "", agentTok.Reveal()); status != http.StatusForbidden && status != http.StatusUnauthorized {
		t.Errorf("an agent: %d %s", status, body)
	}
	if status, body := s.sendAs(t, "GET", "/admin/v1/me", multi, ""); status != http.StatusForbidden {
		t.Errorf("a person who isn't an administrator: %d %s", status, body)
	}
	if err := s.a.deps.db.grantAdmin(ctx, "usr_ada", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	// An administrator still needs a second factor for every admin path.
	if status, body := s.sendAs(t, "GET", "/admin/v1/me", single.Reveal(), ""); status != http.StatusForbidden {
		t.Errorf("an administrator with one factor: %d %s", status, body)
	}
	if status, body := s.sendAs(t, "GET", "/admin/v1/me", multi, ""); status != http.StatusOK {
		t.Errorf("an administrator: %d %s", status, body)
	}
	if ok, err := s.a.deps.db.revokeAdmin(ctx, "usr_ada"); err != nil || !ok {
		t.Fatal(err)
	}
	if status, _ := s.sendAs(t, "GET", "/admin/v1/me", multi, ""); status != http.StatusForbidden {
		t.Errorf("after the grant was revoked: %d", status)
	}

	// Outside admin.allowed_networks, the admin API doesn't exist.
	fenced := newV1ServerEnv(t, nil, "TENSILE_AUTH_ADMIN__ALLOWED_NETWORKS=10.0.0.0/8")
	if err := fenced.a.deps.db.grantAdmin(ctx, "usr_ada", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if status, _ := fenced.sendAs(t, "GET", "/admin/v1/me", multiSession(t, fenced, "usr_ada"), ""); status != http.StatusNotFound {
		t.Errorf("an administrator outside the allowed networks: %d", status)
	}
}

func TestAnAdminInviteWorksOnceWithin15Minutes(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	db := s.a.deps.db
	code, err := db.createInvite(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"code":"` + code + `"}`
	single, _, err := s.a.svc.StartSession(ctx, "usr_bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if status := s.accept(t, single.Reveal(), body); status != http.StatusForbidden {
		t.Errorf("accepting with one factor: %d", status)
	}
	if ok, aerr := db.isAdmin(ctx, "usr_bob"); aerr != nil || ok {
		t.Fatalf("a refused acceptance granted the role: %v", aerr)
	}
	if status := s.accept(t, multiSession(t, s, "usr_bob"), body); status != http.StatusNoContent {
		t.Fatalf("accepting: %d", status)
	}
	if ok, aerr := db.isAdmin(ctx, "usr_bob"); aerr != nil || !ok {
		t.Fatalf("bob after accepting: %v %v", ok, aerr)
	}
	if status := s.accept(t, multiSession(t, s, "usr_carol"), body); status != http.StatusNotFound {
		t.Errorf("a second use: %d", status)
	}
	old, err := db.createInvite(ctx, time.Now().Add(-inviteTTL-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if status := s.accept(t, multiSession(t, s, "usr_dan"), `{"code":"`+old+`"}`); status != http.StatusNotFound {
		t.Errorf("an expired invitation: %d", status)
	}
	if status := s.accept(t, multiSession(t, s, "usr_dan"), `{"code":"inv_guess"}`); status != http.StatusNotFound {
		t.Errorf("a guessed code: %d", status)
	}
	for _, u := range []auth.UserID{"usr_carol", "usr_dan"} {
		if ok, aerr := db.isAdmin(ctx, u); aerr != nil || ok {
			t.Errorf("%s became an administrator: %v", u, aerr)
		}
	}
}

func TestAdminCommands(t *testing.T) {
	t.Parallel()
	url := sqliteURL(t)
	migrated(t, url)
	run := func(args ...string) (int, string, string) {
		e, stdout, stderr := testEnv(args, serveEnv(url)...)
		return Main(t.Context(), e), stdout.String(), stderr.String()
	}
	if code, out, errs := run("admin", "invite"); code != exitOK || !strings.Contains(out, "https://app.example.com/admin/invite#inv_") {
		t.Errorf("invite: %d %s %s", code, out, errs)
	}
	if code, _, errs := run("admin", "grant", "usr_ada"); code != exitOK {
		t.Errorf("grant: %d %s", code, errs)
	}
	if code, out, _ := run("admin", "list"); code != exitOK || !strings.Contains(out, "usr_ada") {
		t.Errorf("list: %d %s", code, out)
	}
	if code, _, _ := run("admin", "revoke", "usr_ada"); code != exitOK {
		t.Errorf("revoke: %d", code)
	}
	if code, _, errs := run("admin", "revoke", "usr_ada"); code != exitRefused || !strings.Contains(errs, "isn't an administrator") {
		t.Errorf("revoking twice: %d %s", code, errs)
	}
}
