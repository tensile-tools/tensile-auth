package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

// testProvider returns a deps change that builds an OAuth provider with
// a device client, cli, and a code-flow client, web.
func testProvider(t *testing.T) func(*deps) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return func(d *deps) {
		factors := d.factors
		d.provider = func(svc *auth.Service) (*oauth.Provider, error) {
			devices, ok := factors.(auth.DeviceStore)
			if !ok {
				return nil, errors.New("the store keeps no device codes")
			}
			return oauth.New(svc, factors, devices, oauth.Config{
				Issuer: appOrigin, SigningKey: key, KeyID: "test", Interaction: appOrigin + "/oauth/consent",
				Clients: []oauth.Client{
					{ID: "cli", Name: "Test CLI", Native: true, Grants: []oauth.GrantType{oauth.GrantDeviceCode}},
					{ID: "web", Name: "Test web", RedirectURIs: []string{"https://client.example/cb"}, Grants: []oauth.GrantType{oauth.GrantAuthorizationCode}},
				},
			})
		}
	}
}

// startDevice asks the provider for a device code, as a CLI does, and
// returns the user code.
func startDevice(t *testing.T, p *oauth.Provider) string {
	t.Helper()
	form := url.Values{"client_id": {"cli"}, "scope": {"repo:read"}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, appOrigin+oauth.PathDeviceCode, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	var out struct {
		UserCode string `json:"user_code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.UserCode == "" {
		t.Fatalf("device code: %d %s", rec.Code, rec.Body)
	}
	return out.UserCode
}

// startAuthorization starts a code-flow request with no one signed in,
// as a browser does, and returns the request ID the provider sends to
// the consent page.
func startAuthorization(t *testing.T, p *oauth.Provider) string {
	t.Helper()
	sum := sha256.Sum256([]byte("a verifier that is long enough to be a real PKCE verifier"))
	q := url.Values{
		"client_id": {"web"}, "redirect_uri": {"https://client.example/cb"}, "response_type": {"code"},
		"scope": {"openid repo:read"}, "state": {"s1"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, appOrigin+oauth.PathAuthorize+"?"+q.Encode(), http.NoBody)
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Query().Get("request") == "" {
		t.Fatalf("authorize: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	return loc.Query().Get("request")
}

// sendAs calls a browser route with a session cookie or a bearer token.
func (s *v1Server) sendAs(t *testing.T, method, path, cookie, bearer string) (status int, body []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.url+path, http.NoBody)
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
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}

func TestConsentAndDeviceRoutesArePeopleOnly(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, testProvider(t))
	ctx := t.Context()
	f := newAgentFixture(t, s)
	agentTok, _, err := s.a.svc.Delegate(ctx, f.human, auth.DelegateSpec{Agent: f.agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	code := startDevice(t, s.a.provider)
	id := startAuthorization(t, s.a.provider)
	for _, r := range (&consent{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		path = strings.NewReplacer("{id}", id, "{code}", url.PathEscape(code)).Replace(path)
		if status, body := s.sendAs(t, method, path, "", ""); status != http.StatusUnauthorized {
			t.Errorf("%s signed out: %d %s", r.pattern, status, body)
		}
		if status, body := s.sendAs(t, method, path, "", agentTok.Reveal()); status != http.StatusForbidden && status != http.StatusUnauthorized {
			t.Errorf("%s with an agent token: %d %s", r.pattern, status, body)
		}
	}
	// Neither request was decided by those calls.
	ada, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if status, body := s.sendAs(t, "GET", "/auth/device/"+url.PathEscape(code), ada.Reveal(), ""); status != http.StatusOK {
		t.Errorf("device request after refused calls: %d %s", status, body)
	}
	if status, body := s.sendAs(t, "GET", "/auth/oauth/requests/"+id, ada.Reveal(), ""); status != http.StatusOK {
		t.Errorf("authorization request after refused calls: %d %s", status, body)
	}
}

func TestDeviceApprovalThroughTheServer(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, testProvider(t))
	ctx := t.Context()
	code := startDevice(t, s.a.provider)
	path := "/auth/device/" + url.PathEscape(code)

	// A sign-in older than oauth.ApproveFreshFor can read the request but
	// can't approve it: the device's tokens can outlive the session.
	stale, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{AuthenticatedAt: time.Now().Add(-oauth.ApproveFreshFor - time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if status, body := s.sendAs(t, "POST", path+"/approve", stale.Reveal(), ""); status != http.StatusForbidden || problemCode(t, body) != string(auth.CodeStepUpRequired) {
		t.Errorf("approving with a stale sign-in: %d %s", status, body)
	}

	ada, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	status, body := s.sendAs(t, "GET", path, ada.Reveal(), "")
	if status != http.StatusOK || !strings.Contains(string(body), `"client_name":"Test CLI"`) {
		t.Fatalf("device request: %d %s", status, body)
	}
	if status, body := s.sendAs(t, "POST", path+"/approve", ada.Reveal(), ""); status != http.StatusNoContent {
		t.Fatalf("approve: %d %s", status, body)
	}
	// A code decides once.
	if status, body := s.sendAs(t, "POST", path+"/deny", ada.Reveal(), ""); status < 400 {
		t.Errorf("deny after approve: %d %s", status, body)
	}
	if status, _ := s.sendAs(t, "GET", "/auth/device/WRONG-CODE", ada.Reveal(), ""); status < 400 {
		t.Errorf("a wrong code: %d", status)
	}
}

func TestConsentThroughTheServer(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, testProvider(t))
	ctx := t.Context()
	ada, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	id := startAuthorization(t, s.a.provider)
	status, body := s.sendAs(t, "GET", "/auth/oauth/requests/"+id, ada.Reveal(), "")
	if status != http.StatusOK || !strings.Contains(string(body), `"client_name":"Test web"`) || !strings.Contains(string(body), `"login_required":false`) {
		t.Fatalf("request: %d %s", status, body)
	}
	status, body = s.sendAs(t, "POST", "/auth/oauth/requests/"+id+"/approve", ada.Reveal(), "")
	var out redirectJSON
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil || !strings.HasPrefix(out.RedirectTo, "https://client.example/cb?") || !strings.Contains(out.RedirectTo, "code=") {
		t.Fatalf("approve: %d %s", status, body)
	}
	// The request is finished.
	if again, _ := s.sendAs(t, "GET", "/auth/oauth/requests/"+id, ada.Reveal(), ""); again != http.StatusNotFound {
		t.Errorf("request after approval: %d", again)
	}
	id = startAuthorization(t, s.a.provider)
	status, body = s.sendAs(t, "POST", "/auth/oauth/requests/"+id+"/deny", ada.Reveal(), "")
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil || !strings.Contains(out.RedirectTo, "error=access_denied") {
		t.Errorf("deny: %d %s", status, body)
	}
}

// TestConsentRoutesMatchTheirDocument checks that each consent and device
// route is documented with its action and a cookie.
func TestConsentRoutesMatchTheirDocument(t *testing.T) {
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
	for _, r := range (&consent{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		op, ok := doc.Paths[path][strings.ToLower(method)]
		if !ok || op.Action != r.action || len(op.Security) != 1 {
			t.Errorf("%s: documented as %+v, want action %s with the session cookie", r.pattern, op, r.action)
		}
	}
}

// The consent page learns which scopes approving grants and which it
// withholds, so it never promises a scope the token won't carry.
func TestConsentShowsGrantedAndWithheldScopes(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, testProvider(t))
	ctx := t.Context()
	id := startAuthorization(t, s.a.provider)
	for _, tc := range []struct {
		held              []string
		granted, withheld []string
	}{
		{nil, []string{"openid"}, []string{"repo:read"}},
		{[]string{"repo:read"}, []string{"openid", "repo:read"}, []string{}},
	} {
		tok, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: tc.held})
		if err != nil {
			t.Fatal(err)
		}
		status, body := s.sendAs(t, "GET", "/auth/oauth/requests/"+id, tok.Reveal(), "")
		var got authorizationJSON
		if status != http.StatusOK || json.Unmarshal(body, &got) != nil {
			t.Fatalf("holding %v: %d %s", tc.held, status, body)
		}
		if !slices.Equal(got.GrantedScopes, tc.granted) || !slices.Equal(got.WithheldScopes, tc.withheld) {
			t.Errorf("holding %v: granted %v, withheld %v; want %v and %v", tc.held, got.GrantedScopes, got.WithheldScopes, tc.granted, tc.withheld)
		}
	}
}
