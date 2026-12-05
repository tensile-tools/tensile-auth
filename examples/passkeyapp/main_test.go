package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/recovery"
)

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

// browser is a cookie-keeping HTTPS client with one virtual authenticator.
type browser struct {
	t      *testing.T
	clock  *clock
	base   string
	client *http.Client
	rp     virtualwebauthn.RelyingParty
	device virtualwebauthn.Authenticator
	cred   virtualwebauthn.Credential
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	c := &clock{now: time.Now()}
	srv := httptest.NewUnstartedServer(nil)
	// WebAuthn needs a domain, not an IP address, so the browser uses
	// example.com, which the test certificate covers, and dials the
	// listener directly.
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v isn't TCP", srv.Listener.Addr())
	}
	origin := "https://example.com:" + strconv.Itoa(addr.Port)
	h, _, err := newApp(t.Context(), origin, slog.New(slog.DiscardHandler), auth.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Jar = newJar(t)
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("test client has no *http.Transport")
	}
	tr := base.Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr.String())
	}
	client.Transport = tr
	return &browser{
		t: t, clock: c, base: origin, client: client,
		rp:     virtualwebauthn.RelyingParty{ID: "example.com", Name: "Passkey example", Origin: origin},
		device: virtualwebauthn.NewAuthenticator(),
		cred:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

// post sends body and returns the status and response body.
func (b *browser) post(path string, body any) (status int, out []byte) {
	b.t.Helper()
	var raw []byte
	switch v := body.(type) {
	case []byte:
		raw = v
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			b.t.Fatal(err)
		}
	}
	return b.do(http.MethodPost, path, raw)
}

func (b *browser) do(method, path string, body []byte) (status int, out []byte) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.base+path, bytes.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err = io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return res.StatusCode, out
}

// must posts and fails the test unless the response is 200.
func (b *browser) must(path string, body any) []byte {
	b.t.Helper()
	status, out := b.post(path, body)
	if status != http.StatusOK {
		b.t.Fatalf("POST %s = %d %s", path, status, out)
	}
	return out
}

func (b *browser) createPasskey(options []byte) []byte {
	b.t.Helper()
	po, err := virtualwebauthn.ParseAttestationOptions(string(options))
	if err != nil {
		b.t.Fatal(err)
	}
	b.device.Options.UserHandle = []byte(po.UserID)
	resp := virtualwebauthn.CreateAttestationResponse(b.rp, b.device, b.cred, *po)
	b.device.AddCredential(b.cred)
	return []byte(resp)
}

func (b *browser) usePasskey(options []byte) []byte {
	b.t.Helper()
	pa, err := virtualwebauthn.ParseAssertionOptions(string(options))
	if err != nil {
		b.t.Fatal(err)
	}
	return []byte(virtualwebauthn.CreateAssertionResponse(b.rp, b.device, b.device.Credentials[0], *pa))
}

type me struct {
	Name          string   `json:"name"`
	Methods       []string `json:"methods"`
	MultiFactor   bool     `json:"multiFactor"`
	Fresh         bool     `json:"fresh"`
	RecoveryCodes int      `json:"recoveryCodes"`
}

type codes struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

func newJar(t *testing.T) *cookiejar.Jar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

func (b *browser) me() (m me, status int) {
	b.t.Helper()
	status, out := b.do(http.MethodGet, "/api/me", nil)
	if status == http.StatusOK {
		if err := json.Unmarshal(out, &m); err != nil {
			b.t.Fatal(err)
		}
	}
	return m, status
}

func TestSignUpSignInStepUpAndRecover(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)

	// Sign-up creates a passkey and signs in with one prompt.
	opts := b.must("/api/signup/begin", map[string]string{"name": "alice@example.com"})
	var signup codes
	if err := json.Unmarshal(b.must("/api/signup/finish", b.createPasskey(opts)), &signup); err != nil {
		t.Fatal(err)
	}
	if len(signup.RecoveryCodes) != 10 {
		t.Fatalf("sign-up returned %d recovery codes", len(signup.RecoveryCodes))
	}
	if m, _ := b.me(); m.Name != "alice@example.com" || !m.MultiFactor || m.RecoveryCodes != 10 {
		t.Fatalf("after sign-up: %+v", m)
	}

	// Sign out, then sign in with the passkey.
	b.must("/api/signout", struct{}{})
	if _, status := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("after sign-out: /api/me = %d", status)
	}
	b.must("/api/signin/finish", b.usePasskey(b.must("/api/signin/begin", struct{}{})))
	if m, _ := b.me(); !m.MultiFactor || !m.Fresh {
		t.Fatalf("after sign-in: %+v", m)
	}

	// Step-up swaps the session cookie for a new token.
	b.must("/api/stepup/finish", b.usePasskey(b.must("/api/stepup/begin", struct{}{})))
	if m, status := b.me(); status != http.StatusOK || !m.Fresh {
		t.Fatalf("after step-up: %d %+v", status, m)
	}

	// A recovery code signs in once, with a single-factor session.
	b.must("/api/signout", struct{}{})
	b.must("/api/recovery/redeem", map[string]string{"code": signup.RecoveryCodes[0]})
	if m, _ := b.me(); m.MultiFactor || m.RecoveryCodes != 9 {
		t.Fatalf("after recovery: %+v", m)
	}
	b.must("/api/signout", struct{}{})
	if status, _ := b.post("/api/recovery/redeem", map[string]string{"code": signup.RecoveryCodes[0]}); status != http.StatusUnauthorized {
		t.Fatalf("reused recovery code: status %d", status)
	}
}

func TestSignUpNeedsTheBrowserThatStartedIt(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	opts := b.must("/api/signup/begin", map[string]string{"name": "alice"})
	b.client.Jar = newJar(t) // a different browser
	if status, _ := b.post("/api/signup/finish", b.createPasskey(opts)); status != http.StatusBadRequest {
		t.Fatalf("finish from another browser: status %d", status)
	}
}

func TestStaleSessionMustStepUpForNewCodes(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	b.must("/api/signup/finish", b.createPasskey(b.must("/api/signup/begin", map[string]string{"name": "alice"})))
	b.clock.Advance(recovery.FreshFor + time.Second)
	if status, out := b.post("/api/recovery/codes", struct{}{}); status != http.StatusForbidden ||
		!bytes.Contains(out, []byte("step_up_required")) {
		t.Fatalf("stale session: %d %s", status, out)
	}
	b.must("/api/stepup/finish", b.usePasskey(b.must("/api/stepup/begin", struct{}{})))
	var out codes
	if err := json.Unmarshal(b.must("/api/recovery/codes", struct{}{}), &out); err != nil || len(out.RecoveryCodes) != 10 {
		t.Fatalf("new codes after step-up: %+v, %v", out, err)
	}
}

func TestCrossOriginRequestsWithTheCookieAreRejected(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	b.must("/api/signup/finish", b.createPasskey(b.must("/api/signup/begin", map[string]string{"name": "alice"})))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, b.base+"/api/signout", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://evil.example")
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin sign-out: status %d", res.StatusCode)
	}
}

func TestFirstAccountUsesTheAdminAPI(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	if status, _ := b.do(http.MethodGet, "/admin/api/v1/me", nil); status != http.StatusUnauthorized {
		t.Fatalf("signed out: /admin/api/v1/me = %d", status)
	}
	b.must("/api/signup/finish", b.createPasskey(b.must("/api/signup/begin", map[string]string{"name": "admin@example.com"})))
	status, out := b.do(http.MethodGet, "/admin/api/v1/signup/settings", nil)
	if status != http.StatusOK {
		t.Fatalf("first account: /admin/api/v1/signup/settings = %d %s", status, out)
	}
	var settings struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(out, &settings); err != nil || settings.Source != "code_and_override" {
		t.Fatalf("signup settings = %s (%v)", out, err)
	}
}
