package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"tensile.tools/auth/authtest"
)

// mailbox is a webhook mailer endpoint that keeps what it receives.
type mailbox struct {
	mu   sync.Mutex
	mail []received
}

type received struct {
	header http.Header
	body   []byte
}

func (m *mailbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.mail = append(m.mail, received{r.Header.Clone(), b})
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (m *mailbox) all() []received {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]received(nil), m.mail...)
}

// proxied is an app on https://example.com:PORT that forwards /auth/ to
// a tensile-auth server, as the SDK's proxy does: the server sees its own
// Host, and the browser's Origin and Sec-Fetch-Site unchanged.
type proxied struct {
	t      *testing.T
	origin string
	client *http.Client
	server *running
	mail   *mailbox
	rp     virtualwebauthn.RelyingParty
	device virtualwebauthn.Authenticator
	cred   virtualwebauthn.Credential
	url    string // the database
}

func newProxied(t *testing.T) *proxied {
	t.Helper()
	app := httptest.NewUnstartedServer(nil)
	addr, ok := app.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("listener isn't TCP")
	}
	origin := "https://example.com:" + strconv.Itoa(addr.Port)
	mail := &mailbox{}
	mailSrv := httptest.NewServer(mail)
	t.Cleanup(mailSrv.Close)
	dbURL := sqliteURL(t)
	e, _, stderr := testEnv(serveArgs, serveEnv(dbURL, "TENSILE_AUTH_ORIGINS="+origin, "TENSILE_AUTH_PASSWORDS__MAILER_URL="+mailSrv.URL+"/mail")...)
	srv := startServer(t, e, stderr)
	target, err := url.Parse(srv.api)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target) // Host becomes the server's
		r.Out.Header.Del("X-Forwarded-For")
	}}
	mux := http.NewServeMux()
	mux.Handle("/auth/", proxy)
	app.Config.Handler = mux
	app.StartTLS()
	t.Cleanup(app.Close)
	client := app.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("no *http.Transport")
	}
	tr := base.Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr.String())
	}
	client.Transport = tr
	return &proxied{
		t: t, origin: origin, client: client, server: srv, mail: mail, url: dbURL,
		rp:     virtualwebauthn.RelyingParty{ID: "example.com", Name: "example.com", Origin: origin},
		device: virtualwebauthn.NewAuthenticator(),
		cred:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

// call sends a request as the browser would from the app's own page,
// or from another site when site is "cross-site".
func (p *proxied) call(method, path, site string, body any) (status int, out []byte) {
	p.t.Helper()
	var raw []byte
	switch v := body.(type) {
	case nil:
	case []byte:
		raw = v
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			p.t.Fatal(err)
		}
	}
	req, err := http.NewRequestWithContext(p.t.Context(), method, p.origin+path, bytes.NewReader(raw))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", site)
	if site == "cross-site" {
		req.Header.Set("Origin", "https://evil.example")
	} else {
		req.Header.Set("Origin", p.origin)
	}
	res, err := p.client.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err = io.ReadAll(res.Body)
	if err != nil {
		p.t.Fatal(err)
	}
	return res.StatusCode, out
}

func (p *proxied) must(path string, body any) []byte {
	p.t.Helper()
	status, out := p.call(http.MethodPost, path, "same-origin", body)
	if status != http.StatusOK {
		p.t.Fatalf("POST %s = %d %s", path, status, out)
	}
	return out
}

func (p *proxied) createPasskey(options []byte) []byte {
	p.t.Helper()
	po, err := virtualwebauthn.ParseAttestationOptions(string(options))
	if err != nil {
		p.t.Fatal(err)
	}
	p.device.Options.UserHandle = []byte(po.UserID)
	resp := virtualwebauthn.CreateAttestationResponse(p.rp, p.device, p.cred, *po)
	p.device.AddCredential(p.cred)
	return []byte(resp)
}

func (p *proxied) usePasskey(options []byte) []byte {
	p.t.Helper()
	pa, err := virtualwebauthn.ParseAssertionOptions(string(options))
	if err != nil {
		p.t.Fatal(err)
	}
	return []byte(virtualwebauthn.CreateAssertionResponse(p.rp, p.device, p.device.Credentials[0], *pa))
}

// TestBrowserFlowsThroughAProxyThatChangesHost runs the browser client's
// calls through a reverse proxy that changes Host, as an app's proxy
// does: passkey sign-up, sign-in, step-up, and sign-out work with
// __Host- cookies on the app's origin, and a cross-site request with the
// session cookie is refused.
func TestBrowserFlowsThroughAProxyThatChangesHost(t *testing.T) {
	t.Parallel()
	p := newProxied(t)
	opts := p.must("/auth/passkey/sign-up/begin", map[string]string{"name": "ada"})
	p.must("/auth/passkey/sign-up/finish", p.createPasskey(opts))
	if status, out := p.call(http.MethodGet, "/auth/me", "same-origin", nil); status != http.StatusOK {
		t.Fatalf("me after sign-up: %d %s", status, out)
	}
	u, err := url.Parse(p.origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p.client.Jar.Cookies(u) {
		if c.Name == "__Host-session" {
			goto found
		}
	}
	t.Fatal("no __Host-session cookie on the app's origin")
found:
	// Step-up with the same passkey.
	opts = p.must("/auth/passkey/step-up/begin", map[string]any{})
	p.must("/auth/passkey/step-up/finish", p.usePasskey(opts))
	// A cross-site request carrying the cookie is refused.
	if status, _ := p.call(http.MethodPost, "/auth/passkey/step-up/begin", "cross-site", map[string]any{}); status != http.StatusForbidden {
		t.Errorf("cross-site step-up: %d, want 403", status)
	}
	if status, _ := p.call(http.MethodPost, "/auth/sign-out", "same-origin", map[string]any{}); status != http.StatusNoContent {
		t.Errorf("sign-out: %d", status)
	}
	if status, _ := p.call(http.MethodGet, "/auth/me", "same-origin", nil); status != http.StatusUnauthorized {
		t.Errorf("me after sign-out: %d", status)
	}
	// Sign in again with the passkey.
	opts = p.must("/auth/passkey/sign-in/begin", map[string]any{})
	p.must("/auth/passkey/sign-in/finish", p.usePasskey(opts))
	if status, out := p.call(http.MethodGet, "/auth/me", "same-origin", nil); status != http.StatusOK {
		t.Fatalf("me after sign-in: %d %s", status, out)
	}
}

// TestPasswordMailGoesToTheSignedWebhook signs up with a password through
// the proxy and checks that the confirmation reaches the app's mail
// webhook with a Standard Webhooks signature made with the secret that
// keys webhook-secret prints.
func TestPasswordMailGoesToTheSignedWebhook(t *testing.T) {
	t.Parallel()
	p := newProxied(t)
	status, out := p.call(http.MethodPost, "/auth/password/sign-up", "same-origin",
		map[string]string{"email": "ada@example.com", "password": "correct horse battery staple"})
	if status/100 != 2 {
		t.Fatalf("sign-up: %d %s\n%s", status, out, p.server.stderr)
	}
	mail := p.mail.all()
	if len(mail) != 1 {
		t.Fatalf("mail: %d messages", len(mail))
	}
	var ev mailEvent
	if err := json.Unmarshal(mail[0].body, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Type != "email" || ev.To != "ada@example.com" || ev.Code == "" || !strings.Contains(ev.Text, ev.Code) {
		t.Errorf("mail: %+v", ev)
	}
	e, stdout, stderr := testEnv([]string{"keys", "webhook-secret"}, serveEnv(p.url)...)
	if code := Main(t.Context(), e); code != exitOK {
		t.Fatalf("webhook-secret: %s", stderr)
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(stdout.String()), webhookSecretPfx))
	if err != nil {
		t.Fatal(err)
	}
	h := mail[0].header
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(h.Get("Webhook-Id") + "." + h.Get("Webhook-Timestamp") + "."))
	mac.Write(mail[0].body)
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !strings.Contains(h.Get("Webhook-Signature"), want) {
		t.Errorf("signature %q, want %q", h.Get("Webhook-Signature"), want)
	}
	ts, err := strconv.ParseInt(h.Get("Webhook-Timestamp"), 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)) > time.Minute {
		t.Errorf("timestamp %q", h.Get("Webhook-Timestamp"))
	}
}

// TestEveryServerRouteMeetsItsRule runs authtest.Routes over the server's
// Mux: no route answers a caller its need excludes.
func TestEveryServerRouteMeetsItsRule(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbURL := sqliteURL(t)
	cfg, err := loadConfig(Env{Environ: serveEnv(dbURL), ReadFile: files{}.read, Getuid: func() int { return 1 }}, nil, modeServe)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	d, closeDeps, err := openDeps(ctx, cfg, modeServe, Env{}, log, openOptions{migrate: "auto", wait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeDeps)
	a, err := build(cfg, modeServe, d, log)
	if err != nil {
		t.Fatal(err)
	}
	authtest.Routes(t, a.mux)
}
