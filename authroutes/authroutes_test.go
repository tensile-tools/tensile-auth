package authroutes_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/authtest"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
	"tensile.tools/auth/recovery"
	"tensile.tools/auth/totp"
)

var rp = virtualwebauthn.RelyingParty{ID: "tensile.test", Name: "Tensile", Origin: "https://tensile.test"}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type allowAll struct{}

func (allowAll) Allow(context.Context, auth.Attempt) (time.Duration, error) { return 0, nil }
func (allowAll) Report(context.Context, auth.Attempt, bool)                 {}

// outbox keeps the messages the password routes send.
type outbox struct {
	mu   sync.Mutex
	msgs []password.Message
}

func (o *outbox) Send(_ context.Context, m password.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.msgs = append(o.msgs, m)
	return nil
}

// last returns the last message of kind.
func (o *outbox) last(t *testing.T, kind password.MessageKind) password.Message {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := len(o.msgs) - 1; i >= 0; i-- {
		if o.msgs[i].Kind == kind {
			return o.msgs[i]
		}
	}
	t.Fatalf("no %s message", kind)
	return password.Message{}
}

// code returns the code of the last message of kind.
func (o *outbox) code(t *testing.T, kind password.MessageKind) string {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := len(o.msgs) - 1; i >= 0; i-- {
		if o.msgs[i].Kind == kind {
			return o.msgs[i].Token.Reveal()
		}
	}
	t.Fatalf("no %s message", kind)
	return ""
}

type app struct {
	t      *testing.T
	svc    *auth.Service
	mail   *outbox
	clock  *clock
	mux    *authhttp.Mux
	server *httptest.Server
	client *http.Client
	device virtualwebauthn.Authenticator
	cred   virtualwebauthn.Credential
}

func newApp(t *testing.T) *app {
	t.Helper()
	return newAppWith(t, nil)
}

type noBreach struct{}

func (noBreach) Breached(context.Context, string) (bool, error) { return false, nil }

// newAppWith builds the app from p when it isn't nil.
func newAppWith(t *testing.T, p *preset.Preset) *app {
	t.Helper()
	c := &clock{now: time.Now().UTC().Truncate(time.Minute)}
	store := memstore.New()
	opts := []auth.Option{auth.WithClock(c.Now), auth.WithLimiter(allowAll{}), auth.WithRecoveryHold(0), auth.WithAuditKey(testAuditKey())}
	if p != nil {
		opts = p.ServiceOptions(opts...)
	}
	svc, err := auth.New(store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := passkey.New(svc, store, passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}})
	if err != nil {
		t.Fatal(err)
	}
	keys := totp.Keyring{Primary: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}}
	tf, err := totp.New(svc, store, keys, totp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	codes, err := recovery.New(svc, store)
	if err != nil {
		t.Fatal(err)
	}
	mail := &outbox{}
	n := 0
	cfg := password.Config{Mailer: mail, Links: authroutes.Links("https://tensile.test", ""), NewUser: func(context.Context, password.NewUser) (auth.UserID, error) {
		n++
		return auth.UserID(fmt.Sprint("pw-user-", n)), nil
	}}
	if p != nil {
		cfg.Breached = noBreach{}
		if cfg, err = p.PasswordConfig(cfg); err != nil {
			t.Fatal(err)
		}
	}
	pw, err := password.New(svc, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins("http://localhost:8080"))
	authroutes.Mount(mux, authroutes.Config{Passkeys: pk, Passwords: pw, TOTP: tf, Recovery: codes, Preset: p})
	if err = mux.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Jar = jar
	return &app{
		t: t, svc: svc, mail: mail, clock: c, mux: mux, server: server, client: client,
		device: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{}),
		cred:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

func (a *app) post(path string, body any) (status int, out []byte) {
	a.t.Helper()
	var r io.Reader = http.NoBody
	switch b := body.(type) {
	case nil:
	case []byte:
		r = bytes.NewReader(b)
	default:
		enc, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		r = bytes.NewReader(enc)
	}
	return a.do(http.MethodPost, path, r)
}

func (a *app) do(method, path string, body io.Reader) (status int, out []byte) {
	a.t.Helper()
	req, err := http.NewRequestWithContext(a.t.Context(), method, a.server.URL+path, body)
	if err != nil {
		a.t.Fatal(err)
	}
	res, err := a.client.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err = io.ReadAll(res.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	return res.StatusCode, out
}

// must checks for a 200 and decodes the JSON body.
func (a *app) must(status int, body []byte) map[string]any {
	a.t.Helper()
	if status != http.StatusOK {
		a.t.Fatalf("status %d, want 200: %s", status, body)
	}
	var m map[string]any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &m); err != nil {
			a.t.Fatalf("decoding %s: %v", body, err)
		}
	}
	return m
}

func (a *app) signUp() {
	a.t.Helper()
	_, opts := a.post("/auth/passkey/sign-up/begin", map[string]string{"name": "alice"})
	po, err := virtualwebauthn.ParseAttestationOptions(string(opts))
	if err != nil {
		a.t.Fatalf("parsing %s: %v", opts, err)
	}
	a.device.Options.UserHandle = []byte(po.UserID)
	resp := virtualwebauthn.CreateAttestationResponse(rp, a.device, a.cred, *po)
	a.device.AddCredential(a.cred)
	a.must(a.post("/auth/passkey/sign-up/finish", []byte(resp)))
}

func (a *app) signIn() map[string]any {
	a.t.Helper()
	_, opts := a.post("/auth/passkey/sign-in/begin", nil)
	pa, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil {
		a.t.Fatalf("parsing %s: %v", opts, err)
	}
	a.device.Credentials[0].Counter++
	resp := virtualwebauthn.CreateAssertionResponse(rp, a.device, a.device.Credentials[0], *pa)
	return a.must(a.post("/auth/passkey/sign-in/finish", []byte(resp)))
}

// code returns the TOTP code for secret at the app's clock.
func (a *app) code(secret []byte) string {
	mac := hmac.New(sha1.New, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(a.clock.Now().Unix()/30))
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func TestPasskeysTOTPAndRecoveryThroughTheRoutes(t *testing.T) {
	t.Parallel()
	a := newApp(t)

	// Sign up, and the session works.
	a.signUp()
	me := a.must(a.do(http.MethodGet, "/auth/me", http.NoBody))
	if me["assurance"] != "multi" {
		t.Fatalf("after sign-up: %v", me)
	}
	cred := a.must(a.do(http.MethodGet, "/auth/passkey/credentials", http.NoBody))
	if ids, ok := cred["credentialIds"].([]any); !ok || len(ids) != 1 {
		t.Fatalf("credentials: %v", cred)
	}

	// Add TOTP and recovery codes.
	enrolled := a.must(a.post("/auth/totp/enroll", nil))
	uri, ok := enrolled["uri"].(string)
	if !ok {
		t.Fatalf("enroll: %v", enrolled)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	a.must(a.post("/auth/totp/confirm", map[string]string{"code": a.code(secret)}))
	gen := a.must(a.post("/auth/recovery/generate", nil))
	codes, ok := gen["codes"].([]any)
	if !ok || len(codes) == 0 {
		t.Fatalf("generate: %v", gen)
	}

	// Sign out, and the session is gone.
	if status, _ := a.post("/auth/sign-out", nil); status != http.StatusNoContent {
		t.Fatalf("sign-out: %d", status)
	}
	if status, _ := a.do(http.MethodGet, "/auth/me", http.NoBody); status != http.StatusUnauthorized {
		t.Fatalf("/auth/me after sign-out: %d", status)
	}

	// A passkey needs nothing more.
	if m := a.signIn(); m["assurance"] != "multi" {
		t.Fatalf("passkey sign-in: %v", m)
	}
	a.post("/auth/sign-out", nil)

	// A recovery code needs TOTP, then signs in.
	m := a.must(a.post("/auth/recovery/sign-in", map[string]any{"code": codes[0]}))
	if needs, ok := m["needs"].([]any); !ok || len(needs) != 1 || needs[0] != "totp" {
		t.Fatalf("recovery sign-in: %v", m)
	}
	a.clock.Advance(30 * time.Second)
	m = a.must(a.post("/auth/totp/verify", map[string]string{"code": a.code(secret)}))
	if m["assurance"] != "multi" {
		t.Fatalf("after TOTP: %v", m)
	}
}

func TestEveryMountedRouteHoldsItsRule(t *testing.T) {
	t.Parallel()
	authtest.Routes(t, newApp(t).mux)
}

func TestSignUpFinishNeedsItsOwnBrowser(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	status, body := a.post("/auth/passkey/sign-up/finish", []byte(`{}`))
	if status != http.StatusUnauthorized || !bytes.Contains(body, []byte("sign_in_incomplete")) {
		t.Fatalf("finish without a begin: %d %s", status, body)
	}
}

func TestTheClientIsServedFresh(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, a.server.URL+"/auth/client/index.js", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	tag := res.Header.Get("ETag")
	if res.StatusCode != http.StatusOK || tag == "" || res.Header.Get("Cache-Control") != "no-cache" ||
		!strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
		t.Fatalf("index.js: %d %v", res.StatusCode, res.Header)
	}
	req.Header.Set("If-None-Match", tag)
	res, err = a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("revalidating an unchanged file: %d", res.StatusCode)
	}
}

func TestDeviceBoundIsOptIn(t *testing.T) {
	t.Parallel()
	routes := func(on bool) []string {
		svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
		if err != nil {
			t.Fatal(err)
		}
		pk, err := passkey.New(svc, memstore.New(), passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}})
		if err != nil {
			t.Fatal(err)
		}
		mux := authhttp.NewMux(svc, authhttp.WithClientIP())
		authroutes.Mount(mux, authroutes.Config{Passkeys: pk, PasskeyOnly: true, DeviceBound: on})
		var out []string
		for _, r := range mux.Routes() {
			out = append(out, r.Pattern)
		}
		return out
	}
	if on := strings.Join(routes(true), " "); !strings.Contains(on, "/auth/dbsc/start") || !strings.Contains(on, "/auth/dbsc/refresh") {
		t.Fatalf("DBSC routes missing with DeviceBound: %s", on)
	}
	// Off by default, refresh stays so that browsers bound while it was
	// on move back to plain cookies instead of being signed out.
	if off := strings.Join(routes(false), " "); strings.Contains(off, "/auth/dbsc/start") || !strings.Contains(off, "/auth/dbsc/refresh") {
		t.Fatalf("DBSC routes by default: %s", off)
	}
}

func TestPasswordsAreOnUnlessPasskeyOnly(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}), auth.WithAuditKey(testAuditKey()))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := passkey.New(svc, memstore.New(), passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}})
	if err != nil {
		t.Fatal(err)
	}
	pw, err := password.New(svc, memstore.New(), password.Config{Mailer: &outbox{}})
	if err != nil {
		t.Fatal(err)
	}
	mount := func(cfg authroutes.Config) (patterns string, panicked any) {
		defer func() { panicked = recover() }()
		mux := authhttp.NewMux(svc, authhttp.WithClientIP())
		authroutes.Mount(mux, cfg)
		var b strings.Builder
		for _, r := range mux.Routes() {
			b.WriteString(r.Pattern + " ")
		}
		return b.String(), nil
	}
	// Each panic says what is wrong and names both fields and the fix.
	_, p := mount(authroutes.Config{Passkeys: pk})
	if msg, ok := p.(string); !ok || !strings.Contains(msg, "neither") || !strings.Contains(msg, "Config.Passwords") ||
		!strings.Contains(msg, "password.New") || !strings.Contains(msg, "Config.PasskeyOnly") {
		t.Fatalf("Mount with neither: panic %v, want one naming both settings and the fix", p)
	}
	_, p = mount(authroutes.Config{Passkeys: pk, Passwords: pw, PasskeyOnly: true})
	if msg, ok := p.(string); !ok || !strings.Contains(msg, "both") || !strings.Contains(msg, "Config.Passwords") ||
		!strings.Contains(msg, "Config.PasskeyOnly") {
		t.Fatalf("Mount with both: panic %v, want one naming both settings and the fix", p)
	}
	_, p = mount(authroutes.Config{PasskeyOnly: true})
	if msg, ok := p.(string); !ok || !strings.Contains(msg, "Config.Passkeys") || !strings.Contains(msg, "passkey.New") {
		t.Fatalf("Mount without passkeys: panic %v, want one naming Config.Passkeys and the fix", p)
	}
	on, _ := mount(authroutes.Config{Passkeys: pk, Passwords: pw})
	off, _ := mount(authroutes.Config{Passkeys: pk, PasskeyOnly: true})
	for _, route := range []string{"POST /auth/password/sign-in", "POST /auth/password/sign-up", "POST /auth/password/reset", "GET /auth/password/status", "POST /auth/email/change"} {
		if !strings.Contains(on, route+" ") || strings.Contains(off, route+" ") {
			t.Errorf("%s: with passwords %v, passkey-only %v", route, strings.Contains(on, route), strings.Contains(off, route))
		}
	}
}

func TestPasswordsThroughTheRoutes(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	const pw, next = "correct horse battery staple", "a different long passphrase"

	// Sign up: 202, with the browser binding in a cookie, and nothing
	// that says whether the address was free.
	if status, body := a.post("/auth/password/sign-up", map[string]string{"email": "Dana@example.com", "password": pw}); status != http.StatusAccepted || string(body) != "{}" {
		t.Fatalf("sign-up: %d %s", status, body)
	}
	if status, body := a.post("/auth/password/sign-up", map[string]string{"email": "dana@example.com", "password": "short"}); status != http.StatusBadRequest || !bytes.Contains(body, []byte("password_too_short")) {
		t.Fatalf("sign-up with a short password: %d %s", status, body)
	}
	// The same browser confirms with the code alone.
	conf := a.must(a.post("/auth/password/confirm", map[string]string{"code": a.mail.code(t, password.MessageConfirmSignUp)}))
	if conf["kind"] != password.KindSignUp || conf["created"] != true {
		t.Fatalf("confirm: %v", conf)
	}
	// Sign in: a session and a known-device cookie.
	if status, body := a.post("/auth/password/sign-in", map[string]string{"email": "dana@example.com", "password": "wrong password here"}); status != http.StatusUnauthorized || !bytes.Contains(body, []byte("factor_rejected")) {
		t.Fatalf("sign-in with a wrong password: %d %s", status, body)
	}
	in := a.must(a.post("/auth/password/sign-in", map[string]string{"email": "dana@example.com", "password": pw}))
	if in["assurance"] != "single" || in["emailVerified"] != true {
		t.Fatalf("sign-in: %v", in)
	}
	u, err := url.Parse(a.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	known := false
	for _, c := range a.client.Jar.Cookies(u) {
		known = known || c.Name == "__Host-known"
	}
	if !known {
		t.Fatal("no known-device cookie after a password sign-in")
	}
	st := a.must(a.do(http.MethodGet, "/auth/password/status", http.NoBody))
	if st["address"] != "Dana@example.com" || st["verified"] != true || st["password"] != true {
		t.Fatalf("status: %v", st)
	}
	// Step up and change the password.
	a.must(a.post("/auth/password/step-up", map[string]string{"password": pw}))
	a.must(a.post("/auth/password/change", map[string]any{"current": pw, "next": next, "endOtherSessions": true}))
	// Forgot and reset: 202 for any address, then the code resets and
	// signs this browser out.
	for _, addr := range []string{"dana@example.com", "nobody@example.com"} {
		if status, body := a.post("/auth/password/forgot", map[string]string{"email": addr}); status != http.StatusAccepted || string(body) != "{}" {
			t.Fatalf("forgot %s: %d %s", addr, status, body)
		}
	}
	a.must(a.post("/auth/password/reset", map[string]string{"code": a.mail.code(t, password.MessageReset), "password": pw}))
	if status, _ := a.do(http.MethodGet, "/auth/me", http.NoBody); status != http.StatusUnauthorized {
		t.Fatalf("/auth/me after a reset: %d", status)
	}
	a.must(a.post("/auth/password/sign-in", map[string]string{"email": "dana@example.com", "password": pw}))
	// An address change waits for confirmation.
	if status, _ := a.post("/auth/email/change", map[string]string{"email": "dana.new@example.com"}); status != http.StatusAccepted {
		t.Fatalf("email change: %d", status)
	}
	a.must(a.post("/auth/password/confirm", map[string]string{"code": a.mail.code(t, password.MessageConfirmChange)}))
	if st := a.must(a.do(http.MethodGet, "/auth/password/status", http.NoBody)); st["address"] != "dana.new@example.com" {
		t.Fatalf("status after the change: %v", st)
	}
}

func TestEmailLinksChangeNothingOnGet(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	svc := a.mux.Service()
	const pw = "correct horse battery staple"
	// One message of every kind that carries a link.
	a.post("/auth/password/sign-up", map[string]string{"email": "erin@example.com", "password": pw})
	signUpMsg := a.mail.last(t, password.MessageConfirmSignUp)
	a.must(a.post("/auth/password/confirm", map[string]string{"code": signUpMsg.Code.Reveal()}))
	a.must(a.post("/auth/password/sign-in", map[string]string{"email": "erin@example.com", "password": pw}))
	a.post("/auth/email/change", map[string]string{"email": "erin.new@example.com"})
	a.post("/auth/password/forgot", map[string]string{"email": "erin@example.com"})
	msgs := []password.Message{a.mail.last(t, password.MessageConfirmChange), a.mail.last(t, password.MessageReset)}

	count := func() int {
		evs, err := svc.Events(t.Context(), auth.EventFilter{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return len(evs)
	}
	scanner := &http.Client{Transport: a.server.Client().Transport} // no cookies, as a mail scanner
	for _, m := range msgs {
		link, err := url.Parse(m.Link.Reveal())
		if err != nil || link.Fragment != "code="+m.Token.Reveal() {
			t.Fatalf("%s: link %q doesn't carry the code in its fragment", m.Kind, m.Link.Reveal())
		}
		before := count()
		for _, c := range []*http.Client{scanner, a.client} {
			for range 3 {
				req, rerr := http.NewRequestWithContext(t.Context(), http.MethodGet, a.server.URL+link.Path+"#"+link.Fragment, http.NoBody)
				if rerr != nil {
					t.Fatal(rerr)
				}
				res, rerr := c.Do(req)
				if rerr != nil {
					t.Fatal(rerr)
				}
				body, rerr := io.ReadAll(res.Body)
				res.Body.Close()
				if rerr != nil {
					t.Fatal(rerr)
				}
				h := res.Header
				if res.StatusCode != http.StatusOK || !strings.HasPrefix(h.Get("Content-Type"), "text/html") ||
					!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("Cache-Control") != "no-store" {
					t.Fatalf("%s: GET %s: %d %v", m.Kind, link.Path, res.StatusCode, h)
				}
				if !bytes.Contains(body, []byte(`<button type="submit">`)) || bytes.Contains(body, []byte(m.Token.Reveal())) {
					t.Fatalf("%s: the page has no button, or holds the code: %s", m.Kind, body)
				}
			}
		}
		if after := count(); after != before {
			t.Fatalf("%s: opening the link recorded %d events", m.Kind, after-before)
		}
	}
	// The script loads under the page's policy, and every link still
	// works after it was opened.
	if status, js := a.do(http.MethodGet, "/auth/password/link.js", http.NoBody); status != http.StatusOK || !bytes.Contains(js, []byte("addEventListener('submit'")) {
		t.Fatalf("link.js: %d", status)
	}
	const next = "another long passphrase here"
	a.must(a.post("/auth/password/reset", map[string]string{"code": msgs[1].Token.Reveal(), "password": next}))
	a.must(a.post("/auth/password/sign-in", map[string]string{"email": "erin@example.com", "password": next}))
	if conf := a.must(a.post("/auth/password/confirm", map[string]string{"code": msgs[0].Token.Reveal()})); conf["kind"] != password.KindChangeEmail {
		t.Fatalf("the address change after its link was opened: %v", conf)
	}
}

func TestTypedCodesThroughTheRoutes(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	const pw = "correct horse battery staple"
	a.post("/auth/password/sign-up", map[string]string{"email": "fay@example.com", "password": pw})
	code := a.mail.last(t, password.MessageConfirmSignUp).Code.Reveal()
	// Another browser can't use the typed code.
	other := &app{t: t, server: a.server, client: &http.Client{Transport: a.server.Client().Transport}}
	if status, body := other.post("/auth/password/confirm", map[string]string{"code": code}); status != http.StatusUnauthorized || !bytes.Contains(body, []byte("code_invalid")) {
		t.Fatalf("a typed code from another browser: %d %s", status, body)
	}
	if conf := a.must(a.post("/auth/password/confirm", map[string]string{"code": strings.ToLower(code)})); conf["created"] != true {
		t.Fatalf("confirm with the typed code: %v", conf)
	}
	// Forgot from a browser that signed in to the account binds the
	// reset's typed code to it.
	a.must(a.post("/auth/password/sign-in", map[string]string{"email": "fay@example.com", "password": pw}))
	a.post("/auth/password/forgot", map[string]string{"email": "fay@example.com"})
	reset := a.mail.last(t, password.MessageReset).Code.Reveal()
	if status, _ := other.post("/auth/password/reset", map[string]string{"code": reset, "password": "a new long passphrase"}); status != http.StatusUnauthorized {
		t.Fatalf("a typed reset code from another browser: %d", status)
	}
	a.must(a.post("/auth/password/reset", map[string]string{"code": reset, "password": "a new long passphrase"}))
	// A browser that never signed in to the account gets the link only.
	other.post("/auth/password/forgot", map[string]string{"email": "fay@example.com"})
	if m := a.mail.last(t, password.MessageReset); !m.Code.IsZero() {
		t.Fatal("a reset from an untrusted browser carries a typed code")
	}
}

func TestStrictPresetThroughTheRoutes(t *testing.T) {
	t.Parallel()
	p := preset.MustGet(preset.Strict)
	a := newAppWith(t, &p)
	const pw = "correct horse battery staple"
	a.post("/auth/password/sign-up", map[string]string{"email": "gil@example.com", "password": pw})
	a.must(a.post("/auth/password/confirm", map[string]string{"code": a.mail.last(t, password.MessageConfirmSignUp).Code.Reveal()}))
	a.must(a.post("/auth/password/sign-in", map[string]string{"email": "gil@example.com", "password": pw}))
	offer := func() map[string]any {
		t.Helper()
		got := a.must(a.do(http.MethodGet, "/auth/setup?lastOffered="+url.QueryEscape(a.clock.Now().Format(time.RFC3339)), http.NoBody))
		o, ok := got["offer"].(map[string]any)
		if !ok || got["preset"] != "strict@1" {
			t.Fatalf("setup: %v", got)
		}
		return o
	}
	if o := offer(); o["kind"] != "recovery_codes" || o["required"] != true {
		t.Fatalf("first offer: %v, want required recovery codes", o)
	}
	gen := a.must(a.post("/auth/recovery/generate", nil))
	codes, ok := gen["codes"].([]any)
	if !ok || len(codes) == 0 {
		t.Fatalf("generate: %v", gen)
	}
	code, ok := codes[0].(string)
	if !ok {
		t.Fatalf("code: %v", codes[0])
	}
	if status, _ := a.post("/auth/recovery/confirm", map[string]string{"code": "0000-0000-0000-0000-0000-0000"}); status != http.StatusUnauthorized {
		t.Fatalf("confirm with a wrong code: %d", status)
	}
	a.must(a.post("/auth/recovery/confirm", map[string]string{"code": code}))
	if o := offer(); o["kind"] != "second_factor" || o["required"] != true {
		t.Fatalf("offer after the codes: %v, want a required second factor", o)
	}
	enrolled := a.must(a.post("/auth/totp/enroll", nil))
	uri, ok := enrolled["uri"].(string)
	if !ok {
		t.Fatalf("enroll: %v", enrolled)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if st := a.must(a.post("/auth/totp/confirm", map[string]string{"code": a.code(secret)})); st["assurance"] != "multi" {
		t.Fatalf("after TOTP: %v", st)
	}
	if o := offer(); o["kind"] != "" {
		t.Fatalf("offer after setup: %v, want none", o)
	}
	// The session now meets the preset's full-session need.
	who, err := a.mux.Service().Authenticate(t.Context(), sessionCookie(t, a))
	if err != nil {
		t.Fatal(err)
	}
	if err = a.mux.Service().Require(t.Context(), who, p.Need("app.dashboard")); err != nil {
		t.Fatalf("a full session after setup: %v", err)
	}
}

// sessionCookie returns the raw session token from the app's cookie jar.
func sessionCookie(t *testing.T, a *app) string {
	t.Helper()
	u, err := url.Parse(a.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range a.client.Jar.Cookies(u) {
		if strings.HasPrefix(c.Value, "tss_") {
			return c.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

func TestMountChecksThePreset(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}), auth.WithAuditKey(testAuditKey()))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := passkey.New(svc, memstore.New(), passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}})
	if err != nil {
		t.Fatal(err)
	}
	pw, err := password.New(svc, memstore.New(), password.Config{Mailer: &outbox{}})
	if err != nil {
		t.Fatal(err)
	}
	codes, err := recovery.New(svc, memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	mount := func(cfg authroutes.Config) (panicked any) {
		defer func() { panicked = recover() }()
		authroutes.Mount(authhttp.NewMux(svc, authhttp.WithClientIP()), cfg)
		return nil
	}
	only, strict, standard := preset.MustGet(preset.PasskeyOnly), preset.MustGet(preset.Strict), preset.MustGet(preset.Standard)
	for name, cfg := range map[string]authroutes.Config{
		"passkey-only with passwords": {Passkeys: pk, Passwords: pw, Recovery: codes, Preset: &only},
		"strict without recovery":     {Passkeys: pk, Passwords: pw, Preset: &strict},
		"standard without passwords":  {Passkeys: pk, PasskeyOnly: true, Preset: &standard},
	} {
		if mount(cfg) == nil {
			t.Errorf("%s: Mount didn't panic", name)
		}
	}
	for name, cfg := range map[string]authroutes.Config{
		"passkey-only": {Passkeys: pk, PasskeyOnly: true, Recovery: codes, Preset: &only},
		"strict":       {Passkeys: pk, Passwords: pw, Recovery: codes, Preset: &strict},
		"standard":     {Passkeys: pk, Passwords: pw, Preset: &standard},
	} {
		if p := mount(cfg); p != nil {
			t.Errorf("%s: Mount panicked: %v", name, p)
		}
	}
}

// testAuditKey returns a random audit key for a test service. auth.New
// refuses a key whose bytes all have the same value, such as
// make([]byte, auth.MinAuditKeySize).
func testAuditKey() []byte {
	key := make([]byte, auth.MinAuditKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error.
	return key
}
