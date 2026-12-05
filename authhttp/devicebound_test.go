package authhttp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

// dbscBrowser is a browser with a hardware key, as DBSC sees it.
type dbscBrowser struct {
	t   *testing.T
	key *ecdsa.PrivateKey
}

func (b *dbscBrowser) jwk() map[string]string {
	pub, err := b.key.PublicKey.ECDH()
	if err != nil {
		b.t.Fatal(err)
	}
	raw := pub.Bytes() // 0x04 || X || Y
	return map[string]string{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(raw[33:]),
	}
}

// proof signs a dbsc+jwt over challenge, with the public key when it is a
// registration.
func (b *dbscBrowser) proof(challenge string, register bool) string {
	b.t.Helper()
	hdr := map[string]any{"typ": "dbsc+jwt", "alg": "ES256"}
	if register {
		hdr["jwk"] = b.jwk()
	}
	enc := func(v any) string {
		j, err := json.Marshal(v)
		if err != nil {
			b.t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(j)
	}
	signing := enc(hdr) + "." + enc(map[string]any{"jti": challenge})
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, b.key, digest[:])
	if err != nil {
		b.t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

var challengeParam = regexp.MustCompile(`challenge="([^"]+)"`)

type dbscClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *dbscClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *dbscClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestDeviceBoundSessionsRenewOnlyWithTheKey(t *testing.T) {
	t.Parallel()
	clock := &dbscClock{now: time.Now().UTC()}
	svc, err := auth.New(memstore.New(), auth.WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	opts := []authhttp.Option{authhttp.WithDeviceBound("/auth/dbsc", 10*time.Minute)}
	mux := http.NewServeMux()
	mux.Handle("/auth/dbsc/", http.StripPrefix("/auth/dbsc", authhttp.DeviceBound(svc)))
	mux.HandleFunc("POST /sign-in", func(w http.ResponseWriter, r *http.Request) {
		proof := auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: clock.Now(), UserVerified: true}
		if _, serr := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{}); serr != nil {
			authhttp.Error(w, r, serr)
		}
	})
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.FromContext(r.Context()); !ok {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	h := authhttp.Middleware(svc, opts...)(mux)
	do := func(method, path, cookie string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, "https://tensile.example"+path, http.NoBody)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: cookie})
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	browser := &dbscBrowser{t: t}
	if browser.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}

	// Sign-in offers a binding with a challenge.
	w := do(http.MethodPost, "/sign-in", "", nil)
	reg := w.Header().Get(authhttp.DeviceRegistrationHeader)
	m := challengeParam.FindStringSubmatch(reg)
	if m == nil {
		t.Fatalf("no registration header: %q", reg)
	}
	cookie := cookieFrom(t, w, authhttp.CookieName).Value

	// One registration challenge per session, so racing registrations
	// can't both win.
	signedIn, err := svc.Authenticate(t.Context(), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, rerr := svc.RegistrationChallenge(t.Context(), signedIn); !errors.Is(rerr, auth.ErrDeviceProof) {
		t.Fatalf("a second registration challenge for one session: err = %v", rerr)
	}

	// A proof from another key over the same challenge fails, and spends
	// nothing: the right proof still works.
	other := &dbscBrowser{t: t}
	if other.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	forged := other.proof(m[1], true)
	forged = forged[:len(forged)-4] + "AAAA" // break the signature
	if w = do(http.MethodPost, "/auth/dbsc/start", cookie, map[string]string{authhttp.DeviceResponseHeader: forged}); w.Code != http.StatusUnauthorized {
		t.Fatalf("start with a broken signature: %d", w.Code)
	}
	w = do(http.MethodPost, "/auth/dbsc/start", cookie, map[string]string{authhttp.DeviceResponseHeader: browser.proof(m[1], true)})
	var inst struct {
		ID         string `json:"session_identifier"`
		RefreshURL string `json:"refresh_url"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &inst) != nil || inst.ID == "" || inst.RefreshURL != "/auth/dbsc/refresh" {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	bound := cookieFrom(t, w, authhttp.CookieName)
	if bound == nil || bound.Value == cookie || bound.MaxAge > 600 {
		t.Fatalf("start didn't set a new short-lived cookie: %+v", bound)
	}
	if w = do(http.MethodPost, "/auth/dbsc/start", bound.Value, map[string]string{authhttp.DeviceResponseHeader: browser.proof(m[1], true)}); w.Code != http.StatusUnauthorized {
		t.Fatalf("a challenge used twice: %d", w.Code)
	}

	// Within its lifetime the cookie works; after it, a copy of it doesn't.
	if w = do(http.MethodGet, "/me", bound.Value, nil); w.Code != http.StatusOK {
		t.Fatalf("fresh bound cookie: %d", w.Code)
	}
	clock.Advance(12 * time.Minute)
	if w = do(http.MethodGet, "/me", bound.Value, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("a bound cookie past its lifetime, as a thief would use it: %d", w.Code)
	}
	if w = do(http.MethodGet, "/me", "", map[string]string{"Authorization": "Bearer " + bound.Value}); w.Code != http.StatusUnauthorized {
		t.Fatalf("the same stolen token as a Bearer header: %d", w.Code)
	}

	// A refresh challenge exists only for a current binding, never for a
	// session ID, so a thief can't use it to bind the session to their key.
	sess, aerr := svc.Authenticate(t.Context(), bound.Value)
	if aerr != nil {
		t.Fatal(aerr)
	}
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: `"` + string(sess.Session) + `"`})
	if w.Code != http.StatusUnauthorized || w.Header().Get(authhttp.DeviceChallengeHeader) != "" {
		t.Fatalf("a refresh challenge for a session ID: %d %q", w.Code, w.Header().Get(authhttp.DeviceChallengeHeader))
	}
	if _, rerr := svc.RegistrationChallenge(t.Context(), sess); !errors.Is(rerr, auth.ErrDeviceProof) {
		t.Fatalf("a registration challenge for a bound session: err = %v", rerr)
	}

	// The browser renews it: a challenge, then a proof with its key.
	id := `"` + inst.ID + `"`
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: id})
	ch := regexp.MustCompile(`^"([^"]+)";id="`).FindStringSubmatch(w.Header().Get(authhttp.DeviceChallengeHeader))
	if w.Code != http.StatusForbidden || ch == nil {
		t.Fatalf("refresh without a proof: %d %q", w.Code, w.Header().Get(authhttp.DeviceChallengeHeader))
	}
	if w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{
		authhttp.DeviceSessionIDHeader: id, authhttp.DeviceResponseHeader: other.proof(ch[1], false),
	}); w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh signed by another key: %d", w.Code)
	}
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: id})
	ch = regexp.MustCompile(`^"([^"]+)";id="`).FindStringSubmatch(w.Header().Get(authhttp.DeviceChallengeHeader))
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{
		authhttp.DeviceSessionIDHeader: id, authhttp.DeviceResponseHeader: browser.proof(ch[1], false),
	})
	renewed := cookieFrom(t, w, authhttp.CookieName)
	if w.Code != http.StatusOK || renewed == nil {
		t.Fatalf("refresh with the key: %d %s", w.Code, w.Body)
	}
	if w = do(http.MethodGet, "/me", renewed.Value, nil); w.Code != http.StatusOK {
		t.Fatalf("renewed cookie: %d", w.Code)
	}

	// After sign-out, a refresh tells the browser to end the binding.
	p, err := svc.Authenticate(t.Context(), renewed.Value)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Revoke(t.Context(), p.Session); err != nil {
		t.Fatal(err)
	}
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: id})
	ch = regexp.MustCompile(`^"([^"]+)";id="`).FindStringSubmatch(w.Header().Get(authhttp.DeviceChallengeHeader))
	w = do(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{
		authhttp.DeviceSessionIDHeader: id, authhttp.DeviceResponseHeader: browser.proof(ch[1], false),
	})
	if w.Code != http.StatusOK || w.Body.String() != `{"continue":false,"session_identifier":`+id+"}\n" {
		t.Fatalf("refresh after revoke: %d %s", w.Code, w.Body)
	}
}

// dbscApp serves sign-in, /me, and the DBSC routes with opts.
func dbscApp(t *testing.T, svc *auth.Service, clock *dbscClock, opts ...authhttp.Option) func(method, path, cookie string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/auth/dbsc/", http.StripPrefix("/auth/dbsc", authhttp.DeviceBound(svc)))
	mux.HandleFunc("POST /sign-in", func(w http.ResponseWriter, r *http.Request) {
		proof := auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: clock.Now(), UserVerified: true}
		if _, serr := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{}); serr != nil {
			authhttp.Error(w, r, serr)
		}
	})
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.FromContext(r.Context()); !ok {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	h := authhttp.Middleware(svc, opts...)(mux)
	return func(method, path, cookie string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, "https://tensile.example"+path, http.NoBody)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: cookie})
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

// TestRetiringDeviceBoundSignsNoOneOut turns DBSC off with
// WithDeviceBoundRetired after a session was bound.
func TestRetiringDeviceBoundSignsNoOneOut(t *testing.T) {
	t.Parallel()
	clock := &dbscClock{now: time.Now().UTC()}
	svc, err := auth.New(memstore.New(), auth.WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	browser, other := &dbscBrowser{t: t}, &dbscBrowser{t: t}
	if browser.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if other.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}

	// Bind a session while DBSC is on.
	on := dbscApp(t, svc, clock, authhttp.WithDeviceBound("/auth/dbsc", 10*time.Minute))
	w := on(http.MethodPost, "/sign-in", "", nil)
	m := challengeParam.FindStringSubmatch(w.Header().Get(authhttp.DeviceRegistrationHeader))
	if m == nil {
		t.Fatal("no registration header while DBSC is on")
	}
	w = on(http.MethodPost, "/auth/dbsc/start", cookieFrom(t, w, authhttp.CookieName).Value,
		map[string]string{authhttp.DeviceResponseHeader: browser.proof(m[1], true)})
	var inst struct {
		ID string `json:"session_identifier"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &inst) != nil {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	bound := cookieFrom(t, w, authhttp.CookieName).Value
	id := `"` + inst.ID + `"`

	// Turn DBSC off. Sign-in offers no binding, and start binds nothing.
	off := dbscApp(t, svc, clock, authhttp.WithDeviceBoundRetired("/auth/dbsc", 10*time.Minute))
	w = off(http.MethodPost, "/sign-in", "", nil)
	if reg := w.Header().Get(authhttp.DeviceRegistrationHeader); reg != "" {
		t.Fatalf("a registration header in retired mode: %q", reg)
	}
	if w = off(http.MethodPost, "/auth/dbsc/start", cookieFrom(t, w, authhttp.CookieName).Value, nil); w.Body.String() != "{\"continue\":false}\n" {
		t.Fatalf("start in retired mode: %d %s", w.Code, w.Body)
	}

	// A copy of the bound cookie still expires after its lifetime.
	clock.Advance(12 * time.Minute)
	if w = off(http.MethodGet, "/me", bound, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("a stale bound cookie in retired mode: %d", w.Code)
	}

	refresh := func(b *dbscBrowser) *httptest.ResponseRecorder {
		res := off(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: id})
		ch := regexp.MustCompile(`^"([^"]+)";id="`).FindStringSubmatch(res.Header().Get(authhttp.DeviceChallengeHeader))
		if res.Code != http.StatusForbidden || ch == nil {
			t.Fatalf("refresh challenge in retired mode: %d", res.Code)
		}
		return off(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{
			authhttp.DeviceSessionIDHeader: id, authhttp.DeviceResponseHeader: b.proof(ch[1], false),
		})
	}

	// Without the key, nothing changes and no cookie is issued.
	if w = refresh(other); w.Code != http.StatusUnauthorized || cookieFrom(t, w, authhttp.CookieName) != nil {
		t.Fatalf("retired refresh signed by another key: %d", w.Code)
	}

	// With the key: a plain cookie for the session's lifetime, and the end
	// of the device-bound session.
	w = refresh(browser)
	plain := cookieFrom(t, w, authhttp.CookieName)
	if w.Code != http.StatusOK || w.Body.String() != `{"continue":false,"session_identifier":`+id+"}\n" {
		t.Fatalf("retired refresh: %d %s", w.Code, w.Body)
	}
	if plain == nil || plain.MaxAge < 3600 {
		t.Fatalf("retired refresh didn't set a long-lived cookie: %+v", plain)
	}
	clock.Advance(time.Hour)
	if w = off(http.MethodGet, "/me", plain.Value, nil); w.Code != http.StatusOK {
		t.Fatalf("the plain cookie an hour later: %d", w.Code)
	}

	// The binding is gone, and the session can't be bound again.
	if w = off(http.MethodPost, "/auth/dbsc/refresh", "", map[string]string{authhttp.DeviceSessionIDHeader: id}); w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh after unbinding: %d", w.Code)
	}
	p, err := svc.Authenticate(t.Context(), plain.Value)
	if err != nil {
		t.Fatal(err)
	}
	if bound, berr := svc.DeviceBound(t.Context(), p.Session); bound || berr != nil {
		t.Fatalf("DeviceBound after unbinding: %v, %v", bound, berr)
	}
	if _, rerr := svc.RegistrationChallenge(t.Context(), p); !errors.Is(rerr, auth.ErrDeviceProof) {
		t.Fatalf("a registration challenge after unbinding: err = %v", rerr)
	}
}

func TestDeviceBoundIsOffWithoutTheOption(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.Middleware(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof := auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: svc.Runtime().Now(), UserVerified: true}
		if _, err := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{}); err != nil {
			authhttp.Error(w, r, err)
		}
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tensile.example/sign-in", http.NoBody))
	if reg := w.Header().Get(authhttp.DeviceRegistrationHeader); reg != "" {
		t.Fatalf("a registration header without WithDeviceBound: %q", reg)
	}
}
