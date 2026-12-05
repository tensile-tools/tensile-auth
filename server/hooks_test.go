package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// fakeApp answers hooks and receives webhooks. answer decides each
// hook's answer.
type fakeApp struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	got    []http.Header
	bodies [][]byte
	answer func(w http.ResponseWriter, r *http.Request, body []byte)
}

func newFakeApp(t *testing.T) *fakeApp {
	t.Helper()
	f := &fakeApp{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		f.got = append(f.got, r.Header.Clone())
		f.bodies = append(f.bodies, body)
		answer := f.answer
		f.mu.Unlock()
		answer(w, r, body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeApp) set(answer func(w http.ResponseWriter, r *http.Request, body []byte)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

func (f *fakeApp) calls() (headers []http.Header, bodies [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]http.Header(nil), f.got...), append([][]byte(nil), f.bodies...)
}

// signed answers body signed for the request, as the SDK would.
func signed(t *testing.T, secrets [][]byte, body string, mutate func(http.Header)) func(http.ResponseWriter, *http.Request, []byte) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request, _ []byte) {
		h := http.Header{}
		if err := signWebhookAs(h, r.Header.Get("Webhook-Id"), []byte(body), secrets, time.Now()); err != nil {
			t.Error(err)
		}
		if mutate != nil {
			mutate(h)
		}
		for k, v := range h {
			w.Header()[k] = v
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}
}

func signUpBegin(t *testing.T, s *v1Server, name string) (status int, body []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/passkey/sign-up/begin", strings.NewReader(`{"name":"`+name+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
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

func TestTheSignUpHookFailsClosed(t *testing.T) {
	t.Parallel()
	app := newFakeApp(t)
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_HOOKS__URL="+app.srv.URL)
	secrets := s.a.deps.keys.webhookSecrets(time.Now())
	other := [][]byte{[]byte("not the server's secret, 32 bytes")}
	if _, _, err := s.a.svc.StartSession(t.Context(), "usr_taken", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	refusals := map[string]func(http.ResponseWriter, *http.Request, []byte){
		"a 500": func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			w.WriteHeader(http.StatusInternalServerError)
		},
		"an unsigned answer": func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			if _, err := io.WriteString(w, `{"allow":true}`); err != nil {
				t.Error(err)
			}
		},
		"a signature with another secret": signed(t, other, `{"allow":true}`, nil),
		"another message's signature": signed(t, secrets, `{"allow":true}`, func(h http.Header) {
			h.Set("Webhook-Id", "msg_other")
		}),
		"an old timestamp": func(w http.ResponseWriter, r *http.Request, _ []byte) {
			h := w.Header()
			if err := signWebhookAs(h, r.Header.Get("Webhook-Id"), []byte(`{"allow":true}`), secrets, time.Now().Add(-6*time.Minute)); err != nil {
				t.Error(err)
			}
			if _, err := io.WriteString(w, `{"allow":true}`); err != nil {
				t.Error(err)
			}
		},
		"an answer without allow": signed(t, secrets, `{}`, nil),
		"a user ID with a space":  signed(t, secrets, `{"allow":true,"user_id":"a b"}`, nil),
		"a user that exists":      signed(t, secrets, `{"allow":true,"user_id":"usr_taken"}`, nil),
		"a timeout": func(_ http.ResponseWriter, r *http.Request, _ []byte) {
			select {
			case <-r.Context().Done():
			case <-time.After(hookTimeout + time.Second):
			}
		},
	}
	for name, answer := range refusals {
		app.set(answer)
		if status, body := signUpBegin(t, s, "ada"); status != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	app.set(signed(t, secrets, `{"allow":false}`, nil))
	if status, body := signUpBegin(t, s, "ada"); status != http.StatusForbidden || problemCode(t, body) != string(auth.CodeSignupRejected) {
		t.Errorf("a refusal: %d %s", status, body)
	}
	app.set(signed(t, secrets, `{"allow":true,"user_id":"app-42"}`, nil))
	status, body := signUpBegin(t, s, "ada")
	if status != http.StatusOK {
		t.Fatalf("an allowed sign-up: %d %s", status, body)
	}
	// The hook heard the sign-up, signed, and named only what it needs.
	headers, bodies := app.calls()
	last := len(bodies) - 1
	var in map[string]any
	if err := json.Unmarshal(bodies[last], &in); err != nil || in["type"] != "sign_up" || in["method"] != "passkey" || in["name"] != "ada" {
		t.Errorf("hook body: %s", bodies[last])
	}
	if err := verifyWebhook(headers[last], headers[last].Get("Webhook-Id"), bodies[last], secrets, time.Now()); err != nil {
		t.Errorf("the hook's request isn't signed: %v", err)
	}
}

func TestTheScopesHookFailsClosed(t *testing.T) {
	t.Parallel()
	app := newFakeApp(t)
	s := newV1ServerEnv(t, nil, "TENSILE_AUTH_HOOKS__URL="+app.srv.URL, "TENSILE_AUTH_SESSIONS__DEFAULT_SCOPES=repo:admin")
	secrets := s.a.deps.keys.webhookSecrets(time.Now())
	hk := &hooks{url: app.srv.URL, out: s.a.deps.outbound(), svc: s.a.svc, factors: s.a.deps.factors, log: s.a.log}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, appOrigin+"/auth/passkey/sign-in/finish", http.NoBody)
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request, []byte){
		"a 500": func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusInternalServerError) },
		"unsigned": func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			if _, err := io.WriteString(w, `{"scopes":["repo:admin"]}`); err != nil {
				t.Error(err)
			}
		},
		"white space":    signed(t, secrets, `{"scopes":["repo admin"]}`, nil),
		"a wrong secret": signed(t, [][]byte{[]byte("x")}, `{"scopes":["repo:admin"]}`, nil),
	} {
		app.set(answer)
		if got := hk.scopes(req, "usr_ada"); len(got) != 0 {
			t.Errorf("%s: scopes %v, want none rather than the defaults", name, got)
		}
	}
	app.set(signed(t, secrets, `{"scopes":["repo:read"]}`, nil))
	if got := hk.scopes(req, "usr_ada"); len(got) != 1 || got[0] != "repo:read" {
		t.Errorf("scopes %v", got)
	}
}
