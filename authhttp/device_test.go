package authhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

func TestDeviceLabel(t *testing.T) {
	t.Parallel()
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36":                       "Chrome on macOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1": "Safari on iPhone",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0":                   "Edge on Windows",
		"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0":                                                                  "Firefox on Linux",
		"git/2.47.0": "git",
		"":           "Unknown device",
	} {
		if got := authhttp.DeviceLabel(ua); got != want {
			t.Errorf("DeviceLabel(%q) = %q, want %q", ua, got, want)
		}
	}
}

func TestRotationReplacesOldBrowserTokens(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	svc, err := auth.New(memstore.New(), auth.WithClock(func() time.Time { return clock() }))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.Middleware(svc, authhttp.WithRotation(15*time.Minute))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func() *http.Cookie {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tensile.example/", http.NoBody)
		r.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: tok.Reveal()})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return cookieFrom(t, w, authhttp.CookieName)
	}
	if c := call(); c != nil {
		t.Fatal("a fresh token rotated")
	}
	now = now.Add(16 * time.Minute)
	c := call()
	if c == nil || c.Value == tok.Reveal() {
		t.Fatal("a 16-minute-old token didn't rotate")
	}
	if _, err := svc.Authenticate(t.Context(), c.Value); err != nil {
		t.Fatalf("the rotated token: %v", err)
	}
}
