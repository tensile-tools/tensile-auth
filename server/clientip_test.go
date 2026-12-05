package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// signInAs sends a password sign-in with a wrong password as the SDK's
// proxy forwards it: with key in Tensile-App-Key and each of ips in
// Tensile-Client-IP, when set. The httptest server sees 127.0.0.1.
func (s *v1Server) signInAs(t *testing.T, key, email string, ips ...string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "password": "not the password at all"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/password/sign-in", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", appOrigin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if key != "" {
		req.Header.Set(AppKeyHeader, key)
	}
	for _, ip := range ips {
		req.Header.Add(ClientIPHeader, ip) //nolint:canonicalheader // the documented spelling; Add canonicalizes it
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

// lastClient returns the client of the newest audit event.
func (s *v1Server) lastClient(t *testing.T) string {
	t.Helper()
	evs, err := s.a.deps.store.ListEvents(t.Context(), auth.EventFilter{Descending: true, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		t.Fatal("no audit events")
	}
	return evs[0].Client
}

// revokedKey returns an app key that was live and is revoked.
func (s *v1Server) revokedKey(t *testing.T) string {
	t.Helper()
	k, raw, err := s.a.deps.db.createAppKey(t.Context(), "revoked", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.a.deps.db.revokeAppKey(t.Context(), k.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	return raw
}

// exhaust sends sign-ins against distinct emails until the per-client
// limit throttles them, and fails if it never does.
func (s *v1Server) exhaust(t *testing.T, key, ip string) {
	t.Helper()
	for i := range 50 {
		if s.signInAs(t, key, "user"+strconv.Itoa(i)+"@example.com", ip) == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatalf("sign-ins from %s were never throttled", ip)
}

func TestTrustedClientIPKeysTheRateLimits(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	s.exhaust(t, s.key, "203.0.113.1")
	if got := s.signInAs(t, s.key, "other@example.com", "203.0.113.2"); got == http.StatusTooManyRequests {
		t.Error("a second person behind the same app was throttled with the first")
	}
	if got := s.signInAs(t, s.key, "first@example.com", "203.0.113.1"); got != http.StatusTooManyRequests {
		t.Errorf("the first person again: %d, want 429", got)
	}
	// An IPv6 address is keyed by its /64.
	s.exhaust(t, s.key, "2001:db8::1")
	if got := s.signInAs(t, s.key, "six@example.com", "2001:db8::2"); got != http.StatusTooManyRequests {
		t.Errorf("another address in the same /64: %d, want 429", got)
	}
	if got := s.signInAs(t, s.key, "six@example.com", "2001:db8:0:1::1"); got == http.StatusTooManyRequests {
		t.Error("an address in another /64 was throttled")
	}
}

func TestClientIPWithoutALiveAppKeyIsIgnored(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"no app key", "a revoked app key", "a malformed key"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newV1Server(t)
			k := map[string]string{"no app key": "", "a malformed key": "tsx_nope"}[name]
			if name == "a revoked app key" {
				k = s.revokedKey(t)
			}
			// Forging a fresh address per request doesn't escape the
			// limit: every request counts against the connection.
			for i := range 50 {
				ip := "198.51.100." + strconv.Itoa(i+1)
				if s.signInAs(t, k, "user"+strconv.Itoa(i)+"@example.com", ip) == http.StatusTooManyRequests {
					if got := s.lastClient(t); got != "127.0.0.1" {
						t.Errorf("audit client %q, want 127.0.0.1", got)
					}
					return
				}
			}
			t.Fatal("a forged Tensile-Client-IP escaped the per-client limit")
		})
	}
}

func TestClientIPInTheAuditLog(t *testing.T) {
	t.Parallel()
	const live, revoked = "live", "revoked"
	cases := []struct {
		name string
		key  string
		ips  []string
		want string
	}{
		{"a live key", live, []string{"203.0.113.7"}, "203.0.113.7"},
		{"a live key and IPv6", live, []string{"2001:db8:1:2:3:4:5:6"}, "2001:db8:1:2::/64"},
		{"a live key and IPv4-mapped IPv6", live, []string{"::ffff:203.0.113.8"}, "203.0.113.8"},
		{"no key", "", []string{"203.0.113.7"}, "127.0.0.1"},
		{"a revoked key", revoked, []string{"203.0.113.7"}, "127.0.0.1"},
		{"a live key and no header", live, nil, "127.0.0.1"},
		{"a list", live, []string{"203.0.113.7, 203.0.113.9"}, "127.0.0.1"},
		{"two headers", live, []string{"203.0.113.7", "203.0.113.9"}, "127.0.0.1"},
		{"not an address", live, []string{"not-an-ip"}, "127.0.0.1"},
		{"a prefix", live, []string{"203.0.113.0/24"}, "127.0.0.1"},
		{"an address and port", live, []string{"203.0.113.7:443"}, "127.0.0.1"},
		{"a zone", live, []string{"fe80::1%eth0"}, "127.0.0.1"},
		{"empty", live, []string{""}, "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newV1Server(t)
			key := map[string]string{"": "", live: s.key, revoked: s.revokedKey(t)}[tc.key]
			if got := s.signInAs(t, key, "audit@example.com", tc.ips...); got != http.StatusUnauthorized {
				t.Fatalf("sign-in %d, want 401", got)
			}
			if got := s.lastClient(t); got != tc.want {
				t.Errorf("audit client %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCheckKeysTheClientByRequestClientIP(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	cases := []struct {
		name, ip, want string
	}{
		{"IPv4", "203.0.113.9", "203.0.113.9"},
		{"IPv6", "2001:db8::5", "2001:db8::/64"},
		{"none", "", "127.0.0.1"},
		{"not an address", "not-an-ip", "127.0.0.1"},
		{"a list", "203.0.113.9, 203.0.113.10", "127.0.0.1"},
		{"a zone", "fe80::1%eth0", "127.0.0.1"},
	}
	for _, tc := range cases {
		// A wrong cookie is a failed check, recorded with the client.
		s.check(t, map[string]any{
			"credential": map[string]string{"cookie": "tss_nope"},
			"request":    map[string]string{"url": appOrigin + "/", "client_ip": tc.ip},
		})
		if got := s.lastClient(t); got != tc.want {
			t.Errorf("%s: audit client %q, want %q", tc.name, got, tc.want)
		}
	}
}
