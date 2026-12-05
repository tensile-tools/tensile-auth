package pwned_test

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"tensile.tools/auth/password/pwned"
)

func digest(pw string) string {
	sum := sha1.Sum([]byte(pw))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// server answers range requests from body, and records what it was sent.
type server struct {
	mu      sync.Mutex
	paths   []string
	headers []http.Header
	status  int
	body    func(prefix string) string
}

func (s *server) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.Path+"?"+r.URL.RawQuery)
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		if s.status != 0 {
			w.WriteHeader(s.status)
			return
		}
		fmt.Fprint(w, s.body(strings.TrimPrefix(r.URL.Path, "/range/")))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newChecker(t *testing.T, srv *httptest.Server, minCount int) *pwned.Checker {
	t.Helper()
	c, err := pwned.New(pwned.Options{URL: srv.URL + "/range/", MinCount: minCount})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOnlyTheHashPrefixLeaves(t *testing.T) {
	t.Parallel()
	const pw = "correct horse battery staple"
	d := digest(pw)
	s := &server{body: func(string) string { return d[5:] + ":42\r\n" }}
	srv := s.start(t)
	breached, err := newChecker(t, srv, 0).Breached(t.Context(), pw)
	if err != nil || !breached {
		t.Fatalf("Breached = %v, %v; want true", breached, err)
	}
	if len(s.paths) != 1 || s.paths[0] != "/range/"+d[:5]+"?" {
		t.Fatalf("requests = %v, want one for the 5-character prefix only", s.paths)
	}
	h := s.headers[0]
	if h.Get("Add-Padding") != "true" || h.Get("User-Agent") != "password-range-check" {
		t.Fatalf("headers = %v", h)
	}
	for _, v := range h {
		for _, x := range v {
			if strings.Contains(x, d[5:]) || strings.Contains(x, pw) {
				t.Fatalf("a header holds the password or the rest of its hash: %v", h)
			}
		}
	}
	// NFC first: a decomposed password is checked as its composed form.
	composed := "crème brûlée"
	cd := digest(composed)
	s.body = func(string) string { return cd[5:] + ":1\n" }
	if breached, err := newChecker(t, srv, 0).Breached(t.Context(), "crème brûlée"); err != nil || !breached {
		t.Fatalf("Breached for a decomposed password = %v, %v", breached, err)
	}
}

func TestPaddingAndBoundsAreHandled(t *testing.T) {
	t.Parallel()
	const pw = "some password"
	d := digest(pw)
	cases := []struct {
		name     string
		body     string
		status   int
		minCount int
		want     bool
		wantErr  bool
	}{
		{name: "padding entry", body: d[5:] + ":0\n" + strings.Repeat("0", 35) + ":3\n", want: false},
		{name: "below MinCount", body: d[5:] + ":4\n", minCount: 5, want: false},
		{name: "at MinCount", body: d[5:] + ":5\n", minCount: 5, want: true},
		{name: "lowercase suffix", body: strings.ToLower(d[5:]) + ":2\n", want: true},
		{name: "absent", body: strings.Repeat("A", 35) + ":9\n", want: false},
		{name: "malformed line", body: "nonsense\n", wantErr: true},
		{name: "server error", status: http.StatusServiceUnavailable, wantErr: true},
		{name: "redirect", status: http.StatusFound, wantErr: true},
		{name: "too large", body: strings.Repeat(strings.Repeat("B", 35)+":1\n", 30_000), wantErr: true},
	}
	for _, c := range cases {
		s := &server{status: c.status, body: func(string) string { return c.body }}
		srv := s.start(t)
		got, err := newChecker(t, srv, c.minCount).Breached(t.Context(), pw)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: Breached = %v, %v; want %v (error %v)", c.name, got, err, c.want, c.wantErr)
		}
	}
	if _, err := pwned.New(pwned.Options{URL: "not a url"}); err == nil {
		t.Fatal("New accepted a relative URL")
	}
	if _, err := pwned.New(pwned.Options{MinCount: -1}); err == nil {
		t.Fatal("New accepted a negative MinCount")
	}
}
