package safefetch_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tensile.tools/auth/internal/safefetch"
)

// TestIsPublic checks the address allowlist against every special
// range, IPv4 and IPv6, including addresses that embed IPv4 (invariant
// 160).
func TestIsPublic(t *testing.T) {
	t.Parallel()
	public := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001::200e",
		"::ffff:1.1.1.1", "64:ff9b::101:101", // NAT64 of 1.1.1.1
	}
	for _, s := range public {
		if !safefetch.IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("IsPublic(%s) = false, want true", s)
		}
	}
	refused := map[string]string{
		"0.1.2.3":            "this network",
		"0.0.0.0":            "unspecified",
		"10.0.0.1":           "private",
		"100.64.0.1":         "CGNAT",
		"127.0.0.1":          "loopback",
		"127.255.255.254":    "loopback",
		"169.254.169.254":    "link-local, cloud metadata",
		"172.16.0.1":         "private",
		"172.31.255.255":     "private",
		"192.0.0.8":          "IETF assignments",
		"192.0.2.1":          "documentation",
		"192.88.99.1":        "6to4 relay anycast",
		"192.168.1.1":        "private",
		"198.18.0.1":         "benchmarking",
		"198.51.100.7":       "documentation",
		"203.0.113.9":        "documentation",
		"224.0.0.1":          "multicast",
		"239.255.255.250":    "multicast",
		"240.0.0.1":          "reserved",
		"255.255.255.255":    "broadcast",
		"::":                 "unspecified",
		"::1":                "loopback",
		"::127.0.0.1":        "IPv4-compatible",
		"::8.8.8.8":          "IPv4-compatible",
		"::ffff:127.0.0.1":   "IPv4-mapped loopback",
		"::ffff:10.0.0.1":    "IPv4-mapped private",
		"::ffff:169.254.0.1": "IPv4-mapped link-local",
		"64:ff9b::7f00:1":    "NAT64 of loopback",
		"64:ff9b::a00:1":     "NAT64 of private",
		"64:ff9b:1::1":       "local NAT64",
		"100::1":             "discard",
		"2001::1":            "Teredo",
		"2001:0:a00:1::":     "Teredo",
		"2001:10::1":         "ORCHID",
		"2001:20::1":         "ORCHIDv2",
		"2001:1ff::1":        "IETF assignments",
		"2001:db8::1":        "documentation",
		"2002:7f00:1::1":     "6to4 of loopback",
		"2002:808:808::1":    "6to4 of a public address",
		"3fff::1":            "documentation",
		"fc00::1":            "unique local",
		"fd12:3456::1":       "unique local",
		"fe80::1":            "link-local",
		"fec0::1":            "site-local",
		"ff02::1":            "multicast",
		"4000::1":            "outside 2000::/3",
		"fe80::1%eth0":       "zoned",
	}
	for s, why := range refused {
		if safefetch.IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("IsPublic(%s) = true, want false (%s)", s, why)
		}
	}
}

func client(srv *httptest.Server, opts safefetch.Options) *safefetch.Client {
	c := safefetch.New(opts)
	c.SetTransportTLS(func(tr *http.Transport) {
		if st, ok := srv.Client().Transport.(*http.Transport); ok {
			tr.TLSClientConfig = st.TLSClientConfig.Clone()
		}
	})
	return c
}

func TestFetchRefusesLoopbackWithoutTheTestOption(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`)) //nolint:errcheck // a test server
	}))
	t.Cleanup(srv.Close)
	c := client(srv, safefetch.Options{})
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	for _, u := range []string{srv.URL + "/doc", "https://localhost" + port + "/doc", "https://127.0.0.1/doc", "http://example.com/doc"} {
		if _, err := c.GetJSON(t.Context(), u); !errors.Is(err, safefetch.ErrBlocked) {
			t.Errorf("GetJSON(%s): err = %v, want ErrBlocked", u, err)
		}
	}
	if _, err := client(srv, safefetch.Options{AllowLoopback: true}).GetJSON(t.Context(), srv.URL+"/doc"); err != nil {
		t.Fatalf("with AllowLoopback: %v", err)
	}
}

func TestFetchBounds(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		case "/slow":
			time.Sleep(2 * time.Second)
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{}`)) //nolint:errcheck // a test server
			return
		case "/gone":
			http.Error(w, "gone", http.StatusNotFound)
			return
		case "/down":
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.URL.Path == "/big" {
			w.Header().Set("Transfer-Encoding", "chunked")
			_, _ = w.Write([]byte(`{"x":"` + strings.Repeat("a", 6<<10) + `"}`)) //nolint:errcheck // a test server
			return
		}
		_, _ = w.Write([]byte(`{}`)) //nolint:errcheck // a test server
	}))
	t.Cleanup(srv.Close)
	c := client(srv, safefetch.Options{AllowLoopback: true, Timeout: 500 * time.Millisecond})
	for path, want := range map[string]error{
		"/redirect": safefetch.ErrTerminal,
		"/html":     safefetch.ErrTerminal,
		"/gone":     safefetch.ErrTerminal,
		"/big":      safefetch.ErrTerminal,
		"/down":     safefetch.ErrTransient,
		"/slow":     safefetch.ErrTransient,
	} {
		if _, err := c.GetJSON(t.Context(), srv.URL+path); !errors.Is(err, want) {
			t.Errorf("GetJSON(%s): err = %v, want %v", path, err, want)
		}
	}
	if resp, err := c.GetJSON(t.Context(), srv.URL+"/ok"); err != nil || string(resp.Body) != "{}" {
		t.Fatalf("GetJSON(/ok) = %q, %v", resp.Body, err)
	}
}

// TestFetchAllowsHTTPOnlyToLoopback checks that http works only with
// AllowLoopback and only to a loopback host, for a local issuer.
func TestFetchAllowsHTTPOnlyToLoopback(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`)) //nolint:errcheck // a test server
	}))
	t.Cleanup(srv.Close)
	if _, err := safefetch.New(safefetch.Options{}).GetJSON(t.Context(), srv.URL); !errors.Is(err, safefetch.ErrBlocked) {
		t.Errorf("http to loopback without the option: err = %v, want ErrBlocked", err)
	}
	loop := safefetch.New(safefetch.Options{AllowLoopback: true})
	if _, err := loop.GetJSON(t.Context(), srv.URL); err != nil {
		t.Errorf("http to loopback with the option: %v", err)
	}
	for _, u := range []string{"http://example.com/doc", "http://93.184.216.34/doc", "ftp://127.0.0.1/doc"} {
		if _, err := loop.GetJSON(t.Context(), u); !errors.Is(err, safefetch.ErrBlocked) {
			t.Errorf("GetJSON(%s) with the option: err = %v, want ErrBlocked", u, err)
		}
	}
}
