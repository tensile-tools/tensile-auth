// Package safefetch fetches small documents from URLs that an attacker may
// choose, such as OAuth client ID metadata documents, without letting the
// request reach anything but the public internet.
//
// A Client refuses, at dial time, every address that isn't public, after
// DNS resolution, so a name that resolves to an internal address, or one
// that changes its answer between a check and the connection (DNS
// rebinding), can't reach an internal service. It uses no proxy from the
// environment, follows no redirects, and bounds the time and size of
// every fetch.
package safefetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Defaults for [Options].
const (
	DefaultTimeout  = 5 * time.Second
	DefaultMaxBytes = 5 << 10 // 5 KiB, as the CIMD draft recommends
)

// Errors a fetch can return. Every error matches exactly one of them.
var (
	// ErrBlocked means the URL or the address it resolved to isn't
	// allowed: not https on port 443, or not a public address.
	ErrBlocked = errors.New("safefetch: address not allowed")
	// ErrTerminal means the server answered, but not with a document: a
	// status other than 200, a redirect, a media type that isn't JSON,
	// or a body over the limit. Retrying soon won't help.
	ErrTerminal = errors.New("safefetch: no document")
	// ErrTransient means the fetch failed in a way that may pass: a
	// network error, a timeout, or a 5xx status.
	ErrTransient = errors.New("safefetch: fetch failed")
)

// Options configures a [Client].
type Options struct {
	// Timeout bounds a whole fetch, from dialing to the last byte. Zero
	// means DefaultTimeout.
	Timeout time.Duration
	// MaxBytes bounds the body. Zero means DefaultMaxBytes.
	MaxBytes int64
	// AllowLoopback lets fetches reach loopback addresses on any port,
	// and with http to a loopback host name. It exists for tests and
	// local development against a server on this machine: the CIMD
	// fetcher sets it only in tests, as the CIMD draft allows the
	// exception only in development, and mcpauth.JWT only for an issuer
	// on a loopback host. Every other address keeps the rules.
	AllowLoopback bool
}

// Client fetches JSON documents safely. It is safe for concurrent use.
type Client struct {
	http     *http.Client
	maxBytes int64
	loopback bool
}

// New returns a Client.
func New(opts Options) *Client {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	c := &Client{maxBytes: opts.MaxBytes, loopback: opts.AllowLoopback}
	dialer := &net.Dialer{Timeout: opts.Timeout, Control: c.control}
	transport := &http.Transport{
		Proxy:                  nil, // never a proxy from the environment
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    opts.Timeout,
		ResponseHeaderTimeout:  opts.Timeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           16,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true, // the limit applies to the bytes on the wire
	}
	c.http = &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// SetTransportTLS lets tests trust a test server's certificate.
func (c *Client) SetTransportTLS(configure func(*http.Transport)) {
	if t, ok := c.http.Transport.(*http.Transport); ok {
		configure(t)
	}
}

// control runs after DNS resolution, on the exact address the socket is
// about to connect to.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlocked, address)
	}
	ip := ap.Addr().Unmap()
	if c.loopback && ip.IsLoopback() {
		return nil
	}
	if ap.Port() != 443 || !IsPublic(ip) {
		return fmt.Errorf("%w: %s", ErrBlocked, address)
	}
	return nil
}

// schemeAllowed reports whether u's scheme may be fetched: https, or http
// to a loopback host name with AllowLoopback. The dialer still checks the
// address the name resolves to.
func (c *Client) schemeAllowed(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		ip, err := netip.ParseAddr(h)
		return c.loopback && (h == "localhost" || (err == nil && ip.Unmap().IsLoopback()))
	}
	return false
}

// Response is a fetched document.
type Response struct {
	Body   []byte
	Header http.Header
}

// GetJSON fetches rawURL, which must be https on port 443, with Accept:
// application/json, and returns the body of a 200 response whose media
// type is JSON.
func (c *Client) GetJSON(ctx context.Context, rawURL string) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil || !c.schemeAllowed(req.URL) || (req.URL.Port() != "" && req.URL.Port() != "443" && !c.loopback) {
		return Response{}, fmt.Errorf("%w: %q isn't an https URL on port 443", ErrBlocked, rawURL)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tensile-auth")
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return Response{}, fmt.Errorf("%w: %s", ErrBlocked, rawURL)
		}
		return Response{}, fmt.Errorf("%w: %w", ErrTransient, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 500:
		return Response{}, fmt.Errorf("%w: status %d", ErrTransient, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return Response{}, fmt.Errorf("%w: status %d", ErrTerminal, resp.StatusCode)
	case !isJSON(resp.Header.Get("Content-Type")):
		return Response{}, fmt.Errorf("%w: media type %q isn't JSON", ErrTerminal, resp.Header.Get("Content-Type"))
	case resp.ContentLength > c.maxBytes:
		return Response{}, fmt.Errorf("%w: %d bytes is over the limit of %d", ErrTerminal, resp.ContentLength, c.maxBytes)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	switch {
	case err != nil:
		return Response{}, fmt.Errorf("%w: reading: %w", ErrTransient, err)
	case int64(len(body)) > c.maxBytes:
		return Response{}, fmt.Errorf("%w: the body is over the limit of %d bytes", ErrTerminal, c.maxBytes)
	}
	return Response{Body: body, Header: resp.Header}, nil
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == "application/json" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

// ipv4Special lists the IPv4 special-purpose ranges of the IANA registry
// (RFC 6890 and its updates), none of which a fetch may reach.
var ipv4Special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "this network"
	netip.MustParsePrefix("10.0.0.0/8"),         // private
	netip.MustParsePrefix("100.64.0.0/10"),      // shared address space (CGNAT)
	netip.MustParsePrefix("127.0.0.0/8"),        // loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local
	netip.MustParsePrefix("172.16.0.0/12"),      // private
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // documentation
	netip.MustParsePrefix("192.88.99.0/24"),     // 6to4 relay anycast
	netip.MustParsePrefix("192.168.0.0/16"),     // private
	netip.MustParsePrefix("198.18.0.0/15"),      // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // documentation
	netip.MustParsePrefix("203.0.113.0/24"),     // documentation
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
}

// Ranges that shape the IPv6 allowlist.
var (
	// ipv6Global is the only IPv6 range a fetch may reach, global unicast.
	ipv6Global = netip.MustParsePrefix("2000::/3")
	// ipv6Special lists the special ranges inside it: IETF protocol
	// assignments (Teredo and ORCHID among them), documentation, and 6to4,
	// which embeds an IPv4 address.
	ipv6Special = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"), // documentation (RFC 9637)
	}
	// nat64 is the well-known NAT64 prefix, allowed only when the IPv4
	// address it embeds is public.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

// IsPublic reports whether a fetch may reach ip. It is an allowlist: an
// IPv4 address must be outside every special-purpose range of the IANA
// registry; an IPv6 address must be in 2000::/3 and outside its special
// ranges, or be a NAT64 address (64:ff9b::/96) that embeds a public IPv4
// address. IPv4-mapped IPv6 addresses are checked as IPv4. Everything
// else, such as loopback, link-local, site-local, unique local,
// multicast, and IPv4-compatible addresses, is refused.
func IsPublic(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return publicIPv4(ip)
	}
	if nat64.Contains(ip) {
		b := ip.As16()
		return publicIPv4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if !ipv6Global.Contains(ip) {
		return false
	}
	for _, p := range ipv6Special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func publicIPv4(ip netip.Addr) bool {
	for _, p := range ipv4Special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
