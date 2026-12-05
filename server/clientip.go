package server

import (
	"fmt"
	"net/http"
	"net/netip"

	"tensile.tools/auth/authhttp"
)

// newClientKey returns the client key that per-client rate limits and
// the audit log use. It is the address in Tensile-Client-IP on a request
// that also carries a live app key, which is how the SDK's proxy
// forwards a browser route. Otherwise it is the address that
// authhttp.WithClientIP reads: X-Forwarded-For through trusted_proxies,
// or the peer. Without a database there are no app keys, so the header
// is never trusted.
func newClientKey(cfg *Config, db *database) (func(*http.Request) string, error) {
	trusted := make([]netip.Prefix, 0, len(cfg.TrustedProxies))
	for _, s := range cfg.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %w", err)
		}
		trusted = append(trusted, p)
	}
	fallback := authhttp.ClientIP(trusted...)
	return func(r *http.Request) string {
		if addr, ok := forwardedClient(r, db); ok {
			return authhttp.ClientKey(addr)
		}
		return fallback(r)
	}, nil
}

// forwardedClient returns the address in Tensile-Client-IP when r holds
// exactly one such header, its value is a single IP address, and r
// carries a live app key. The value is parsed first, so a malformed one
// costs no database read, but it is trusted only after the key is
// checked. A database error means the header isn't trusted.
func forwardedClient(r *http.Request, db *database) (netip.Addr, bool) {
	vals := r.Header.Values(ClientIPHeader) //nolint:canonicalheader // the documented spelling; Values canonicalizes it
	if db == nil || len(vals) != 1 {
		return netip.Addr{}, false
	}
	addr, ok := parseClientIP(vals[0])
	if !ok {
		return netip.Addr{}, false
	}
	if _, err := db.appKeyByToken(r.Context(), r.Header.Get(AppKeyHeader)); err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// parseClientIP accepts a single IPv4 or IPv6 address with no zone, and
// nothing else: no list, port, prefix, or surrounding space.
func parseClientIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}
