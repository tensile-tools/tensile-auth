// Package resourceuri puts resource indicators (RFC 8707), such as an MCP
// server's URI, in one canonical form, so that the authorization server
// and the resource server compare them the same way.
package resourceuri

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// MaxLen is the longest resource URI accepted, in bytes.
const MaxLen = 512

// ErrInvalid means a string isn't an acceptable resource URI.
var ErrInvalid = errors.New("resourceuri: invalid resource URI")

// Canonical returns raw in canonical form: the scheme and host in lower
// case, and one trailing slash removed from the path. It refuses a URI
// that isn't absolute, that uses a scheme other than https (or http on a
// loopback host, for development), or that carries user info, a query,
// or a fragment.
func Canonical(raw string) (string, error) {
	if raw == "" || len(raw) > MaxLen || strings.ContainsAny(raw, " \t\r\n") {
		return "", ErrInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || !plain(u) || strings.Contains(raw, "#") {
		return "", ErrInvalid
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && IsLoopbackHost(u.Hostname()):
	default:
		return "", ErrInvalid
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	return u.String(), nil
}

// plain reports whether u is absolute and has no user info, query, or
// fragment.
func plain(u *url.URL) bool {
	return u.Opaque == "" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// IsLoopbackHost reports whether host, without a port, is localhost or a
// loopback IP address.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
