package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/resourceuri"
	"tensile.tools/auth/internal/safefetch"
)

// CIMDMode says which client ID metadata documents the provider accepts.
type CIMDMode int

// CIMD modes.
const (
	// CIMDAllowlist, the default, accepts documents only from the hosts in
	// CIMDConfig.Hosts.
	CIMDAllowlist CIMDMode = iota
	// CIMDOff accepts no documents: a URL client ID is an unknown client.
	CIMDOff
	// CIMDOpen accepts documents from any public host. Every fetch passes
	// the limiter as ActionCIMDFetch.
	CIMDOpen
)

// DefaultCIMDHosts are the hosts of the client ID metadata documents of
// Claude, Claude Code, and ChatGPT, which the allowlist mode accepts when
// CIMDConfig.Hosts is nil.
var DefaultCIMDHosts = []string{"claude.ai", "chatgpt.com"}

// CIMDConfig configures OAuth client ID metadata documents
// (draft-ietf-oauth-client-id-metadata-document), with which a client
// uses the HTTPS URL of a JSON document that describes it as its client
// ID, so that it needn't register. MCP clients use them.
//
// A document client is public, uses only the code flow with PKCE and, if
// its document lists it, refresh tokens, must name one of
// Config.Resources, and always sees the consent page.
type CIMDConfig struct {
	// Mode is CIMDAllowlist unless set.
	Mode CIMDMode
	// Hosts lists the host names whose documents the allowlist mode
	// accepts, matched exactly after lower-casing. Nil means
	// DefaultCIMDHosts; an empty, non-nil list accepts none.
	Hosts []string

	// allowLoopback lets tests fetch documents from a local server.
	allowLoopback bool
	// tlsConfig lets tests trust a local server's certificate.
	tlsConfig func(*http.Transport)
	// timeout bounds fetches in tests; zero means safefetch's default.
	timeout time.Duration
}

// ActionCIMDFetch limits fetches of client ID metadata documents.
const ActionCIMDFetch = "oauth.cimd_fetch"

// Limits of client ID metadata documents.
const (
	maxClientNameLen   = 100
	maxRedirectURIs    = 10
	maxRedirectURILen  = 2000
	cimdCacheSize      = 1000
	cimdMinCache       = time.Minute
	cimdDefaultCache   = 5 * time.Minute
	cimdMaxCache       = 24 * time.Hour
	cimdStaleAfterFail = 24 * time.Hour
)

// ClientKind says where a client came from.
type ClientKind string

// Client kinds.
const (
	// ClientConfigured is a client in Config.Clients.
	ClientConfigured ClientKind = "configured"
	// ClientMetadataDocument is a client whose ID is the URL of its
	// client ID metadata document.
	ClientMetadataDocument ClientKind = "metadata_document"
	// ClientRegistered is a client that registered itself with dynamic
	// client registration (RFC 7591).
	ClientRegistered ClientKind = "registered"
)

// Errors of client lookups.
var (
	// errUnknownClient means no client has the ID.
	errUnknownClient = errors.New("oauth: unknown client")
	// errClientUnavailable means the client's document couldn't be fetched
	// for now.
	errClientUnavailable = errors.New("oauth: the client's metadata document is unavailable")
)

// isDocumentURL reports whether a client ID is the URL of a metadata
// document.
func isDocumentURL(id string) bool { return strings.HasPrefix(id, "https://") }

// documentHost checks a client ID URL against the rules of the CIMD draft
// (section 3) and returns its lower-case host.
func documentHost(id string, loopback bool) (string, error) {
	if len(id) > maxClientIDLen || !isDocumentURL(id) || strings.ContainsAny(id, " \t\r\n\\#") {
		return "", errUnknownClient
	}
	u, err := url.Parse(id)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Path == "" || u.Path == "/" ||
		(u.Port() != "" && u.Port() != "443" && !loopback) || hasDotSegment(u.EscapedPath()) {
		return "", errUnknownClient
	}
	return strings.ToLower(u.Hostname()), nil
}

// hasDotSegment reports whether a path has a "." or ".." segment, plain
// or percent-encoded.
func hasDotSegment(path string) bool {
	for seg := range strings.SplitSeq(path, "/") {
		switch strings.ToLower(seg) {
		case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
			return true
		}
	}
	return false
}

// maxClientIDLen matches the root package's limit on OAuth client IDs.
const maxClientIDLen = 255

// clientMetadata is the subset of RFC 7591 client metadata the provider
// reads from a document.
type clientMetadata struct {
	ClientID                 *string         `json:"client_id"`
	ClientName               *string         `json:"client_name"`
	RedirectURIs             []string        `json:"redirect_uris"`
	GrantTypes               []string        `json:"grant_types"`
	ResponseTypes            []string        `json:"response_types"`
	TokenEndpointAuthMethod  *string         `json:"token_endpoint_auth_method"`
	TokenEndpointAuthMethods []string        `json:"token_endpoint_auth_methods_supported"`
	ClientSecret             json.RawMessage `json:"client_secret"`
	ClientSecretExpiresAt    json.RawMessage `json:"client_secret_expires_at"`
	JWKS                     json.RawMessage `json:"jwks"`
	JWKSURI                  json.RawMessage `json:"jwks_uri"`
}

// sharedSecretMethods are the token endpoint authentication methods that
// need a shared secret, which a public document can't hold.
var sharedSecretMethods = []string{"client_secret_basic", "client_secret_post", "client_secret_jwt"}

// errBadDocument is returned for every document the provider refuses.
var errBadDocument = errors.New("oauth: invalid client metadata document")

func badDocument(why string) error { return fmt.Errorf("%w: %s", errBadDocument, why) }

// parseClientMetadata checks a client ID metadata document fetched from
// id and returns the client it describes. It follows the MCP
// specification and the CIMD draft: client_id equals the URL exactly;
// client_name and redirect_uris are required; no secret; and the client
// must be able to authenticate with "none".
func parseClientMetadata(id string, body []byte) (*client, error) {
	var md clientMetadata
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&md); err != nil {
		return nil, badDocument("not a JSON object")
	}
	if dec.More() {
		return nil, badDocument("trailing data")
	}
	if err := md.check(id); err != nil {
		return nil, err
	}
	grants, err := codeGrants(md.GrantTypes)
	if err != nil {
		return nil, err
	}
	redirects, native, err := checkRedirectURIs(md.RedirectURIs)
	if err != nil {
		return nil, err
	}
	return &client{
		Client: Client{
			ID: id, Name: *md.ClientName, RedirectURIs: redirects, Native: native, Grants: grants,
			Refresh: slices.Contains(grants, GrantRefreshToken),
		},
		kind: ClientMetadataDocument,
	}, nil
}

// check applies the rules on everything but grants and redirect URIs.
func (md *clientMetadata) check(id string) error {
	switch {
	case md.ClientID == nil || *md.ClientID != id:
		return badDocument("client_id doesn't equal the document's URL")
	case md.ClientName == nil || !cleanName(*md.ClientName):
		return badDocument("client_name must be 1 to 100 bytes of text")
	case present(md.ClientSecret) || present(md.ClientSecretExpiresAt):
		return badDocument("a document can't hold a client secret")
	case present(md.JWKS) && present(md.JWKSURI):
		return badDocument("jwks and jwks_uri are exclusive")
	case !publicAuth(md.TokenEndpointAuthMethod, md.TokenEndpointAuthMethods):
		return badDocument("the client must be able to authenticate with none")
	case md.ResponseTypes != nil && !slices.Contains(md.ResponseTypes, "code"):
		return badDocument("response_types must include code")
	}
	return nil
}

// codeGrants returns the grants of a dynamic client from its grant_types:
// the code flow, which it must list when it lists any, and refresh tokens
// when it lists them. Other grant types are ignored.
func codeGrants(types []string) ([]GrantType, error) {
	grants := []GrantType{GrantAuthorizationCode}
	if types == nil {
		return grants, nil
	}
	if !slices.Contains(types, string(GrantAuthorizationCode)) {
		return nil, badDocument("grant_types must include authorization_code")
	}
	if slices.Contains(types, string(GrantRefreshToken)) {
		grants = append(grants, GrantRefreshToken)
	}
	return grants, nil
}

func present(raw json.RawMessage) bool { return len(raw) > 0 && !bytes.Equal(raw, []byte("null")) }

// publicAuth reports whether a client can authenticate at the token
// endpoint with "none". The plural list, where present, offers choices
// and wins; without it, an absent method means "none" (CIMD draft,
// section 4.1). A shared-secret method anywhere is refused.
func publicAuth(method *string, methods []string) bool {
	if method != nil && slices.Contains(sharedSecretMethods, *method) {
		return false
	}
	for _, m := range methods {
		if slices.Contains(sharedSecretMethods, m) {
			return false
		}
	}
	if methods != nil {
		return slices.Contains(methods, "none")
	}
	return method == nil || *method == "none"
}

// cleanName reports whether a client name is 1 to 100 bytes of valid
// UTF-8 without control characters. The name is the client's own claim:
// pages must escape it and show it with the verified client ID host.
func cleanName(s string) bool {
	if s == "" || len(s) > maxClientNameLen || !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// checkRedirectURIs checks the redirect URIs of a dynamic client: 1 to 10
// entries, each https on a host that isn't loopback, or http on a
// loopback host, without user info or fragment. It reports whether any is
// loopback.
func checkRedirectURIs(uris []string) (out []string, native bool, err error) {
	if len(uris) == 0 || len(uris) > maxRedirectURIs {
		return nil, false, badDocument("redirect_uris must hold 1 to 10 URIs")
	}
	for _, raw := range uris {
		loopback, ok := redirectKind(raw)
		if !ok {
			return nil, false, badDocument("redirect URIs must be https, or http on a loopback host")
		}
		native = native || loopback
	}
	return slices.Clone(uris), native, nil
}

// redirectKind reports whether raw is an acceptable redirect URI for a
// dynamic client, and whether it is loopback.
func redirectKind(raw string) (loopback, ok bool) {
	if len(raw) > maxRedirectURILen || strings.ContainsAny(raw, " \t\r\n\\") {
		return false, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return false, false
	}
	lo := resourceuri.IsLoopbackHost(u.Hostname())
	switch {
	case u.Scheme == "https" && !lo:
		return false, true
	case u.Scheme == "http" && lo:
		return true, true
	}
	return false, false
}

// redirectMatches reports whether a requested redirect URI matches one a
// dynamic client registered: exactly, or, for a loopback entry, on any
// port with the same scheme, host, path, and query (RFC 8252, section
// 7.3).
func redirectMatches(registered []string, requested string) bool {
	if slices.Contains(registered, requested) {
		return true
	}
	req, err := url.Parse(requested)
	if err != nil || req.Scheme != "http" || !resourceuri.IsLoopbackHost(req.Hostname()) || req.Fragment != "" || req.User != nil {
		return false
	}
	for _, r := range registered {
		reg, err := url.Parse(r)
		if err != nil || reg.Scheme != "http" || !resourceuri.IsLoopbackHost(reg.Hostname()) {
			continue
		}
		if reg.Hostname() == req.Hostname() && reg.EscapedPath() == req.EscapedPath() && reg.RawQuery == req.RawQuery {
			return true
		}
	}
	return false
}

// cimdEntry is a cached document client.
type cimdEntry struct {
	c       *client
	fetched time.Time
	expires time.Time
}

// cimdCall is a fetch in flight, shared by concurrent lookups.
type cimdCall struct {
	done chan struct{}
	c    *client
	err  error
}

// cimdCache fetches and caches document clients.
type cimdCache struct {
	fetch    *safefetch.Client
	loopback bool
	hosts    []string
	mode     CIMDMode

	mu       sync.Mutex
	entries  map[string]*cimdEntry
	inflight map[string]*cimdCall
}

func newCIMDCache(cfg CIMDConfig) *cimdCache {
	hosts := cfg.Hosts
	if hosts == nil {
		hosts = DefaultCIMDHosts
	}
	lower := make([]string, len(hosts))
	for i, h := range hosts {
		lower[i] = strings.ToLower(h)
	}
	f := safefetch.New(safefetch.Options{AllowLoopback: cfg.allowLoopback, Timeout: cfg.timeout})
	if cfg.tlsConfig != nil {
		f.SetTransportTLS(cfg.tlsConfig)
	}
	return &cimdCache{
		fetch: f, loopback: cfg.allowLoopback, hosts: lower, mode: cfg.Mode,
		entries: map[string]*cimdEntry{}, inflight: map[string]*cimdCall{},
	}
}

// documentClient returns the client whose document is at id, from the
// cache or by fetching it. It returns errUnknownClient when the mode or
// the allowlist refuses the URL or the document is invalid, and
// errClientUnavailable when the fetch failed in a way that may pass and
// no recent valid document is cached.
func (p *Provider) documentClient(ctx context.Context, id string) (*client, error) {
	cc := p.cimd
	if cc.mode == CIMDOff {
		return nil, errUnknownClient
	}
	host, err := documentHost(id, cc.loopback)
	if err != nil {
		return nil, err
	}
	if cc.mode == CIMDAllowlist && !slices.Contains(cc.hosts, host) {
		return nil, errUnknownClient
	}
	now := p.rt.Now()
	cc.mu.Lock()
	if e := cc.entries[id]; e != nil && now.Before(e.expires) {
		cc.mu.Unlock()
		return e.c, nil
	}
	if call := cc.inflight[id]; call != nil {
		cc.mu.Unlock()
		return waitCall(ctx, call)
	}
	call := &cimdCall{done: make(chan struct{})}
	cc.inflight[id] = call
	cc.mu.Unlock()

	// Other requests wait for this fetch, so it doesn't end when the
	// client that started it hangs up. safefetch bounds its time.
	call.c, call.err = p.fetchDocument(context.WithoutCancel(ctx), id, now)
	cc.mu.Lock()
	delete(cc.inflight, id)
	cc.mu.Unlock()
	close(call.done)
	return call.c, call.err
}

func waitCall(ctx context.Context, call *cimdCall) (*client, error) {
	select {
	case <-call.done:
		return call.c, call.err
	case <-ctx.Done():
		return nil, errClientUnavailable
	}
}

// fetchDocument fetches, checks, and caches the document at id.
func (p *Provider) fetchDocument(ctx context.Context, id string, now time.Time) (*client, error) {
	cc := p.cimd
	if err := p.rt.Allow(ctx, ActionCIMDFetch, ""); err != nil {
		if errors.Is(err, auth.ErrThrottled) {
			return p.staleDocument(id, now, err)
		}
		return nil, fmt.Errorf("%w: %w", errClientUnavailable, err)
	}
	resp, err := cc.fetch.GetJSON(ctx, id)
	switch {
	case errors.Is(err, safefetch.ErrTransient):
		return p.staleDocument(id, now, err)
	case err != nil:
		cc.evict(id)
		return nil, fmt.Errorf("%w: %w", errUnknownClient, err)
	}
	c, err := parseClientMetadata(id, resp.Body)
	if err != nil {
		cc.evict(id)
		return nil, fmt.Errorf("%w: %w", errUnknownClient, err)
	}
	cc.store(id, &cimdEntry{c: c, fetched: now, expires: now.Add(cacheLifetime(resp.Header, now))})
	return c, nil
}

// staleDocument returns the last valid document fetched from id within
// cimdStaleAfterFail, after a fetch failed in a way that may pass (CIMD
// draft, section 6.1), or errClientUnavailable.
func (p *Provider) staleDocument(id string, now time.Time, cause error) (*client, error) {
	cc := p.cimd
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if e := cc.entries[id]; e != nil && now.Sub(e.fetched) < cimdStaleAfterFail {
		return e.c, nil
	}
	return nil, fmt.Errorf("%w: %w", errClientUnavailable, cause)
}

func (cc *cimdCache) evict(id string) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	delete(cc.entries, id)
}

// store caches e, evicting the oldest entry when the cache is full.
func (cc *cimdCache) store(id string, e *cimdEntry) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if _, ok := cc.entries[id]; !ok && len(cc.entries) >= cimdCacheSize {
		var oldest string
		for k, v := range cc.entries {
			if oldest == "" || v.fetched.Before(cc.entries[oldest].fetched) {
				oldest = k
			}
		}
		delete(cc.entries, oldest)
	}
	cc.entries[id] = e
}

// cacheLifetime returns how long to keep a document, from its
// Cache-Control or Expires header, bounded to cimdMinCache and
// cimdMaxCache, and cimdDefaultCache without either (CIMD draft, section
// 6.2). no-store and no-cache keep it for the minimum, so that a stream
// of requests can't become a stream of fetches.
func cacheLifetime(h http.Header, now time.Time) time.Duration {
	ttl, found := cimdDefaultCache, false
	for _, cc := range h.Values("Cache-Control") {
		for d := range strings.SplitSeq(cc, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(d), "=")
			switch strings.ToLower(name) {
			case "no-store", "no-cache":
				return cimdMinCache
			case "max-age":
				if n, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64); err == nil && n >= 0 {
					ttl, found = time.Duration(min(n, int64(cimdMaxCache/time.Second)))*time.Second, true
				}
			}
		}
	}
	if !found {
		if t, err := http.ParseTime(h.Get("Expires")); err == nil {
			ttl = t.Sub(now)
		}
	}
	return min(max(ttl, cimdMinCache), cimdMaxCache)
}
