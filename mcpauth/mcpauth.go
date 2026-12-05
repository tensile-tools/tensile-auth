// Package mcpauth makes an MCP server built on the official Go SDK
// (github.com/modelcontextprotocol/go-sdk) a correct OAuth resource server
// under the MCP authorization specification (revision 2026-07-28).
//
// A [Protector] wraps the SDK's HTTP handler. It serves Protected Resource
// Metadata (RFC 9728), reads a bearer token only from the Authorization
// header, verifies it with a [Verifier], requires that the token was
// issued for this server (its audience, RFC 8707), and checks the scopes
// each request needs, per tool, answering with the challenges the
// specification describes. It hands the SDK the checked token, never the
// raw one, so a handler can't pass the client's token on.
//
// Scopes are checked twice. The authoritative check runs inside the SDK,
// in middleware that [Protector.Handler] installs on the server, on the
// request the SDK parsed and will run, and it reports every tool call
// for audit. On top of it, the HTTP layer parses the JSON-RPC body
// strictly to find the tools, so it can answer 403 with an
// insufficient_scope challenge, and refuses with 400 any body that two
// JSON parsers could read differently.
//
//	p, err := mcpauth.New(mcpauth.Options{
//		Resource:             "https://notes.example.com/mcp",
//		AuthorizationServers: []string{"https://auth.example.com"},
//		Verifier:             mcpauth.Local(svc),
//		Scopes:               []string{"notes:read"},
//		ToolScopes:           map[string][]string{"notes_list": nil, "notes_add": {"notes:write"}},
//		OnToolCall:           mcpauth.AuditTo(svc),
//	})
//	p.Register(mux, "/mcp", server, &mcp.StreamableHTTPOptions{Stateless: true})
//
// With another authorization server that issues JWT access tokens, such
// as Auth0, Okta, or Keycloak, use [JWT] as the Verifier.
package mcpauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	tauth "tensile.tools/auth"
	"tensile.tools/auth/internal/resourceuri"
)

// Errors a [Verifier] returns.
var (
	// ErrInvalidToken means the token is unknown, expired, revoked, or of
	// a kind this server doesn't accept. The request gets 401.
	ErrInvalidToken = errors.New("mcpauth: invalid token")
	// ErrUnavailable means the verifier couldn't decide, for example
	// because the authorization server didn't answer. The request gets
	// 503, never 401, so the client doesn't start a new sign-in.
	ErrUnavailable = errors.New("mcpauth: verifier unavailable")
)

// Token is a verified access token. It holds no secret.
type Token struct {
	// User is the human the token acts for.
	User tauth.UserID
	// Session is the access token's session, and Grant the grant's root
	// session, the connection. Both are empty with the Introspection
	// verifier, which doesn't learn them.
	Session tauth.SessionID
	Grant   tauth.SessionID
	// Client is the OAuth client the token was issued to.
	Client string
	// Resource is the token's audience.
	Resource string
	// Scopes the token holds.
	Scopes []string
	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time
}

// Verifier checks an access token. Verify returns an error matching
// ErrInvalidToken for a token that doesn't authenticate, and one matching
// ErrUnavailable when it can't decide. It needn't check the audience;
// the Protector does.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Token, error)
}

// ToolCall is one tools/call decision, for audit.
type ToolCall struct {
	Token Token
	// Tool is the tool's name as the client sent it.
	Tool string
	// Allowed is false when the call was refused for missing scopes or
	// an unlisted tool.
	Allowed bool
	// ArgsSHA256 is the hex SHA-256 of the raw arguments JSON.
	ArgsSHA256 string
}

// Options configures a [Protector].
type Options struct {
	// Resource is this server's canonical URI, for example
	// "https://notes.example.com/mcp": the audience its tokens must carry.
	// Required.
	Resource string
	// AuthorizationServers lists the issuer URLs of the authorization
	// servers that issue tokens for this server. Required.
	AuthorizationServers []string
	// Verifier checks tokens: Local or Introspection for this library's
	// provider, or JWT for another authorization server. Required.
	Verifier Verifier
	// Scopes every request needs. They are also scopes_supported in the
	// metadata and the scope of the 401 challenge.
	Scopes []string
	// ToolScopes maps a tool name to the scopes calling it needs, besides
	// Scopes. A tool with no extra scopes maps to nil.
	ToolScopes map[string][]string
	// AllowUnlistedTools lets a token with Scopes call a tool missing from
	// ToolScopes. By default such a call gets 403, so a tool added without
	// a scope decision isn't open to every token.
	AllowUnlistedTools bool
	// Implies reports whether a held scope satisfies a required one. The
	// default holds when they are equal, or when required starts with held
	// and a colon, so "notes" satisfies "notes:write".
	Implies func(held, required string) bool
	// ResourceName is shown to users by some clients.
	ResourceName string
	// OnToolCall receives every tools/call decision, allowed or refused.
	// AuditTo records them in the audit log. It runs on the request's
	// goroutine.
	OnToolCall func(context.Context, ToolCall)
	// MaxBodyBytes bounds the request body the Protector reads to find the
	// tool. Zero means mcp.DefaultMaxRequestBodyBytes, the SDK's own
	// limit.
	MaxBodyBytes int64
	// Logger logs verifier failures. Nil discards them.
	Logger *slog.Logger
}

// Protector protects an MCP server's HTTP handler. It is safe for
// concurrent use.
type Protector struct {
	opts        Options
	resource    string
	metadataURL string
	metadata    *oauthex.ProtectedResourceMetadata
	log         *slog.Logger
	now         func() time.Time

	mu        sync.Mutex
	installed map[*mcp.Server]bool
}

// New checks opts and returns a Protector.
func New(opts Options) (*Protector, error) {
	resource, err := resourceuri.Canonical(opts.Resource)
	switch {
	case err != nil:
		return nil, fmt.Errorf("mcpauth: Resource must be an https URI without query or fragment: %q", opts.Resource)
	case opts.Verifier == nil:
		return nil, errors.New("mcpauth: Options.Verifier is required")
	case len(opts.AuthorizationServers) == 0:
		return nil, errors.New("mcpauth: Options.AuthorizationServers needs at least one issuer")
	}
	if optErr := errors.Join(checkIssuers(opts.AuthorizationServers), checkScopes(&opts)); optErr != nil {
		return nil, optErr
	}
	if opts.Implies == nil {
		opts.Implies = DefaultImplies
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = mcp.DefaultMaxRequestBodyBytes
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	u, err := url.Parse(resource)
	if err != nil {
		return nil, fmt.Errorf("mcpauth: parsing Resource: %w", err)
	}
	metadataURL := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.EscapedPath()
	return &Protector{
		opts: opts, resource: resource, metadataURL: metadataURL, log: log, now: time.Now,
		installed: map[*mcp.Server]bool{},
		metadata: &oauthex.ProtectedResourceMetadata{
			Resource: resource, AuthorizationServers: slices.Clone(opts.AuthorizationServers),
			ScopesSupported: slices.Clone(opts.Scopes), BearerMethodsSupported: []string{"header"},
			ResourceName: opts.ResourceName,
		},
	}, nil
}

// checkIssuers requires https issuer URLs, or http on a loopback host.
func checkIssuers(issuers []string) error {
	for _, as := range issuers {
		if !httpsOrLoopback(as) {
			return fmt.Errorf("mcpauth: authorization server %q must be an https URL", as)
		}
	}
	return nil
}

func httpsOrLoopback(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" &&
		(u.Scheme == "https" || (u.Scheme == "http" && resourceuri.IsLoopbackHost(u.Hostname())))
}

// checkScopes refuses empty or malformed scopes and offline_access, which
// isn't a resource requirement (MCP authorization, "Refresh Tokens").
func checkScopes(opts *Options) error {
	all := slices.Clone(opts.Scopes)
	for _, s := range opts.ToolScopes {
		all = append(all, s...)
	}
	for _, s := range all {
		switch {
		case s == "" || strings.ContainsAny(s, " \t\r\n\"\\"):
			return fmt.Errorf("mcpauth: scope %q isn't a valid scope", s)
		case s == "offline_access":
			return errors.New("mcpauth: offline_access doesn't belong in a resource's scopes")
		}
	}
	return nil
}

// DefaultImplies is the default scope hierarchy: a scope satisfies itself
// and every scope that extends it after a colon, so "notes" satisfies
// "notes:write" and "notes:write:all".
func DefaultImplies(held, required string) bool {
	return held == required || strings.HasPrefix(required, held+":")
}

// MetadataURL returns the URL of the Protected Resource Metadata document,
// at the path-inserted well-known URI (RFC 9728, section 3.1).
func (p *Protector) MetadataURL() string { return p.metadataURL }

// MetadataHandler serves the Protected Resource Metadata document.
func (p *Protector) MetadataHandler() http.Handler {
	return auth.ProtectedResourceMetadataHandler(p.metadata)
}

// Register mounts the metadata document at its well-known path and the
// protected server at path on mux. See [Protector.Handler].
func (p *Protector) Register(mux *http.ServeMux, path string, server *mcp.Server, opts *mcp.StreamableHTTPOptions) {
	u, err := url.Parse(p.metadataURL)
	if err == nil {
		mux.Handle(u.EscapedPath(), p.MetadataHandler())
	}
	mux.Handle(path, p.Handler(server, opts))
}

// install adds the Protector's middleware to server, once.
func (p *Protector) install(server *mcp.Server) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.installed[server] {
		return
	}
	server.AddReceivingMiddleware(p.middleware())
	p.installed[server] = true
}

type tokenKey struct{}

// extraKey is the key of the Token in the SDK's TokenInfo.Extra.
const extraKey = "mcpauth.token"

// TokenFrom returns the verified token of a request that passed the
// Protector, from an HTTP request's context or a tool handler's context.
func TokenFrom(ctx context.Context) (Token, bool) {
	t, ok := ctx.Value(tokenKey{}).(Token)
	return t, ok
}

// tokenFromExtra returns the Token the Protector put in the SDK's
// TokenInfo.
func tokenFromExtra(extra *mcp.RequestExtra) (Token, bool) {
	if extra == nil || extra.TokenInfo == nil {
		return Token{}, false
	}
	t, ok := extra.TokenInfo.Extra[extraKey].(Token)
	return t, ok
}

// Handler serves server over the SDK's streamable HTTP transport, with
// opts, behind the Protector. It installs the Protector's middleware on
// server first, so the scopes of every tool call are checked on the
// request the SDK parsed and will run, with the SDK's own parser; the
// HTTP layer's check comes on top, never instead. There is no way to
// serve the server through the Protector without that middleware.
func (p *Protector) Handler(server *mcp.Server, opts *mcp.StreamableHTTPOptions) http.Handler {
	p.install(server)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, opts)
	// RequireBearerToken is the only way to set the SDK's TokenInfo in the
	// context. It runs after the checks below, with a placeholder header
	// and a verifier that returns the checked result, and the header is
	// removed before the SDK sees the request.
	inner := auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		tok, ok := TokenFrom(ctx)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			Scopes: slices.Clone(tok.Scopes), Expiration: tok.ExpiresAt, UserID: string(tok.User),
			Extra: map[string]any{extraKey: tok},
		}, nil
	}, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Authorization")
		mcpHandler.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := p.authenticate(w, r)
		if !ok {
			return
		}
		body, calls, ok := p.readBody(w, r)
		if !ok {
			return
		}
		if !p.checkScopes(w, r, tok, calls) {
			return
		}
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		r = r.WithContext(context.WithValue(r.Context(), tokenKey{}, tok))
		r.Header.Set("Authorization", "Bearer mcpauth-verified")
		inner.ServeHTTP(w, r)
	})
}

// authenticate extracts, verifies, and checks the audience and expiry of
// the request's token, answering the request itself when it fails.
func (p *Protector) authenticate(w http.ResponseWriter, r *http.Request) (Token, bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		// A request without credentials gets a challenge without an error
		// code (RFC 6750, section 3.1).
		p.challenge(w, http.StatusUnauthorized, "", "", p.opts.Scopes)
		return Token{}, false
	}
	scheme, raw, found := strings.Cut(values[0], " ")
	if len(values) != 1 || !found || !strings.EqualFold(scheme, "Bearer") || raw == "" || strings.ContainsAny(raw, " \t") {
		p.challenge(w, http.StatusUnauthorized, "invalid_token", "send one bearer token in the Authorization header", p.opts.Scopes)
		return Token{}, false
	}
	tok, err := p.opts.Verifier.Verify(r.Context(), raw)
	switch {
	case errors.Is(err, ErrInvalidToken):
		p.challenge(w, http.StatusUnauthorized, "invalid_token", "the token is invalid or expired", p.opts.Scopes)
		return Token{}, false
	case err != nil:
		p.log.LogAttrs(r.Context(), slog.LevelError, "mcpauth: verifying a token failed", slog.String("error", err.Error()))
		http.Error(w, "the authorization server is unavailable", http.StatusServiceUnavailable)
		return Token{}, false
	}
	aud, err := resourceuri.Canonical(tok.Resource)
	if err != nil || !oauthex.MatchesResource([]string{aud}, p.resource) {
		// A token for another resource, or without one, isn't for us
		// (invariant 158).
		p.challenge(w, http.StatusUnauthorized, "invalid_token", "the token wasn't issued for this server", p.opts.Scopes)
		return Token{}, false
	}
	if tok.ExpiresAt.IsZero() || !p.now().Before(tok.ExpiresAt) {
		p.challenge(w, http.StatusUnauthorized, "invalid_token", "the token is invalid or expired", p.opts.Scopes)
		return Token{}, false
	}
	return tok, true
}

// rpcCall is a tools/call found in a request body.
type rpcCall struct {
	tool string
	args json.RawMessage
}

// readBody reads a POST body, within MaxBodyBytes, and returns it with the
// tools/call requests it holds, as one message or a batch. A body that
// parseCalls refuses gets 400: an ambiguous body could mean one tool to
// this check and another to the SDK.
func (p *Protector) readBody(w http.ResponseWriter, r *http.Request) (body []byte, calls []rpcCall, ok bool) {
	if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody {
		return nil, nil, true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, p.opts.MaxBodyBytes+1))
	if err != nil {
		http.Error(w, "reading the request failed", http.StatusBadRequest)
		return nil, nil, false
	}
	if int64(len(body)) > p.opts.MaxBodyBytes {
		http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
		return nil, nil, false
	}
	calls, err = parseCalls(body)
	if err != nil {
		http.Error(w, "the request isn't a well-formed JSON-RPC message: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	return body, calls, true
}

// required returns the scopes a tool call needs, and whether the tool may
// be called at all.
func (p *Protector) required(tool string) ([]string, bool) {
	extra, listed := p.opts.ToolScopes[tool]
	if !listed && !p.opts.AllowUnlistedTools {
		return nil, false
	}
	return union(p.opts.Scopes, extra), true
}

// missing returns the scopes in required that held doesn't satisfy.
func (p *Protector) missing(held, required []string) []string {
	var out []string
	for _, r := range required {
		if !slices.ContainsFunc(held, func(h string) bool { return p.opts.Implies(h, r) }) {
			out = append(out, r)
		}
	}
	return out
}

// checkScopes checks the base scopes and every tool call's scopes. A
// refusal names every scope the request needs in one challenge.
func (p *Protector) checkScopes(w http.ResponseWriter, r *http.Request, tok Token, calls []rpcCall) bool {
	need := slices.Clone(p.opts.Scopes)
	unlisted := false
	for _, c := range calls {
		scopes, ok := p.required(c.tool)
		unlisted = unlisted || !ok
		need = union(need, scopes)
	}
	if unlisted {
		p.reportAll(r.Context(), tok, calls, false)
		p.challenge(w, http.StatusForbidden, "insufficient_scope", "the tool isn't available to tokens", nil)
		return false
	}
	if len(p.missing(tok.Scopes, need)) > 0 {
		p.reportAll(r.Context(), tok, calls, false)
		p.challenge(w, http.StatusForbidden, "insufficient_scope", "the token lacks a scope this request needs", need)
		return false
	}
	return true
}

func (p *Protector) reportAll(ctx context.Context, tok Token, calls []rpcCall, allowed bool) {
	for _, c := range calls {
		p.report(ctx, tok, c.tool, c.args, allowed)
	}
}

func (p *Protector) report(ctx context.Context, tok Token, tool string, args json.RawMessage, allowed bool) {
	if p.opts.OnToolCall == nil {
		return
	}
	sum := sha256.Sum256(args)
	p.opts.OnToolCall(ctx, ToolCall{Token: tok, Tool: tool, Allowed: allowed, ArgsSHA256: hex.EncodeToString(sum[:])})
}

// challenge writes a Bearer challenge with resource_metadata, and error,
// error_description, and scope when given.
func (p *Protector) challenge(w http.ResponseWriter, status int, code, description string, scopes []string) {
	params := []string{fmt.Sprintf("resource_metadata=%q", p.metadataURL)}
	if code != "" {
		params = append(params, fmt.Sprintf("error=%q", code))
	}
	if description != "" {
		params = append(params, fmt.Sprintf("error_description=%q", description))
	}
	if len(scopes) > 0 {
		params = append(params, fmt.Sprintf("scope=%q", strings.Join(scopes, " ")))
	}
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

// union returns a followed by the scopes of b it lacks.
func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// middleware returns SDK middleware that checks every tools/call on the
// request the SDK parsed, which is the authoritative check, and reports it
// to OnToolCall. A request that didn't pass the Protector carries no
// token, and every tool call it makes is refused.
func (p *Protector) middleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			call, isCall := req.(*mcp.CallToolRequest)
			tok, hasToken := tokenFromExtra(req.GetExtra())
			if !isCall || call.Params == nil || !hasToken {
				return nil, &jsonrpc.Error{Code: codeUnauthorized, Message: "the request carries no verified token"}
			}
			scopes, ok := p.required(call.Params.Name)
			if !ok || len(p.missing(tok.Scopes, scopes)) > 0 {
				p.report(ctx, tok, call.Params.Name, call.Params.Arguments, false)
				return nil, &jsonrpc.Error{Code: codeUnauthorized, Message: "the token may not call this tool"}
			}
			p.report(ctx, tok, call.Params.Name, call.Params.Arguments, true)
			return next(context.WithValue(ctx, tokenKey{}, tok), method, req)
		}
	}
}

// codeUnauthorized is the JSON-RPC error code for a refused tool call,
// from the range JSON-RPC leaves to servers.
const codeUnauthorized = -32001
