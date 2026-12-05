package mcpauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	tauth "tensile.tools/auth"
)

// Local returns a Verifier that checks tokens with svc, for an MCP server
// in the same process as the authorization server. It accepts only OAuth
// access tokens: personal access tokens, agent tokens, refresh tokens,
// and human sessions are invalid here. Revocation takes effect at once.
func Local(svc *tauth.Service) Verifier { return local{svc: svc} }

type local struct{ svc *tauth.Service }

func (l local) Verify(ctx context.Context, raw string) (Token, error) {
	p, err := l.svc.Authenticate(ctx, raw)
	switch {
	case errors.Is(err, tauth.ErrUnauthenticated):
		return Token{}, ErrInvalidToken
	case err != nil:
		return Token{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	case p.Kind != tauth.SessionOAuth:
		return Token{}, ErrInvalidToken
	}
	grant := p.Parent
	if grant == "" {
		grant = p.Session
	}
	return Token{
		User: p.User, Session: p.Session, Grant: grant, Client: p.Client, Resource: p.Resource,
		Scopes: p.Scopes, ExpiresAt: p.ExpiresAt,
	}, nil
}

// IntrospectionConfig configures a verifier that asks the authorization
// server's introspection endpoint (RFC 7662), for an MCP server in
// another process.
type IntrospectionConfig struct {
	// Endpoint is the introspection URL, for example
	// "https://auth.example.com/login/oauth/introspect": https, or http on
	// a loopback host. Required.
	Endpoint string
	// ClientID and ClientSecret are a confidential client's credentials,
	// sent with HTTP Basic authentication. Required.
	ClientID     string
	ClientSecret string
	// HTTPClient sends the requests. Nil means a client with a 5-second
	// timeout.
	HTTPClient *http.Client
	// CacheTTL keeps an active answer for at most this long, and never
	// past the token's expiry, so a revocation takes effect within it.
	// Zero, the default, means no cache; it can't exceed 5 seconds.
	CacheTTL time.Duration
}

// Limits of the introspection verifier.
const (
	maxIntrospectionCache = 5 * time.Second
	maxIntrospectionBody  = 64 << 10
	introspectionEntries  = 10000
)

// Introspection returns a Verifier that asks the authorization server's
// introspection endpoint. It fails closed: an answer other than 200, an
// answer it can't parse, or a timeout is ErrUnavailable, and the request
// gets 503.
func Introspection(cfg IntrospectionConfig) (Verifier, error) {
	switch {
	case !httpsOrLoopback(cfg.Endpoint):
		return nil, fmt.Errorf("mcpauth: introspection endpoint %q must be an https URL", cfg.Endpoint)
	case cfg.ClientID == "" || cfg.ClientSecret == "":
		return nil, errors.New("mcpauth: introspection needs a confidential client's ID and secret")
	case cfg.CacheTTL < 0 || cfg.CacheTTL > maxIntrospectionCache:
		return nil, fmt.Errorf("mcpauth: CacheTTL must be between 0 and %s", maxIntrospectionCache)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &introspector{cfg: cfg, cache: map[[32]byte]cached{}, now: time.Now}, nil
}

type cached struct {
	tok   Token
	until time.Time
}

type introspector struct {
	cfg   IntrospectionConfig
	now   func() time.Time
	mu    sync.Mutex
	cache map[[32]byte]cached
}

// introspection is the part of an RFC 7662 response the verifier reads.
type introspection struct {
	Active    bool            `json:"active"`
	Scope     string          `json:"scope"`
	ClientID  string          `json:"client_id"`
	TokenType string          `json:"token_type"`
	Exp       int64           `json:"exp"`
	Sub       string          `json:"sub"`
	Aud       json.RawMessage `json:"aud"`
}

func (v *introspector) Verify(ctx context.Context, raw string) (Token, error) {
	key := sha256.Sum256([]byte(raw))
	now := v.now()
	if v.cfg.CacheTTL > 0 {
		v.mu.Lock()
		c, ok := v.cache[key]
		v.mu.Unlock()
		if ok && now.Before(c.until) {
			return c.tok, nil
		}
	}
	in, err := v.ask(ctx, raw)
	if err != nil {
		return Token{}, err
	}
	aud, ok := singleAudience(in.Aud)
	if !in.Active || !strings.EqualFold(in.TokenType, "Bearer") || !ok || in.Exp <= 0 || in.Sub == "" {
		return Token{}, ErrInvalidToken
	}
	tok := Token{
		User: tauth.UserID(in.Sub), Client: in.ClientID, Resource: aud, Scopes: strings.Fields(in.Scope),
		ExpiresAt: time.Unix(in.Exp, 0),
	}
	if v.cfg.CacheTTL > 0 {
		v.store(key, cached{tok: tok, until: minTime(now.Add(v.cfg.CacheTTL), tok.ExpiresAt)}, now)
	}
	return tok, nil
}

// ask posts raw to the introspection endpoint and decodes the answer.
// Any failure is ErrUnavailable: even a 401 from the endpoint is the
// resource server's problem, not the client's (MCP authorization
// tutorial, PR #3537).
func (v *introspector) ask(ctx context.Context, raw string) (introspection, error) {
	form := url.Values{"token": {raw}, "token_type_hint": {"access_token"}}
	// The endpoint is configuration, checked by Introspection, not input.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.Endpoint, strings.NewReader(form.Encode())) //nolint:gosec // G704
	if err != nil {
		return introspection{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(v.cfg.ClientID), url.QueryEscape(v.cfg.ClientSecret))
	resp, err := v.cfg.HTTPClient.Do(req) //nolint:gosec // G704: a configured endpoint
	if err != nil {
		return introspection{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospectionBody+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(body) > maxIntrospectionBody {
		return introspection{}, fmt.Errorf("%w: introspection answered %d", ErrUnavailable, resp.StatusCode)
	}
	var in introspection
	if err := json.Unmarshal(body, &in); err != nil {
		return introspection{}, fmt.Errorf("%w: decoding introspection: %w", ErrUnavailable, err)
	}
	return in, nil
}

// store caches an answer, dropping expired entries when the cache is full.
func (v *introspector) store(key [32]byte, c cached, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= introspectionEntries {
		for k := range v.cache {
			if !now.Before(v.cache[k].until) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= introspectionEntries {
			clear(v.cache)
		}
	}
	v.cache[key] = c
}

// singleAudience reads aud, a string or an array of one string.
func singleAudience(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		return s, true
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil && len(list) == 1 && list[0] != "" {
		return list[0], true
	}
	return "", false
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// AuditTo returns an Options.OnToolCall that records every tool call in
// svc's audit log as a tool_called event, with the grant, tool, decision,
// and argument hash. Recording is best effort: a store error is logged
// through svc's logger and doesn't fail the call.
func AuditTo(svc *tauth.Service) func(context.Context, ToolCall) {
	return func(ctx context.Context, c ToolCall) {
		err := svc.RecordToolCall(ctx, tauth.ToolCall{
			User: c.Token.User, Session: c.Token.Session, Grant: c.Token.Grant, Client: c.Token.Client,
			Resource: c.Token.Resource, Tool: c.Tool, Allowed: c.Allowed, ArgsSHA256: c.ArgsSHA256,
		})
		if err != nil {
			svc.Runtime().Logger().LogAttrs(ctx, slog.LevelError, "mcpauth: recording a tool call failed",
				slog.String("tool", c.Tool), slog.String("error", err.Error()))
		}
	}
}
