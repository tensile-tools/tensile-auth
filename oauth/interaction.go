package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/resourceuri"
	"tensile.tools/auth/internal/token"
)

// Ceremony kinds for authorization requests and codes.
const (
	ceremonyRequest = "oauth.request"
	ceremonyCode    = "oauth.code"
)

// pendingRequest is an authorization request waiting for the user, stored
// as a ceremony.
type pendingRequest struct {
	Client      string    `json:"client"`
	RedirectURI string    `json:"redirect_uri"`
	Scopes      []string  `json:"scopes"`
	State       string    `json:"state,omitempty"`
	Nonce       string    `json:"nonce,omitempty"`
	Challenge   string    `json:"challenge,omitempty"`
	Prompt      []string  `json:"prompt,omitempty"`
	MaxAge      *int64    `json:"max_age,omitempty"` // seconds; 0 after prompt=login
	CreatedAt   time.Time `json:"created_at"`
	// Resource is the canonical URI of the registered resource the request
	// names (RFC 8707), or empty.
	Resource string `json:"resource,omitempty"`
}

// loginRequired reports whether who must sign in again: after the request
// began for max_age=0 or prompt=login, or within max_age otherwise.
func (r *pendingRequest) loginRequired(who auth.Principal, now time.Time) bool {
	switch {
	case r.MaxAge == nil:
		return false
	case *r.MaxAge == 0:
		return who.AuthenticatedAt.Before(r.CreatedAt)
	default:
		return now.Sub(who.AuthenticatedAt) > time.Duration(*r.MaxAge)*time.Second
	}
}

// issuedCode is the state behind an authorization code, stored as a
// ceremony.
type issuedCode struct {
	Client          string         `json:"client"`
	RedirectURI     string         `json:"redirect_uri"`
	Scopes          []string       `json:"scopes"`
	Nonce           string         `json:"nonce,omitempty"`
	Challenge       string         `json:"challenge,omitempty"`
	User            auth.UserID    `json:"user"`
	Session         auth.SessionID `json:"session"`
	AuthenticatedAt time.Time      `json:"authenticated_at"`
	Methods         []auth.Method  `json:"methods,omitempty"`
	Resource        string         `json:"resource,omitempty"`
}

// AuthorizationRequest is an authorization request waiting for the user to
// sign in and consent, for the application's interaction page.
type AuthorizationRequest struct {
	// ID identifies the request in [Provider.Approve] and [Provider.Deny].
	ID string
	// Client and ClientName identify the application asking.
	Client     string
	ClientName string
	// ClientKind says where the client came from. A client from a metadata
	// document or registration describes itself: ClientName is its own
	// claim, which anyone can make.
	ClientKind ClientKind
	// ClientHost is the host of a metadata document client's ID, the part
	// the provider verified by fetching the document from it. Show it next
	// to ClientName. It is empty for other clients.
	ClientHost string
	// RedirectURI is where the approval goes, and RedirectHost its host
	// name. The consent page must show RedirectHost (MCP authorization,
	// "Localhost Redirect URI Risks").
	RedirectURI  string
	RedirectHost string
	// Resource is the URI of the resource the tokens are for, such as an
	// MCP server, and ResourceName its configured name. Both are empty
	// for a request without a resource.
	Resource     string
	ResourceName string
	// Scopes the application asks for. Approval grants only those the
	// approving session holds, and the OpenID Connect scopes: show
	// [AuthorizationRequest.Grantable] and [AuthorizationRequest.Withheld]
	// on the consent page, not Scopes.
	Scopes []string
	// Warnings are messages the consent page must show above the approve
	// button: WarningLoopback when the approval goes to a loopback
	// address.
	Warnings  []string
	CreatedAt time.Time
	// ExpiresAt is when the request stops working.
	ExpiresAt time.Time

	req *pendingRequest
}

// Grantable returns the scopes that approving as who grants: those of
// Scopes that who's session holds, and the OpenID Connect scopes.
func (r *AuthorizationRequest) Grantable(who auth.Principal) []string {
	return grantable(r.Scopes, who)
}

// Withheld returns the scopes the application asks for that approving as
// who doesn't grant, because who's session doesn't hold them. Show them
// on the consent page, so the person knows the application gets less
// than it asked for.
func (r *AuthorizationRequest) Withheld(who auth.Principal) []string {
	out := []string{}
	for _, s := range r.Scopes {
		if !isProtocolScope(s) && !who.Has(s) {
			out = append(out, s)
		}
	}
	return out
}

// LoginRequired reports whether who must sign in again before approving,
// because the client sent prompt=login or max_age. Send the user to sign
// in, then show the request again.
func (r *AuthorizationRequest) LoginRequired(who auth.Principal, now time.Time) bool {
	return r.req.loginRequired(who, now)
}

// errUnknownRequest is returned for a missing or expired request.
var errUnknownRequest = fmt.Errorf("%w: unknown or expired authorization request", auth.ErrNotFound)

func requestKey(id string) [32]byte { return sha256.Sum256([]byte(id)) }

// putRequest stores req and returns its ID.
func (p *Provider) putRequest(ctx context.Context, req *pendingRequest) (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", p.serverError(ctx, "reading randomness", err)
	}
	id := base64.RawURLEncoding.EncodeToString(b[:])
	if err := p.storeRequest(ctx, id, req, req.CreatedAt.Add(RequestTTL)); err != nil {
		return "", p.serverError(ctx, "storing an authorization request", err)
	}
	return id, nil
}

func (p *Provider) storeRequest(ctx context.Context, id string, req *pendingRequest, expires time.Time) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return p.factors.PutCeremony(ctx, auth.Ceremony{
		ID: requestKey(id), Kind: ceremonyRequest, Data: data, ExpiresAt: expires,
	})
}

// takeRequest consumes the request with the given ID.
func (p *Provider) takeRequest(ctx context.Context, id string) (*pendingRequest, auth.Ceremony, error) {
	c, err := p.factors.ConsumeCeremony(ctx, requestKey(id), p.rt.Now(), ceremonyRequest)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return nil, auth.Ceremony{}, errUnknownRequest
	case err != nil:
		return nil, auth.Ceremony{}, fmt.Errorf("oauth: reading an authorization request: %w", err)
	case c.Kind != ceremonyRequest:
		return nil, auth.Ceremony{}, errUnknownRequest
	}
	var req pendingRequest
	if err := json.Unmarshal(c.Data, &req); err != nil {
		return nil, auth.Ceremony{}, fmt.Errorf("oauth: decoding an authorization request: %w", err)
	}
	return &req, c, nil
}

// Authorization returns the pending authorization request with the given
// ID, for the interaction page. It returns an error matching
// auth.ErrNotFound when the request is unknown or expired.
func (p *Provider) Authorization(ctx context.Context, id string) (AuthorizationRequest, error) {
	req, c, err := p.takeRequest(ctx, id)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	// Reading doesn't finish the request: put it back until it expires.
	if err = p.storeRequest(ctx, id, req, c.ExpiresAt); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("oauth: storing an authorization request: %w", err)
	}
	cl, err := p.lookupClient(ctx, req.Client)
	switch {
	case errors.Is(err, errUnknownClient):
		return AuthorizationRequest{}, errUnknownRequest
	case err != nil:
		return AuthorizationRequest{}, fmt.Errorf("oauth: reading the request's client: %w", err)
	}
	out := AuthorizationRequest{
		ID: id, Client: cl.ID, ClientName: cl.Name, ClientKind: cl.Kind(), RedirectURI: req.RedirectURI,
		Resource: req.Resource, Scopes: slices.Clone(req.Scopes), CreatedAt: req.CreatedAt, ExpiresAt: c.ExpiresAt,
		req: req,
	}
	if u, err := url.Parse(req.RedirectURI); err == nil {
		out.RedirectHost = u.Hostname()
	}
	if cl.Kind() == ClientMetadataDocument {
		if u, err := url.Parse(cl.ID); err == nil {
			out.ClientHost = strings.ToLower(u.Hostname())
		}
	}
	if r := p.resources[req.Resource]; r != nil {
		out.ResourceName = r.Name
	}
	if isLoopbackRedirect(req.RedirectURI) {
		out.Warnings = append(out.Warnings, WarningLoopback)
	}
	return out, nil
}

// WarningLoopback is the warning for an approval that goes to a loopback
// address. Any program on the device can listen there, and a client ID
// metadata document can't prove which program asked, so the person must
// know that they started the connection on this device (MCP
// authorization, "Localhost Redirect URI Risks").
const WarningLoopback = "This app receives the approval on this device. Approve only if you started the connection here."

// isLoopbackRedirect reports whether a redirect URI goes to a loopback
// address on this device.
func isLoopbackRedirect(uri string) bool {
	u, err := url.Parse(uri)
	return err == nil && resourceuri.IsLoopbackHost(u.Hostname())
}

// Approve finishes an authorization request for the human behind who, and
// returns the URL to redirect the browser to, which carries the code. who
// must be a human session that authenticated within [ApproveFreshFor],
// and after the request began when the client asked for a new sign-in.
// Otherwise Approve returns auth.ErrStepUpRequired or ErrLoginRequired and
// the request stays pending.
//
// The code grants the requested scopes that who holds, and every OpenID
// Connect scope requested.
func (p *Provider) Approve(ctx context.Context, who auth.Principal, id string) (string, error) {
	if who.Kind != auth.SessionHuman || who.Session == "" {
		return "", fmt.Errorf("%w: only a human session can approve", auth.ErrInvalidInput)
	}
	req, c, err := p.takeRequest(ctx, id)
	if err != nil {
		return "", err
	}
	now := p.rt.Now()
	var stop error
	switch {
	case req.loginRequired(who, now):
		stop = ErrLoginRequired
	default:
		stop = p.svc.Require(ctx, who, NeedApprove)
	}
	if stop == nil {
		// Record the consent before the code exists; a store error fails
		// the approval.
		stop = p.svc.RecordConsent(ctx, who, auth.Consent{
			Client: req.Client, ClientKind: string(p.clientKind(req.Client)), RedirectURI: req.RedirectURI,
			Resource: req.Resource, Scopes: grantable(req.Scopes, who),
		})
	}
	if stop != nil {
		if err := p.storeRequest(ctx, id, req, c.ExpiresAt); err != nil {
			return "", fmt.Errorf("oauth: storing an authorization request: %w", err)
		}
		return "", stop
	}
	return p.issueCode(ctx, req, who)
}

// clientKind returns where a client came from, without fetching anything.
func (p *Provider) clientKind(id string) ClientKind {
	switch {
	case p.clients[id] != nil:
		return ClientConfigured
	case isDocumentURL(id):
		return ClientMetadataDocument
	default:
		return ClientRegistered
	}
}

// Deny finishes an authorization request that the user refused, and
// returns the URL to redirect the browser to, which tells the client.
func (p *Provider) Deny(ctx context.Context, id string) (string, error) {
	req, _, err := p.takeRequest(ctx, id)
	if err != nil {
		return "", err
	}
	return p.redirect(req, url.Values{"error": {"access_denied"}}), nil
}

// grantable returns the scopes in requested that who may grant: the ones
// it holds, and the OpenID Connect scopes.
func grantable(requested []string, who auth.Principal) []string {
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if isProtocolScope(s) || who.Has(s) {
			out = append(out, s)
		}
	}
	return out
}

// issueCode creates an authorization code for req and returns the
// redirect that delivers it.
func (p *Provider) issueCode(ctx context.Context, req *pendingRequest, who auth.Principal) (string, error) {
	code, err := token.Generate(rand.Reader, p.rt.Brand(), token.KindOAuthCode)
	if err != nil {
		return "", p.serverError(ctx, "generating a code", err)
	}
	data, err := json.Marshal(issuedCode{
		Client: req.Client, RedirectURI: req.RedirectURI, Scopes: grantable(req.Scopes, who), Nonce: req.Nonce,
		Challenge: req.Challenge, User: who.User, Session: who.Session, AuthenticatedAt: who.AuthenticatedAt,
		Methods: who.Methods, Resource: req.Resource,
	})
	if err != nil {
		return "", p.serverError(ctx, "encoding a code", err)
	}
	if err := p.factors.PutCeremony(ctx, auth.Ceremony{
		ID: token.Hash(code), Kind: ceremonyCode, User: who.User, Data: data, ExpiresAt: p.rt.Now().Add(CodeTTL),
	}); err != nil {
		return "", p.serverError(ctx, "storing a code", err)
	}
	return p.redirect(req, url.Values{"code": {code}}), nil
}

// redirect returns req's redirect URI with params, the state, and the
// issuer (RFC 9207) added to its query.
func (p *Provider) redirect(req *pendingRequest, params url.Values) string {
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		// zitadel/oidc validated it against the client's URIs.
		return req.RedirectURI
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	if req.State != "" {
		q.Set("state", req.State)
	}
	q.Set("iss", p.issuer.String())
	u.RawQuery = q.Encode()
	return u.String()
}

// consumeCode finishes an authorization code once.
func (p *Provider) consumeCode(ctx context.Context, code string) (*issuedCode, error) {
	if !p.parseCode(code, token.KindOAuthCode) {
		return nil, p.reject(ctx, ActionToken, auth.ReasonFactorUnknown, errInvalidGrant())
	}
	c, err := p.factors.ConsumeCeremony(ctx, token.Hash(code), p.rt.Now(), ceremonyCode)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return nil, p.reject(ctx, ActionToken, auth.ReasonCeremonyInvalid, errInvalidGrant())
	case err != nil:
		return nil, p.serverError(ctx, "reading a code", err)
	case c.Kind != ceremonyCode:
		return nil, p.reject(ctx, ActionToken, auth.ReasonCeremonyInvalid, errInvalidGrant())
	}
	var d issuedCode
	if err := json.Unmarshal(c.Data, &d); err != nil {
		return nil, p.serverError(ctx, "decoding a code", err)
	}
	return &d, nil
}

// reservedClaims can't be overridden by Config.Claims.
var reservedClaims = []string{"iss", "sub", "aud", "azp", "exp", "iat", "auth_time", "nonce", "at_hash", "nbf", "jti"}

func (p *Provider) userClaims(ctx context.Context, u auth.UserID, scopes []string) (map[string]any, error) {
	out := map[string]any{}
	if p.cfg.Claims == nil {
		return out, nil
	}
	extra, err := p.cfg.Claims(ctx, u, scopes)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		if !slices.Contains(reservedClaims, k) {
			out[k] = v
		}
	}
	return out, nil
}

// idToken signs an ID token for the access token access.
func (p *Provider) idToken(c *client, pr auth.Principal, access auth.Token, nonce string) (string, error) {
	// Scope claims such as email come from userinfo: the code flow issues
	// an access token, so ID tokens carry only the standard claims
	// (OpenID Connect Core, section 5.4).
	claims := map[string]any{}
	atHash, err := oidc.ClaimHash(access.Reveal(), p.alg)
	if err != nil {
		return "", err
	}
	now := p.rt.Now()
	claims["iss"] = p.issuer.String()
	claims["sub"] = string(pr.User)
	claims["aud"] = []string{c.ID}
	claims["azp"] = c.ID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(IDTokenTTL).Unix()
	claims["auth_time"] = pr.AuthenticatedAt.Unix()
	claims["at_hash"] = atHash
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return signJWT(claims, p.signer)
}
