package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/internal/token"
)

// server implements zitadel/oidc's op.Server. zitadel/oidc parses and
// validates each request; server decides it.
type server struct {
	op.UnimplementedServer
	p *Provider
}

// maxAgeLimit caps max_age at about 68 years, so it fits any integer.
const maxAgeLimit = 1<<31 - 1

// clientOf returns the client that VerifyClient or VerifyAuthRequest
// found.
func clientOf(c op.Client) (*client, error) {
	cl, ok := c.(*client)
	if !ok {
		return nil, errInvalidClient()
	}
	return cl, nil
}

// noStore returns a token endpoint response that caches mustn't keep
// (RFC 6749, section 5.1).
func noStore(data any) *op.Response {
	resp := op.NewResponse(data)
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Pragma", "no-cache")
	return resp
}

// tokenResponse is the response of the token endpoint (RFC 6749, section
// 5.1, and OpenID Connect Core, section 3.1.3.3).
type tokenResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	Scope           string `json:"scope"`
	IDToken         string `json:"id_token,omitempty"`
}

// Errors that every failure of a kind returns, so responses don't say why.
func errInvalidGrant() *oidc.Error {
	return oidc.ErrInvalidGrant().WithDescription("the grant is invalid or expired")
}

func errInvalidClient() error {
	return op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
}

func errInvalidToken() error {
	return op.NewStatusError(&oidc.Error{ErrorType: "invalid_token", Description: "the token is invalid or expired"},
		http.StatusUnauthorized)
}

// serverError logs err and returns a response that hides it.
func (p *Provider) serverError(ctx context.Context, what string, err error) error {
	p.rt.Logger().LogAttrs(ctx, slog.LevelError, "oauth request failed",
		slog.String("op", what), slog.String("error", err.Error()))
	return op.NewStatusError(oidc.ErrServerError().WithDescription("the server is temporarily unavailable"),
		http.StatusServiceUnavailable)
}

// allow asks the limiter whether an attempt may proceed.
func (p *Provider) allow(ctx context.Context, action string, user auth.UserID) error {
	err := p.rt.Allow(ctx, action, user)
	switch {
	case errors.Is(err, auth.ErrThrottled):
		return op.NewStatusError(oidc.ErrInvalidRequest().WithDescription("too many attempts; retry later"),
			http.StatusTooManyRequests)
	case err != nil:
		return p.serverError(ctx, "rate limiter", err)
	}
	return nil
}

// reject reports a failed attempt, which the service audits, and returns
// resp.
func (p *Provider) reject(ctx context.Context, action string, reason auth.Reason, resp error) error {
	p.rt.Report(ctx, action, "", auth.RejectFactor(reason))
	return resp
}

// VerifyClient authenticates the client of a request.
func (s *server) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	p := s.p
	action := ActionToken
	switch r.URL.Path {
	case PathDeviceCode:
		action = ActionDeviceCode
	case PathRevoke:
		action = ActionRevoke
	}
	// Devices poll every few seconds for minutes, and a public client has
	// no secret to guess: the device code authenticates its polls, so
	// they aren't rate-limited. Every other request is, including one that
	// sends the device grant type to another endpoint.
	c := p.clients[r.Data.ClientID]
	poll := r.URL.Path == PathToken && r.Form.Get("grant_type") == string(GrantDeviceCode) && c != nil && c.public()
	if !poll {
		if err := p.allow(ctx, action, ""); err != nil {
			return nil, err
		}
	}
	return p.verifyClient(ctx, action, r.Data)
}

func (p *Provider) verifyClient(ctx context.Context, action string, cc *op.ClientCredentials) (*client, error) {
	c, err := p.lookupClient(ctx, cc.ClientID)
	switch {
	case errors.Is(err, errClientUnavailable):
		// A transient failure isn't the client's fault (CIMD draft, section
		// 6.1): answer 503 so it retries.
		return nil, p.serverError(ctx, "fetching a client metadata document", err)
	case err != nil:
		return nil, p.reject(ctx, action, auth.ReasonFactorUnknown, errInvalidClient())
	case cc.ClientAssertion != "":
		// private_key_jwt isn't supported.
		return nil, p.reject(ctx, action, auth.ReasonFactorInvalid, errInvalidClient())
	case c.public():
		return c, nil
	}
	got := HashSecret(cc.ClientSecret)
	match := 0
	for _, h := range c.SecretHashes {
		match |= subtle.ConstantTimeCompare(got[:], h[:])
	}
	if cc.ClientSecret == "" || match != 1 {
		return nil, p.reject(ctx, action, auth.ReasonFactorInvalid, errInvalidClient())
	}
	return c, nil
}

// Discovery serves the OpenID Connect discovery document.
func (s *server) Discovery(context.Context, *op.Request[struct{}]) (*op.Response, error) {
	return op.NewResponse(s.p.metadata()), nil
}

// withMetadata serves the discovery document at PathMetadata too (RFC
// 8414). The issuer has no path, so both are root URIs.
func (p *Provider) withMetadata(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == PathRegister && p.registrationOn() {
			p.serveRegister(w, r)
			return
		}
		if r.URL.Path != PathMetadata {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := json.Marshal(p.metadata())
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_, _ = w.Write(body) //nolint:errcheck // the client left
	})
}

// metadata is the provider's metadata document, for OpenID Connect
// discovery and RFC 8414 alike.
func (p *Provider) metadata() map[string]any {
	doc := map[string]any{
		"issuer":                        p.issuer.String(),
		"authorization_endpoint":        p.url(PathAuthorize),
		"token_endpoint":                p.url(PathToken),
		"device_authorization_endpoint": p.url(PathDeviceCode),
		"userinfo_endpoint":             p.url(PathUserinfo),
		"revocation_endpoint":           p.url(PathRevoke),
		"introspection_endpoint":        p.url(PathIntrospect),
		"jwks_uri":                      p.url(PathKeys),
		"scopes_supported":              protocolScopes,
		"response_types_supported":      []string{"code"},
		"response_modes_supported":      []string{"query"},
		"grant_types_supported": []GrantType{
			GrantAuthorizationCode, GrantRefreshToken, GrantDeviceCode, GrantTokenExchange,
		},
		"subject_types_supported":                       []string{"public"},
		"id_token_signing_alg_values_supported":         []string{string(p.alg)},
		"token_endpoint_auth_methods_supported":         []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint_auth_methods_supported":    []string{"client_secret_basic", "client_secret_post", "none"},
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":              []string{"S256"},
		"claims_supported":                              []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "azp"},
		"claims_parameter_supported":                    false,
		"request_parameter_supported":                   false,
		"request_uri_parameter_supported":               false,
		// Every authorization response carries iss (RFC 9207), errors
		// included: errorPages adds it to the ones zitadel/oidc redirects.
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          p.cimdSupported(),
		"prompt_values_supported":                        []string{"none", "login", "consent"},
		"require_pushed_authorization_requests":          false,
		"backchannel_logout_supported":                   false,
		"frontchannel_logout_supported":                  false,
		"tls_client_certificate_bound_access_tokens":     false,
	}
	if p.cfg.DPoP != nil {
		doc["dpop_signing_alg_values_supported"] = strings.Fields(dpop.Algorithms)
	}
	if p.registrationOn() {
		doc["registration_endpoint"] = p.url(PathRegister)
	}
	return doc
}

// Keys serves the public keys that verify ID tokens.
func (s *server) Keys(context.Context, *op.Request[struct{}]) (*op.Response, error) {
	resp := op.NewResponse(s.p.keys)
	resp.Header.Set("Cache-Control", "max-age=300")
	return resp, nil
}

// VerifyAuthRequest finds the client of an authorization request.
// Failures here are shown to the user, not redirected, because the
// redirect URI isn't verified yet.
func (s *server) VerifyAuthRequest(ctx context.Context, r *op.Request[oidc.AuthRequest]) (*op.ClientRequest[oidc.AuthRequest], error) {
	c, err := s.p.lookupClient(ctx, r.Data.ClientID)
	switch {
	case errors.Is(err, errClientUnavailable):
		s.p.rt.Logger().LogAttrs(ctx, slog.LevelWarn, "client metadata document unavailable",
			slog.String("client", r.Data.ClientID), slog.String("error", err.Error()))
		return nil, op.NewStatusError(oidc.ErrServerError().
			WithDescription("the application's details can't be fetched right now; try again later"),
			http.StatusServiceUnavailable)
	case err != nil:
		return nil, oidc.ErrInvalidRequest().WithDescription("unknown client")
	case !c.allows(GrantAuthorizationCode):
		return nil, oidc.ErrUnauthorizedClient().WithDescription("the client may not use the authorization code flow")
	case c.dynamic() && !redirectMatches(c.Client.RedirectURIs, r.Data.RedirectURI):
		// zitadel/oidc checks redirect URIs too, but its loopback match
		// ignores the host. Dynamic clients get the strict check, and a
		// mismatch is never redirected.
		return nil, oidc.ErrInvalidRequestRedirectURI().
			WithDescription("the redirect_uri isn't one the application registered")
	}
	return &op.ClientRequest[oidc.AuthRequest]{Request: r, Client: c}, nil
}

// Authorize starts an authorization request whose client and redirect URI
// zitadel/oidc has verified. Errors are redirected to the client.
func (s *server) Authorize(ctx context.Context, cr *op.ClientRequest[oidc.AuthRequest]) (*op.Redirect, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	ar := cr.Data
	switch {
	case ar.RequestParam != "":
		// Rejected here, after the redirect URI is verified, so the client
		// learns it (OpenID Connect Core, section 6.1).
		return nil, oidc.ErrRequestNotSupported()
	case ar.ResponseMode != "" && ar.ResponseMode != "query":
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_mode=query is supported")
	case ar.CodeChallenge == "" && c.public():
		return nil, oidc.ErrInvalidRequest().WithDescription("public clients must use PKCE")
	case ar.CodeChallenge != "" && ar.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	res, err := p.requestedResource(cr.Form["resource"])
	switch {
	case err != nil:
		return nil, err
	case res == nil && c.dynamic():
		// A client the application didn't configure gets tokens only for a
		// registered resource, never for the application itself.
		return nil, oidc.ErrInvalidTarget().WithDescription("this client must name a resource")
	}
	now := p.rt.Now()
	req := pendingRequest{
		Client: c.ID, RedirectURI: ar.RedirectURI, Scopes: narrowToResource(c.narrow(ar.Scopes), res), State: ar.State,
		Nonce: ar.Nonce, Challenge: ar.CodeChallenge, Prompt: ar.Prompt, CreatedAt: now,
	}
	if res != nil {
		req.Resource = res.URI
	}
	if ar.MaxAge != nil {
		age := int64(maxAgeLimit)
		if *ar.MaxAge < maxAgeLimit {
			age = int64(*ar.MaxAge)
		}
		req.MaxAge = &age
	}
	return p.authorize(ctx, c, &req, ar.Prompt)
}

// authorize issues a code at once when the user is ready and the client
// needs no consent, and otherwise sends the user to the interaction page.
func (p *Provider) authorize(ctx context.Context, c *client, req *pendingRequest, prompt []string) (*op.Redirect, error) {
	now := req.CreatedAt
	who, signedIn := auth.FromContext(ctx)
	signedIn = signedIn && who.Kind == auth.SessionHuman
	ready := signedIn && !req.loginRequired(who, now) && p.svc.Meets(ctx, who, NeedApprove)
	// Only a configured first-party client skips the consent page, and
	// never with a loopback redirect, which any program on the device can
	// receive (localhost impersonation).
	skipsConsent := c.FirstParty && !c.dynamic() && !isLoopbackRedirect(req.RedirectURI)
	if slices.Contains(prompt, oidc.PromptNone) {
		switch {
		case !ready:
			return nil, oidc.ErrLoginRequired()
		case !skipsConsent:
			return nil, &oidc.Error{ErrorType: "consent_required", Description: "the user must consent"}
		}
	}
	if ready && skipsConsent && !slices.Contains(prompt, oidc.PromptConsent) {
		to, err := p.issueCode(ctx, req, who)
		if err != nil {
			return nil, err
		}
		return op.NewRedirect(to), nil
	}
	id, err := p.putRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	return op.NewRedirect(interactionURL(p.cfg.Interaction, id)), nil
}

func interactionURL(base, id string) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "request=" + id
}

// CodeExchange exchanges an authorization code for tokens.
func (s *server) CodeExchange(ctx context.Context, cr *op.ClientRequest[oidc.AccessTokenRequest]) (*op.Response, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	d, err := p.consumeCode(ctx, cr.Data.Code)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Client != c.ID || d.RedirectURI != cr.Data.RedirectURI:
		return nil, p.reject(ctx, ActionToken, auth.ReasonCeremonyInvalid, errInvalidGrant())
	case d.Challenge == "" && cr.Data.CodeVerifier != "":
		return nil, p.reject(ctx, ActionToken, auth.ReasonCeremonyInvalid, errInvalidGrant())
	case d.Challenge != "" && op.AuthorizeCodeChallenge(cr.Data.CodeVerifier,
		&oidc.CodeChallenge{Challenge: d.Challenge, Method: oidc.CodeChallengeMethodS256}) != nil:
		return nil, p.reject(ctx, ActionToken, auth.ReasonFactorInvalid, errInvalidGrant())
	}
	// The token request may repeat the code's resource, never change it: a
	// code without a resource can't gain one (RFC 8707, section 2.2).
	if values := cr.Form["resource"]; len(values) > 0 {
		res, resErr := p.requestedResource(values)
		if resErr != nil || res.URI != d.Resource {
			return nil, p.reject(ctx, ActionToken, auth.ReasonAudienceMismatch, errInvalidTarget())
		}
	}
	owner := auth.Principal{
		Kind: auth.SessionHuman, User: d.User, Session: d.Session, Scopes: d.Scopes,
		AuthenticatedAt: d.AuthenticatedAt, Methods: d.Methods,
	}
	resp, err := p.issue(ctx, c, owner, d.Scopes, d.Nonce, d.Resource)
	if err != nil {
		return nil, err
	}
	p.rt.Report(ctx, ActionToken, "", nil)
	return noStore(resp), nil
}

// issue grants tokens to c and builds the token response.
func (p *Provider) issue(
	ctx context.Context, c *client, owner auth.Principal, scopes []string, nonce, resource string,
) (*tokenResponse, error) {
	g, err := p.svc.Grant(ctx, owner, auth.GrantSpec{
		Client: c.ID, Scopes: scopes, AccessTTL: c.AccessTTL, Refresh: c.Refresh && c.allows(GrantRefreshToken),
		Resource: resource,
	})
	switch {
	case errors.Is(err, auth.ErrStepUpRequired), errors.Is(err, auth.ErrScopeExceeded),
		errors.Is(err, auth.ErrInvalidInput), errors.Is(err, auth.ErrParentInactive):
		return nil, p.reject(ctx, ActionToken, auth.ReasonCeremonyInvalid, errInvalidGrant())
	case err != nil:
		return nil, p.serverError(ctx, "issuing tokens", err)
	}
	return p.tokenResponse(ctx, c, g, nonce)
}

func (p *Provider) tokenResponse(ctx context.Context, c *client, g auth.Grant, nonce string) (*tokenResponse, error) {
	pr := g.Principal
	resp := &tokenResponse{
		AccessToken: g.Access.Reveal(), TokenType: "Bearer", RefreshToken: g.Refresh.Reveal(),
		ExpiresIn: int64(pr.ExpiresAt.Sub(p.rt.Now()) / time.Second), Scope: strings.Join(pr.Scopes, " "),
	}
	if pr.Has(ScopeOpenID) {
		id, err := p.idToken(c, pr, g.Access, nonce)
		if err != nil {
			return nil, p.serverError(ctx, "signing an ID token", err)
		}
		resp.IDToken = id
	}
	return resp, nil
}

// RefreshToken exchanges a refresh token for new tokens.
func (s *server) RefreshToken(ctx context.Context, cr *op.ClientRequest[oidc.RefreshTokenRequest]) (*op.Response, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	res, err := p.requestedResource(cr.Form["resource"])
	if err != nil {
		return nil, err
	}
	spec := auth.GrantSpec{Client: c.ID, Scopes: cr.Data.Scopes, AccessTTL: c.AccessTTL}
	if res != nil {
		spec.Resource = res.URI
	}
	g, err := p.svc.RefreshGrant(ctx, cr.Data.RefreshToken, spec)
	switch {
	case errors.Is(err, auth.ErrResourceMismatch):
		p.rt.Report(ctx, ActionToken, "", err)
		return nil, errInvalidTarget()
	case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, auth.ErrRotateConflict):
		// The service already recorded why; this tells the limiter.
		p.rt.Report(ctx, ActionToken, "", err)
		return nil, errInvalidGrant()
	case errors.Is(err, auth.ErrScopeExceeded), errors.Is(err, auth.ErrInvalidInput):
		return nil, oidc.ErrInvalidScope().WithDescription("the scope exceeds the grant")
	case err != nil:
		return nil, p.serverError(ctx, "refreshing tokens", err)
	}
	p.rt.Report(ctx, ActionToken, "", nil)
	resp, err := p.tokenResponse(ctx, c, g, "")
	if err != nil {
		return nil, err
	}
	return noStore(resp), nil
}

// TokenExchange exchanges any token for a narrower agent session token
// (RFC 8693), with Service.Delegate.
func (s *server) TokenExchange(ctx context.Context, cr *op.ClientRequest[oidc.TokenExchangeRequest]) (*op.Response, error) {
	p := s.p
	req := cr.Data
	switch {
	case req.ActorToken != "":
		return nil, oidc.ErrInvalidRequest().WithDescription("actor_token isn't supported")
	case req.SubjectTokenType != oidc.AccessTokenType:
		return nil, oidc.ErrInvalidRequest().WithDescription("subject_token_type must be an access token")
	case req.RequestedTokenType != "" && req.RequestedTokenType != oidc.AccessTokenType:
		return nil, oidc.ErrInvalidRequest().WithDescription("requested_token_type must be an access token")
	case len(req.Audience) > 1 || len(req.Resource) > 0:
		return nil, oidc.ErrInvalidTarget().WithDescription("name one agent in audience, and no resource")
	}
	ctx, jkt := p.exchangeProof(ctx, cr.Request)
	subject, err := p.svc.Authenticate(ctx, req.SubjectToken)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		p.rt.Report(ctx, ActionToken, "", err)
		return nil, errInvalidGrant()
	case err != nil:
		return nil, p.serverError(ctx, "authenticating a subject token", err)
	case subject.Resource != "":
		// A token for a resource works only there; exchanging it would
		// carry it elsewhere (invariant 158).
		return nil, p.reject(ctx, ActionToken, auth.ReasonAudienceMismatch, errInvalidGrant())
	}
	var agent auth.AgentID
	if len(req.Audience) == 1 {
		agent = auth.AgentID(req.Audience[0])
	}
	scopes := []string(req.Scopes)
	if len(scopes) == 0 {
		scopes = subject.Scopes
	}
	tok, pr, err := p.svc.Delegate(ctx, subject, auth.DelegateSpec{Agent: agent, Scopes: scopes, KeyThumbprint: jkt})
	if err != nil {
		return nil, p.delegateError(ctx, err)
	}
	p.rt.Report(ctx, ActionToken, "", nil)
	return noStore(&tokenResponse{
		AccessToken: tok.Reveal(), IssuedTokenType: string(oidc.AccessTokenType), TokenType: tokenType(pr),
		ExpiresIn: int64(pr.ExpiresAt.Sub(p.rt.Now()) / time.Second), Scope: strings.Join(pr.Scopes, " "),
	}), nil
}

// delegateError maps a failed Delegate in a token exchange to its OAuth
// error.
func (p *Provider) delegateError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, auth.ErrKeyRequired):
		return oidc.ErrInvalidRequest().WithDescription("a DPoP proof is required")
	case errors.Is(err, auth.ErrScopeExceeded):
		return oidc.ErrInvalidScope().WithDescription("the scope exceeds what the subject or the agent holds")
	case errors.Is(err, auth.ErrQuotaExceeded):
		return oidc.ErrInvalidRequest().WithDescription("the agent or its human is over quota")
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, auth.ErrNotAgentOwner),
		errors.Is(err, auth.ErrAgentInactive), errors.Is(err, auth.ErrInvalidInput):
		return oidc.ErrInvalidTarget().WithDescription("the audience isn't an agent the subject may delegate to")
	case errors.Is(err, auth.ErrDepthExceeded), errors.Is(err, auth.ErrParentInactive),
		errors.Is(err, auth.ErrExpiryExceeded):
		return errInvalidGrant()
	}
	return p.serverError(ctx, "delegating", err)
}

// exchangeProof returns ctx with the DPoP proof of a token exchange
// request, if it carries one and the provider checks them, and the
// thumbprint of the proof's key to bind the issued token to. The service
// checks the proof against the subject token, and spends it, when it
// authenticates the subject: a bound subject needs a proof from its own
// key that covers it with ath, and an unbound one takes any valid proof.
func (p *Provider) exchangeProof(ctx context.Context, r *op.Request[oidc.TokenExchangeRequest]) (proofCtx context.Context, jkt string) {
	values := r.Header.Values(dpop.Header)
	if p.cfg.DPoP == nil || len(values) == 0 {
		return ctx, ""
	}
	target := &url.URL{Scheme: p.issuer.Scheme, Host: p.issuer.Host, Path: PathToken}
	kp := p.cfg.DPoP.KeyProof(values, r.Method, target, "")
	kp.AllowUnbound = true
	return auth.WithKeyProof(ctx, kp), kp.Thumbprint
}

// tokenType is the token_type of an access token: "DPoP" for one bound
// to a key, as RFC 9449 requires, or "Bearer".
func tokenType(p auth.Principal) string {
	if p.KeyThumbprint != "" {
		return dpop.Scheme
	}
	return "Bearer"
}

// introspection is an RFC 7662 response.
type introspection struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Sub       string `json:"sub,omitempty"`
	Iss       string `json:"iss,omitempty"`
	// Aud is the resource (RFC 8707) the token was issued for, if any.
	Aud string `json:"aud,omitempty"`
	Act any    `json:"act,omitempty"`
	// Cnf holds the jkt of a token bound to a key (RFC 9449, section 6.2).
	Cnf *confirmation `json:"cnf,omitempty"`
}

// confirmation is the cnf member of a bound token's introspection.
type confirmation struct {
	JKT string `json:"jkt"`
}

// Introspect reports whether a token is active. Only confidential clients
// may introspect.
func (s *server) Introspect(ctx context.Context, r *op.Request[op.IntrospectionRequest]) (*op.Response, error) {
	p := s.p
	if err := p.allow(ctx, ActionIntrospect, ""); err != nil {
		return nil, err
	}
	c, err := p.verifyClient(ctx, ActionIntrospect, r.Data.ClientCredentials)
	if err != nil {
		return nil, err
	}
	if c.public() {
		return nil, errInvalidClient()
	}
	pr, err := p.svc.Inspect(ctx, r.Data.Token)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return noStore(introspection{Active: false}), nil
	case err != nil:
		return nil, p.serverError(ctx, "introspecting a token", err)
	}
	out := introspection{
		Active: true, Scope: strings.Join(pr.Scopes, " "), ClientID: pr.Client, TokenType: "Bearer",
		Exp: pr.ExpiresAt.Unix(), Sub: string(pr.User), Iss: p.issuer.String(), Aud: pr.Resource,
	}
	if pr.Kind == auth.SessionRefresh {
		out.TokenType = "refresh_token"
	}
	if pr.IsAgent() {
		out.Act = map[string]string{"sub": string(pr.Agent)}
	}
	if pr.KeyThumbprint != "" {
		out.TokenType, out.Cnf = tokenType(pr), &confirmation{JKT: pr.KeyThumbprint}
	}
	return noStore(out), nil
}

// UserInfo returns the claims of the user behind an OAuth access token
// that holds the openid scope.
func (s *server) UserInfo(ctx context.Context, r *op.Request[oidc.UserInfoRequest]) (*op.Response, error) {
	p := s.p
	pr, err := p.svc.Authenticate(ctx, r.Data.AccessToken)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return nil, errInvalidToken()
	case err != nil:
		return nil, p.serverError(ctx, "authenticating a userinfo request", err)
	case pr.Kind != auth.SessionOAuth || !pr.Has(ScopeOpenID) || pr.Resource != "":
		// A token for a resource is for that resource, not userinfo.
		return nil, errInvalidToken()
	}
	claims, err := p.userClaims(ctx, pr.User, pr.Scopes)
	if err != nil {
		return nil, p.serverError(ctx, "reading claims", err)
	}
	claims["sub"] = string(pr.User)
	return op.NewResponse(claims), nil
}

// Revocation revokes a token and every token delegated from it (RFC
// 7009). OAuth tokens can be revoked only by their client; unknown tokens
// succeed, as the RFC requires.
func (s *server) Revocation(ctx context.Context, cr *op.ClientRequest[oidc.RevocationRequest]) (*op.Response, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	pr, err := p.svc.Inspect(ctx, cr.Data.Token)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return op.NewResponse(struct{}{}), nil
	case err != nil:
		return nil, p.serverError(ctx, "inspecting a token to revoke", err)
	case pr.Client != "" && pr.Client != c.ID:
		return op.NewResponse(struct{}{}), nil
	}
	if err := p.svc.Revoke(ctx, pr.Session); err != nil && !errors.Is(err, auth.ErrNotFound) {
		return nil, p.serverError(ctx, "revoking a token", err)
	}
	return op.NewResponse(struct{}{}), nil
}

// The methods below adapt client to zitadel/oidc's op.Client.

func (c *client) GetID() string { return c.ID }

func (c *client) RedirectURIs() []string { return c.Client.RedirectURIs }

func (*client) PostLogoutRedirectURIs() []string { return nil }

func (c *client) ApplicationType() op.ApplicationType {
	switch {
	case c.Native:
		return op.ApplicationTypeNative
	case c.public():
		return op.ApplicationTypeUserAgent
	default:
		return op.ApplicationTypeWeb
	}
}

func (c *client) AuthMethod() oidc.AuthMethod {
	if c.public() {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}

func (c *client) ResponseTypes() []oidc.ResponseType {
	if c.allows(GrantAuthorizationCode) {
		return []oidc.ResponseType{oidc.ResponseTypeCode}
	}
	return nil
}

func (c *client) GrantTypes() []oidc.GrantType {
	out := make([]oidc.GrantType, 0, len(c.Grants))
	for _, g := range c.Grants {
		out = append(out, oidc.GrantType(g))
	}
	return out
}

func (*client) LoginURL(string) string { return "" }

func (*client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }

func (*client) IDTokenLifetime() time.Duration { return IDTokenTTL }

func (*client) DevMode() bool { return false }

//nolint:revive // the name comes from op.Client.
func (*client) RestrictAdditionalIdTokenScopes() func([]string) []string { return nil }

func (*client) RestrictAdditionalAccessTokenScopes() func([]string) []string { return nil }

func (c *client) IsScopeAllowed(scope string) bool { return c.allowed(scope) }

func (*client) IDTokenUserinfoClaimsAssertion() bool { return false }

func (*client) ClockSkew() time.Duration { return 0 }

// parseCode checks the format of an authorization or device code.
func (p *Provider) parseCode(raw string, kind token.Kind) bool {
	k, err := token.Parse(raw, p.rt.Brand())
	return err == nil && k == kind
}
