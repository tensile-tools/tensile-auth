// Package authhttp connects an [auth.Service] to net/http.
//
// [Middleware] reads a credential from the request, authenticates it and
// stores the [auth.Principal] in the request context. It accepts, in order:
//
//   - Authorization: Bearer <token>
//   - Authorization: DPoP <token>, with a proof of possession in the DPoP
//     header (RFC 9449), only with [WithDPoP]
//   - Authorization: token <token> (what the gh CLI sends)
//   - Authorization: Basic with the token as the password (git over HTTPS),
//     only with [WithBasicPassword]
//   - the session cookie set by [SetCookie]
//
// Requests without a credential pass through anonymously; use [Require] or
// [RequireScope] to demand one. Requests with a header credential that
// does not work get a 401, and every cause of failure produces the same
// response. A session cookie that does not work, for example because the
// session was revoked or has expired, is cleared and the request passes
// through anonymously, so a browser holding a stale cookie can still reach
// the sign-in page. The service still records the rejected token.
//
// Cookie-authenticated requests with unsafe methods must pass
// http.CrossOriginProtection, and only human session tokens are accepted
// from cookies: never agent tokens, personal access tokens, or OAuth
// tokens. Bearer requests are not affected by either rule. A session that
// [Bridge] started never authenticates here, from a cookie or a header.
//
// A token bound to a key (see [auth.DelegateSpec]) works only with the
// DPoP scheme and a valid proof from its key. Sent as a Bearer token, or
// with a missing, invalid, replayed, or foreign proof, it fails with the
// same 401 as any other rejected token, and the service records the
// reason. A token that isn't bound is rejected with the DPoP scheme.
//
// With [WithScopesHeader], authenticated responses carry the principal's
// scopes in X-OAuth-Scopes, as GitHub's API does; the gh CLI reads it.
//
// Every rejection is audited. The service records rejected tokens, and the
// requests that [Middleware], [RequireScope], and [RequireFresh] refuse
// are recorded as access_denied events, with the method and path as the
// action. [Require] and the Require functions record only behind
// Middleware, which tells them the service.
package authhttp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
)

// CookieName is the session cookie. The __Host- prefix makes browsers
// require Secure, Path=/ and no Domain attribute.
const CookieName = "__Host-session"

// Reasons recorded when a token other than a human session token arrives
// in the session cookie.
const (
	ReasonAgentCookie    auth.Reason = "agent_token_in_cookie"
	ReasonAppTokenCookie auth.Reason = "app_token_in_cookie" //nolint:gosec // G101: a reason, not a credential
)

// ReasonDeviceExpired is recorded for a device-bound session's cookie used
// after its short lifetime, which its own browser would have renewed.
const ReasonDeviceExpired auth.Reason = "device_bound_expired"

// ReasonDPoPDisabled is recorded for a token sent with the DPoP scheme to
// middleware without [WithDPoP].
const ReasonDPoPDisabled auth.Reason = "dpop_disabled"

// ScopesHeader is the response header that [WithScopesHeader] sets.
const ScopesHeader = "X-Oauth-Scopes"

type serviceKey struct{}

// deny records an access_denied event for r, if Middleware ran.
func deny(r *http.Request, p auth.Principal, reason auth.Reason) {
	if svc, ok := r.Context().Value(serviceKey{}).(*auth.Service); ok {
		svc.RecordAccessDenied(r.Context(), p, action(r), reason)
	}
}

// action names a request for the audit log: the ServeMux pattern that
// matched it when there is one, which has few values, or else the method
// and path. The service cuts it to 128 bytes.
func action(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	method := r.Method
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions:
	default:
		method = "OTHER"
	}
	return method + " " + r.URL.Path
}

// Option configures [Middleware].
type Option func(*config)

type config struct {
	basic   bool
	scopes  bool
	realm   string
	log     *slog.Logger
	origin  *http.CrossOriginProtection
	dpop    *dpop.Verifier
	stepUp  string
	problem func(http.ResponseWriter, *http.Request, auth.Problem)
	client  func(*http.Request) string
	admin   string
	origins []string
	rotate  time.Duration
	approve string
	// svcApprove is the service's approval URL, from auth.WithApprovalURL.
	svcApprove string
	// signIn and signInFirst are from WithSignInPage.
	signIn      string
	signInFirst []string
	// approvalWait caps Approvable's wait when approvalWaitSet is true.
	approvalWait    time.Duration
	approvalWaitSet bool
	fresh           time.Duration
	device          *deviceBound
	// resources lists the resources whose tokens this middleware accepts.
	resources []string
}

type configKey struct{}

// configFrom returns the config Middleware stored in r's context, or the
// defaults.
func configFrom(r *http.Request) *config {
	if c, ok := r.Context().Value(configKey{}).(*config); ok {
		return c
	}
	return &defaultConfig
}

var defaultConfig = newConfig()

func newConfig() config {
	return config{realm: "api", log: slog.New(slog.DiscardHandler), origin: http.NewCrossOriginProtection()}
}

// configFor returns the default config for svc: it logs to the service's
// logger, which [WithLogger] replaces.
func configFor(svc *auth.Service) config {
	c := newConfig()
	if svc != nil {
		c.log = svc.Runtime().Logger()
		c.svcApprove = svc.Runtime().ApprovalURL()
	}
	return c
}

// WithResource accepts OAuth tokens issued for the given resources (RFC
// 8707), such as an API that is itself a registered resource. Without it,
// Middleware refuses every token bound to a resource with 401, so a token
// a client got for an MCP server can't call the application's own API.
// Give the resource's URI exactly as auth.Principal.Resource holds it.
//
// To serve an MCP server in the same process as an application that uses
// a [Mux], route the MCP path to the MCP handler, for example one that
// mcpauth protects, beside the Mux rather than through it:
//
//	root := http.NewServeMux()
//	protector.Register(root, "/mcp", server, nil)
//	root.Handle("/", mux)
//
// The Mux then still refuses MCP tokens on the application's routes. Pass
// the MCP resource to WithResource only when the application's own routes
// should accept those tokens too, within their scopes. A refusal of a
// token bound to a resource that WithResource doesn't list says so in its
// detail, and logs a warning with the resource to [WithLogger].
func WithResource(uris ...string) Option {
	return func(c *config) { c.resources = append(c.resources, uris...) }
}

// WithBasicPassword accepts the token as the password of HTTP Basic auth,
// which is how git sends credentials over HTTPS. The username is ignored.
func WithBasicPassword() Option { return func(c *config) { c.basic = true } }

// WithScopesHeader sets the X-OAuth-Scopes response header on every
// authenticated request to the principal's scopes, separated by ", ". The
// gh CLI reads it to check a token's scopes.
func WithScopesHeader() Option { return func(c *config) { c.scopes = true } }

// WithDPoP accepts tokens with the DPoP scheme, checking their proofs
// with v. Tokens bound to a key need it; without it, they never
// authenticate. Every 401 then also offers the DPoP scheme in
// WWW-Authenticate.
func WithDPoP(v *dpop.Verifier) Option { return func(c *config) { c.dpop = v } }

// WithStepUpURL sets the URL that challenges name as the place to begin a
// step-up, for example "/auth/step-up". Clients read it from
// challenge.begin.
func WithStepUpURL(u string) Option { return func(c *config) { c.stepUp = u } }

// WithProblemWriter replaces how problems are written, for example to wrap
// them in an application's own error envelope. The function must write
// the status and body. [WriteProblem] still sets WWW-Authenticate and
// Retry-After first.
func WithProblemWriter(f func(http.ResponseWriter, *http.Request, auth.Problem)) Option {
	return func(c *config) { c.problem = f }
}

// WithRealm sets the realm in WWW-Authenticate challenges. Default "api".
func WithRealm(realm string) Option { return func(c *config) { c.realm = realm } }

// WithLogger sets the logger for server errors, such as a store failure
// or an error that [Error] answers with 500, and for warnings, such as a
// token refused for its resource. The default is the logger of the
// service passed to [Middleware] or [NewMux], which auth.WithLogger sets.
func WithLogger(l *slog.Logger) Option { return func(c *config) { c.log = l } }

// WithCrossOriginProtection replaces the default http.CrossOriginProtection
// applied to cookie-authenticated unsafe requests, for example to add
// trusted origins.
func WithCrossOriginProtection(p *http.CrossOriginProtection) Option {
	return func(c *config) { c.origin = p }
}

type source uint8

const (
	sourceNone source = iota
	sourceHeader
	sourceCookie
	// sourceDPoP is an Authorization header with the DPoP scheme.
	sourceDPoP
)

// Middleware authenticates requests with svc. See the package documentation
// for which credentials it accepts.
func Middleware(svc *auth.Service, opts ...Option) func(http.Handler) http.Handler {
	c := configFor(svc)
	for _, opt := range opts {
		opt(&c)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := c.withClient(context.WithValue(context.WithValue(r.Context(), serviceKey{}, svc), configKey{}, &c), r)
			r = r.WithContext(ctx)
			raw, src := c.extract(r)
			if src == sourceNone {
				next.ServeHTTP(w, r)
				return
			}
			if src == sourceCookie && c.origin.Check(r) != nil {
				deny(r, auth.Principal{}, auth.ReasonCrossOrigin)
				WriteProblem(w, r, crossOrigin)
				return
			}
			p, err := svc.Authenticate(c.keyProof(ctx, r, raw, src), raw)
			switch {
			case errors.Is(err, auth.ErrUnauthenticated) && src == sourceCookie:
				ClearCookie(w)
				next.ServeHTTP(w, r)
				return
			case errors.Is(err, auth.ErrUnauthenticated):
				unauthorized(w, r)
				return
			case err != nil:
				c.log.LogAttrs(ctx, slog.LevelError, "authenticating request failed",
					slog.String("error", err.Error()))
				WriteProblem(w, r, unavailable)
				return
			}
			if reason := c.refuse(src, p); reason != "" {
				c.refused(w, r, p, reason)
				return
			}
			if !c.sessionChecks(w, r, svc, src, raw, p, next) {
				return
			}
			c.responseHeaders(w, svc, p)
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(ctx, p)))
		})
	}
}

// refuse returns why a principal that authenticated may not use this
// middleware, or "": agent tokens and app tokens never come from cookies,
// a token bound to a resource works only where that resource is
// accepted, and a bridged session works only through Bridge.
func (c *config) refuse(src source, p auth.Principal) auth.Reason {
	switch {
	case src == sourceCookie && p.IsAgent():
		return ReasonAgentCookie
	case src == sourceCookie && p.Kind != auth.SessionHuman:
		return ReasonAppTokenCookie
	case p.Resource != "" && !slices.Contains(c.resources, p.Resource):
		return auth.ReasonAudienceMismatch
	case p.Kind == auth.SessionHuman && slices.Contains(p.Methods, auth.MethodBridged):
		// A bridged session works only through Bridge, which checks the
		// application's user on every request.
		return auth.ReasonBridged
	}
	return ""
}

// refused records and answers the refusal of p for reason, from refuse.
// A token bound to another resource gets a detail that says so, and a
// warning in the log that names the resource.
func (c *config) refused(w http.ResponseWriter, r *http.Request, p auth.Principal, reason auth.Reason) {
	deny(r, p, reason)
	if reason != auth.ReasonAudienceMismatch {
		unauthorized(w, r)
		return
	}
	c.log.LogAttrs(r.Context(), slog.LevelWarn, "authhttp: refused a token bound to another resource; "+
		"to accept it here, add the resource with authhttp.WithResource, or route its path, such as /mcp, beside this handler",
		slog.String("resource", p.Resource), slog.String("action", action(r)))
	WriteProblem(w, r, otherResource)
}

func (c *config) extract(r *http.Request) (string, source) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, rest, _ := strings.Cut(h, " ")
		switch {
		case strings.EqualFold(scheme, "Bearer"), strings.EqualFold(scheme, "token"):
			return strings.TrimSpace(rest), sourceHeader
		case strings.EqualFold(scheme, dpop.Scheme):
			return strings.TrimSpace(rest), sourceDPoP
		case c.basic && strings.EqualFold(scheme, "Basic"):
			if _, pass, ok := r.BasicAuth(); ok {
				return pass, sourceHeader
			}
		}
		// An Authorization header that can't be used is still a credential: the
		// empty token fails authentication, so the caller gets a 401 rather
		// than being silently treated as anonymous.
		return "", sourceHeader
	}
	if ck, err := r.Cookie(CookieName); err == nil {
		return ck.Value, sourceCookie
	}
	return "", sourceNone
}

// keyProof returns the context to authenticate raw in: for the DPoP
// scheme, ctx with the request's proof, which the service checks and
// spends. Handlers get ctx without it, so the proof can't be reused.
func (c *config) keyProof(ctx context.Context, r *http.Request, raw string, src source) context.Context {
	if src != sourceDPoP {
		return ctx
	}
	if c.dpop == nil {
		return auth.WithKeyProof(ctx, auth.KeyProof{Failure: ReasonDPoPDisabled})
	}
	return auth.WithKeyProof(ctx, c.dpop.Request(r, raw))
}

// Require rejects requests that have no authenticated principal with a
// 401 problem.
func Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.FromContext(r.Context()); !ok {
			anonymous(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireNeed rejects anonymous requests with a 401 problem, and requests
// whose principal falls short of n with the 403 problem that
// [auth.Service.Require] describes, including its challenge. An empty
// n.Action becomes the ServeMux pattern that matched the request, such as
// "DELETE /repos/{id}", so auth.WithNeeds can tighten it per route. With
// another router, set n.Action: without a pattern, it becomes
// [UnnamedAction], never the raw path. It needs [Middleware], which tells
// it the service.
func RequireNeed(n auth.Need) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := auth.FromContext(r.Context())
			if !ok {
				anonymous(w, r)
				return
			}
			svc, ok := r.Context().Value(serviceKey{}).(*auth.Service)
			if !ok {
				WriteProblem(w, r, auth.Describe(errNoMiddleware))
				return
			}
			need := n
			if need.Action == "" {
				need.Action = needAction(r)
			}
			if err := svc.Require(r.Context(), p, need); err != nil {
				Error(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// UnnamedAction names a need without an Action on a request that no
// ServeMux pattern matched. The raw path is never used, because a client
// controls it: "/repos//x" isn't "/repos/x", so a rule keyed on a path
// could be dodged.
const UnnamedAction = "authhttp.unnamed"

// needAction names a need for r: the ServeMux pattern that matched it, or
// [UnnamedAction].
func needAction(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return UnnamedAction
}

// errNoMiddleware means a Require function ran without [Middleware].
var errNoMiddleware = errors.New("authhttp: RequireNeed needs Middleware")

// RequireScope rejects anonymous requests with a 401 problem and requests
// whose principal lacks scope with a 403 scope_missing problem.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := auth.FromContext(r.Context())
			switch {
			case !ok:
				unauthorized(w, r)
			case !p.Has(scope):
				deny(r, p, auth.ReasonScopeMissing)
				Error(w, r, &auth.Refusal{Code: auth.CodeScopeMissing, Need: auth.Need{Action: action(r), Scopes: []string{scope}}, Missing: []string{scope}})
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

// RequireHuman rejects anonymous requests with a 401 problem, and agents,
// personal access tokens, and OAuth tokens with a 403 human_required
// problem.
func RequireHuman(next http.Handler) http.Handler {
	return RequireNeed(auth.Need{Human: true})(next)
}

// RequireFresh rejects anonymous requests with a 401 problem, and requests
// whose human didn't authenticate within maxAge, with a factor stronger
// than a recovery code, with a 403 problem whose challenge lists the
// factors that would pass. Agents never pass. It is RequireNeed with
// [auth.AssuranceSingle], maxAge, and Human.
func RequireFresh(maxAge time.Duration) func(http.Handler) http.Handler {
	return RequireNeed(auth.Need{Assurance: auth.AssuranceSingle, Within: maxAge, Human: true})
}

// Error writes the problem that [auth.Describe] returns for err. Use it in
// handlers for every error the library returns, so clients see one shape.
// Errors the library doesn't know become a 500 without detail; they are
// logged with the logger from [WithLogger].
func Error(w http.ResponseWriter, r *http.Request, err error) {
	p := auth.Describe(err)
	if p.Code == auth.CodeInternal {
		configFrom(r).log.LogAttrs(r.Context(), slog.LevelError, "request failed",
			slog.String("action", action(r)), slog.String("error", err.Error()))
	}
	WriteProblem(w, r, p)
}

// ProblemContentType is the media type of problem responses (RFC 9457).
const ProblemContentType = "application/problem+json"

// WriteProblem writes p as application/problem+json with its status. It
// fills challenge.begin from [WithStepUpURL], and sets the headers that
// non-browser clients read: WWW-Authenticate for a 401, an RFC 9470
// insufficient_user_authentication challenge for a step-up, and
// Retry-After for a throttled request. Responses are never cached.
func WriteProblem(w http.ResponseWriter, r *http.Request, p auth.Problem) {
	c := configFrom(r)
	if p.Type == "" {
		p.Type = auth.ProblemTypePrefix + string(p.Code)
	}
	if p.Challenge != nil && p.Challenge.Begin == "" {
		p.Challenge.Begin = c.stepUp
	}
	h := w.Header()
	switch {
	case p.Status == http.StatusUnauthorized:
		c.challenge(h)
	case p.Code == auth.CodeStepUpRequired || p.Code == auth.CodeStrongerFactorRequired:
		v := `Bearer error="insufficient_user_authentication", error_description="` + p.Title + `"`
		if p.Challenge != nil && p.Challenge.WithinSeconds > 0 {
			v += ", max_age=" + strconv.Itoa(p.Challenge.WithinSeconds)
		}
		h.Set("WWW-Authenticate", v)
	}
	if p.RetryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(p.RetryAfter))
	}
	h.Set("Cache-Control", "no-store")
	if c.problem != nil {
		c.problem(w, r, p)
		return
	}
	h.Set("Content-Type", ProblemContentType)
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(p.Status)
	if err := json.NewEncoder(w).Encode(p); err != nil {
		c.log.LogAttrs(r.Context(), slog.LevelDebug, "writing a problem failed", slog.String("error", err.Error()))
	}
}

// challenge sets the WWW-Authenticate challenges of a 401.
func (c *config) challenge(h http.Header) {
	h.Add("WWW-Authenticate", `Bearer realm="`+c.realm+`"`)
	if c.basic {
		h.Add("WWW-Authenticate", `Basic realm="`+c.realm+`"`)
	}
	if c.dpop != nil {
		h.Add("WWW-Authenticate", dpop.Scheme+` algs="`+dpop.Algorithms+`"`)
	}
}

// responseHeaders sets the headers an authenticated response carries:
// the scopes for WithScopesHeader, and freshness for WithFreshHeader.
func (c *config) responseHeaders(w http.ResponseWriter, svc *auth.Service, p auth.Principal) {
	if c.scopes {
		w.Header().Set(ScopesHeader, strings.Join(p.Scopes, ", "))
	}
	c.freshHeaders(w, svc, p)
}

// sessionChecks applies the rules for an authenticated session. A
// device-bound session's token past its lifetime is refused however it
// was sent: its browser would have renewed it, so it is most likely a
// copy. From the cookie, it is cleared and the request goes on
// anonymously, like any stale cookie; from a header, it gets a 401.
// Otherwise a cookie session rotates when WithRotation says so. It
// returns false when it has answered the request itself.
func (c *config) sessionChecks(w http.ResponseWriter, r *http.Request, svc *auth.Service, src source, raw string,
	p auth.Principal, next http.Handler,
) bool {
	expired, err := c.deviceExpired(r, svc, p)
	if err != nil {
		// Without the binding, the session can't be judged either way;
		// failing the request keeps the cookie, so a store outage signs
		// no one out.
		Error(w, r, err)
		return false
	}
	if expired {
		deny(r, p, ReasonDeviceExpired)
		if src == sourceCookie {
			ClearCookie(w)
			next.ServeHTTP(w, r)
		} else {
			unauthorized(w, r)
		}
		return false
	}
	if src == sourceCookie {
		c.maybeRotate(w, r, svc, raw, p)
	}
	return true
}

// unauthorized writes the 401 problem that every rejected or missing
// credential gets. Every cause produces the same response.
func unauthorized(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, auth.Describe(auth.ErrUnauthenticated))
}

// anonymous answers a request that needs a principal and has none: a
// redirect to the sign-in page for a browser that opened a sign-in-first
// page (see [WithSignInPage]), or else the 401 problem.
func anonymous(w http.ResponseWriter, r *http.Request) {
	if configFrom(r).signInRedirect(w, r) {
		return
	}
	unauthorized(w, r)
}

// Problems that only this package writes.
var (
	crossOrigin = auth.Problem{
		Status: http.StatusForbidden, Code: "cross_origin", Title: "Request blocked",
		Fix: "Send the request from this site's own pages.",
	}
	// otherResource is the 401 for a valid token bound to a resource this
	// handler doesn't accept. It doesn't name the resource.
	otherResource = func() auth.Problem {
		p := auth.Describe(auth.ErrUnauthenticated)
		p.Detail = "The token was issued for a different resource (RFC 8707). " +
			"To accept it here, the server must list that resource with authhttp.WithResource, " +
			"or route that resource's requests around this handler."
		p.Fix = "Get a token for this server, or sign in again."
		return p
	}()
	unavailable = auth.Problem{
		Status: http.StatusServiceUnavailable, Code: auth.CodeUnavailable, Title: "Try again shortly",
		Fix: "Try again in a few seconds.",
	}
)

// SetCookie stores a human session token in the session cookie. It is
// HttpOnly, Secure, SameSite=Lax and host-only.
func SetCookie(w http.ResponseWriter, t auth.Token, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    t.Reveal(),
		Path:     "/",
		Expires:  expires,
		MaxAge:   max(int(time.Until(expires).Seconds()), 1),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie deletes the session cookie.
func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
