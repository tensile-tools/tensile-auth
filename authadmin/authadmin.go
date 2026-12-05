// Package authadmin is an HTTP API for an application's administrators,
// human or agent. It lists users with their sessions and delegation trees,
// lists agents, revokes sessions, users, and agents, pages through the
// audit log, and derives alerts from it.
//
// Mount the handler behind [authhttp.Middleware], which authenticates the
// request, and supply an [Authorizer] that decides who is an
// administrator:
//
//	admin, err := authadmin.New(svc, func(r *http.Request, p auth.Principal) error {
//		if !isAdmin(r.Context(), p.User) {
//			return authadmin.ErrNotAdmin
//		}
//		return nil
//	})
//	mux.Handle("/admin/", authhttp.Middleware(svc)(http.StripPrefix("/admin", admin)))
//
// Every request needs a principal that the Authorizer accepts. Requests
// that change something also need a human who authenticated within the
// freshness window (see [WithFreshness]), pass the service's
// [auth.Limiter], and record the administrator as the [auth.Actor] of the
// change, in the same transaction as the change. Agents are never fresh,
// so they can read but not change.
//
// Routes are versioned under /v1, and /v1/openapi.json serves an OpenAPI
// 3.1 document that describes them. Responses never contain tokens or
// token hashes.
package authadmin

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// Authorizer decides whether p may use the admin API. It runs on every
// request. Return nil to allow it, [ErrNotAdmin] (or an error that wraps
// it) to refuse it with 403, or an [*Error] to send that response instead.
// Any other error is treated as an outage: the client gets 503, and the
// error is logged.
type Authorizer func(r *http.Request, p auth.Principal) error

// Code is a machine-readable error code. The set of codes is fixed within
// /v1.
type Code string

// Error codes.
const (
	CodeInvalidRequest  Code = "invalid_request"
	CodeInvalidCursor   Code = "invalid_cursor"
	CodeUnauthenticated Code = "unauthenticated"
	CodeForbidden       Code = "forbidden"
	// CodeStepUpRequired means a change came from a session that didn't
	// authenticate recently enough.
	CodeStepUpRequired Code = "step_up_required"
	// CodeStrongerFactorRequired means a change came from a session whose
	// factors are too weak, such as a recovery code alone.
	CodeStrongerFactorRequired Code = "stronger_factor_required"
	// CodeHumanRequired means a change came from an agent or a token.
	CodeHumanRequired        Code = "human_required"
	CodeNotFound             Code = "not_found"
	CodeMethodNotAllowed     Code = "method_not_allowed"
	CodeThrottled            Code = "throttled"
	CodeUnavailable          Code = "unavailable"
	CodeVersionConflict      Code = "version_conflict"
	CodePreconditionRequired Code = "precondition_required"
)

// codes lists every Code, for the OpenAPI drift test.
var codes = []Code{
	CodeInvalidRequest, CodeInvalidCursor, CodeUnauthenticated, CodeForbidden, CodeStepUpRequired, CodeStrongerFactorRequired, CodeHumanRequired,
	CodeNotFound, CodeMethodNotAllowed, CodeThrottled, CodeUnavailable, CodeVersionConflict, CodePreconditionRequired,
}

// Error is an error response: an HTTP status, a code, and a message that
// tells the reader how to fix the request.
type Error struct {
	Status  int
	Code    Code
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("authadmin: %s: %s", e.Code, e.Message) }

// ErrNotAdmin is the error an [Authorizer] returns to refuse a principal.
var ErrNotAdmin = &Error{
	Status:  http.StatusForbidden,
	Code:    CodeForbidden,
	Message: "This principal isn't an administrator of this application. Ask an administrator for access.",
}

// ReasonNotAdmin is recorded with access_denied events for requests that
// the Authorizer refuses.
const ReasonNotAdmin auth.Reason = "not_admin"

// Defaults for [WithFreshness] and paging.
const (
	DefaultFreshness = 10 * time.Minute
	defaultLimit     = 50
	maxLimit         = 200
)

// Route is a route that [WithRoutes] adds to the API. It passes the same
// checks as the built-in routes.
type Route struct {
	// Method is the HTTP method, for example http.MethodPost.
	Method string
	// Path is the path under /v1/, with ServeMux wildcards, for example
	// "/v1/agents/{agent}/claim".
	Path string
	// Action names the route for the limiter and the audit log, for
	// example "admin.claim_agent".
	Action string
	// Changes marks a route that changes something. It then needs a fresh
	// human session, passes the limiter, and runs with [auth.WithActor].
	Changes bool
	// Handler serves the request. [auth.FromContext] returns the
	// administrator.
	Handler http.Handler
}

// Option configures [New].
type Option func(*config)

type config struct {
	freshness   time.Duration
	alerts      AlertPolicy
	log         *slog.Logger
	routes      []Route
	chainEvery  time.Duration
	checkpoints func(context.Context) ([]auth.ChainHead, error)
	directory   Directory
	alertSource AlertSource
}

// WithFreshness sets how recently a human must have authenticated to make
// changes. The default is [DefaultFreshness].
func WithFreshness(d time.Duration) Option { return func(c *config) { c.freshness = d } }

// WithAlertPolicy replaces [DefaultAlertPolicy].
func WithAlertPolicy(p AlertPolicy) Option { return func(c *config) { c.alerts = p } }

// WithAlertSource adds the alerts that source raises to GET /v1/alerts,
// for state that the audit log doesn't hold, such as a webhook that has
// failed for 15 minutes. See [AlertSource].
func WithAlertSource(source AlertSource) Option { return func(c *config) { c.alertSource = source } }

// WithLogger logs server errors, such as a store outage. The default
// discards logs.
func WithLogger(l *slog.Logger) Option { return func(c *config) { c.log = l } }

// WithRoutes adds routes, for example settings that another package owns.
func WithRoutes(routes ...Route) Option {
	return func(c *config) { c.routes = append(c.routes, routes...) }
}

// handler serves the API.
type handler struct {
	svc       *auth.Service
	authorize Authorizer
	config
	mux    *http.ServeMux
	routes []route
	chain  chainCheck
}

// route is one entry of the route table.
type route struct {
	method, path, action string
	changes              bool
	serve                func(w http.ResponseWriter, r *http.Request, p auth.Principal) error
}

// New returns the admin API for svc. authorize is required.
func New(svc *auth.Service, authorize Authorizer, opts ...Option) (http.Handler, error) {
	if svc == nil || authorize == nil {
		return nil, errors.New("authadmin: New needs a service and an Authorizer")
	}
	h := &handler{
		svc: svc, authorize: authorize,
		config: config{
			freshness: DefaultFreshness, alerts: DefaultAlertPolicy(), log: slog.New(slog.DiscardHandler),
			chainEvery: DefaultChainCheckEvery,
		},
		mux: http.NewServeMux(),
	}
	for _, opt := range opts {
		opt(&h.config)
	}
	switch {
	case h.chainEvery <= 0:
		return nil, errors.New("authadmin: WithChainCheck needs a positive interval")
	case h.freshness <= 0:
		return nil, errors.New("authadmin: freshness must be positive")
	case h.log == nil:
		return nil, errors.New("authadmin: nil logger")
	}
	if err := h.alerts.validate(); err != nil {
		return nil, err
	}
	h.routes = h.builtin()
	for _, rt := range h.config.routes {
		if !strings.HasPrefix(rt.Path, "/v1/") || rt.Method == "" || rt.Action == "" || rt.Handler == nil {
			return nil, fmt.Errorf("authadmin: route %s %s needs a method, a path under /v1/, an action, and a handler",
				rt.Method, rt.Path)
		}
		next := rt.Handler
		h.routes = append(h.routes, route{
			method: rt.Method, path: rt.Path, action: rt.Action, changes: rt.Changes,
			serve: func(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
				next.ServeHTTP(w, r)
				return nil
			},
		})
	}
	for i := range h.routes {
		rt := &h.routes[i]
		if err := register(h.mux, rt.method+" "+rt.path, h.wrap(rt)); err != nil {
			return nil, err
		}
	}
	h.mux.HandleFunc("/", h.unmatched)
	return h, nil
}

// register adds a pattern, turning ServeMux's panic on a conflict into an
// error.
func register(mux *http.ServeMux, pattern string, hf http.HandlerFunc) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("authadmin: route %s: %v", pattern, r)
		}
	}()
	mux.HandleFunc(pattern, hf)
	return nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

// wrap runs the request pipeline: authenticate, authorize, and, for
// changes, check freshness, rate-limit, and set the actor.
func (h *handler) wrap(rt *route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := h.admit(w, r, rt.action)
		if !ok {
			return
		}
		if !rt.changes {
			h.finish(w, r, rt.serve(w, r, p))
			return
		}
		if err := h.svc.Require(r.Context(), p, h.need(rt.action)); err != nil {
			h.fail(w, r, err)
			return
		}
		rtm := h.svc.Runtime()
		if err := rtm.Allow(r.Context(), rt.action, p.User); err != nil {
			h.fail(w, r, err)
			return
		}
		ctx := auth.WithActor(r.Context(), p)
		err := rt.serve(w, r.WithContext(ctx), p)
		rtm.Report(ctx, rt.action, p.User, err)
		h.finish(w, r, err)
	}
}

// admit authenticates and authorizes the request, and answers it when
// either fails.
func (h *handler) admit(w http.ResponseWriter, r *http.Request, action string) (auth.Principal, bool) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
		h.fail(w, r, &Error{
			Status: http.StatusUnauthorized, Code: CodeUnauthenticated,
			Message: "Send a session token in the Authorization header. Mount this handler behind authhttp.Middleware.",
		})
		return auth.Principal{}, false
	}
	if err := h.authorize(r, p); err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusForbidden || errors.Is(err, ErrNotAdmin) {
			h.svc.RecordAccessDenied(r.Context(), p, action, ReasonNotAdmin)
		}
		if !errors.As(err, &e) {
			err = fmt.Errorf("authadmin: authorizer: %w", err)
		}
		h.fail(w, r, err)
		return auth.Principal{}, false
	}
	return p, true
}

// finish writes the error a handler returned, if any.
func (h *handler) finish(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		h.fail(w, r, err)
	}
}

// unmatched answers requests that match no route: 405 when the path exists
// with another method, otherwise 404. Only administrators learn which:
// everyone else gets the same 401 or 403 as on any route.
func (h *handler) unmatched(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.admit(w, r, "admin.unmatched"); !ok {
		return
	}
	var allow []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, pattern := h.mux.Handler(probe); pattern != "" && pattern != "/" {
			allow = append(allow, m)
		}
	}
	if len(allow) > 0 {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		h.fail(w, r, &Error{
			Status: http.StatusMethodNotAllowed, Code: CodeMethodNotAllowed,
			Message: "Use " + strings.Join(allow, " or ") + " for this path.",
		})
		return
	}
	h.fail(w, r, &Error{
		Status: http.StatusNotFound, Code: CodeNotFound,
		Message: "No such route. GET /v1/openapi.json lists every route.",
	})
}

// fail writes err as an error response.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var refusal *auth.Refusal
	if errors.As(err, &refusal) {
		if werr := writeProblem(w, auth.Describe(err)); werr != nil {
			h.log.LogAttrs(r.Context(), slog.LevelWarn, "authadmin: writing a response failed", slog.String("error", werr.Error()))
		}
		return
	}
	e := h.toError(r.Context(), err)
	p := e.problem()
	if e.Status == http.StatusTooManyRequests {
		p.RetryAfter = max(1, int(auth.RetryAfter(err).Round(time.Second)/time.Second))
	}
	if err := writeProblem(w, p); err != nil {
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "authadmin: writing a response failed", slog.String("error", err.Error()))
	}
}

// problem returns e as problem details.
func (e *Error) problem() auth.Problem {
	return auth.Problem{
		Type: auth.ProblemTypePrefix + string(e.Code), Title: titles[e.Code], Status: e.Status,
		Code: auth.ProblemCode(e.Code), Detail: e.Message,
	}
}

// titles are the problem titles of the codes.
var titles = map[Code]string{
	CodeInvalidRequest: "Check the request", CodeInvalidCursor: "Start the listing again",
	CodeUnauthenticated: "Sign in to continue", CodeForbidden: "Not an administrator",
	CodeStepUpRequired: "Confirm it's you", CodeStrongerFactorRequired: "Use a stronger sign-in method",
	CodeHumanRequired: "A person must do this", CodeNotFound: "Not found",
	CodeMethodNotAllowed: "Method not allowed", CodeThrottled: "Too many changes",
	CodeUnavailable: "Try again shortly", CodeVersionConflict: "Changed by someone else",
	CodePreconditionRequired: "Send If-Match",
}

// writeProblem writes p as application/problem+json. Problems are never
// cached.
func writeProblem(w http.ResponseWriter, p auth.Problem) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if p.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(p.RetryAfter))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(p.Status)
	_, err = w.Write(append(body, '\n'))
	return err
}

// send writes v as a JSON response, and logs a failed write: the client
// has gone, so there's no one to tell.
func (h *handler) send(ctx context.Context, w http.ResponseWriter, v any) {
	if err := WriteJSON(w, http.StatusOK, v); err != nil {
		h.log.LogAttrs(ctx, slog.LevelWarn, "authadmin: writing a response failed", slog.String("error", err.Error()))
	}
}

// toError maps err to a response, and logs server errors.
func (h *handler) toError(ctx context.Context, err error) *Error {
	var e *Error
	switch {
	case errors.As(err, &e):
		return e
	case errors.Is(err, auth.ErrNotFound):
		return &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "Check the ID; it may have been pruned."}
	case errors.Is(err, auth.ErrInvalidInput):
		return &Error{Status: http.StatusBadRequest, Code: CodeInvalidRequest, Message: "Check the IDs and parameters: " + err.Error()}
	case errors.Is(err, auth.ErrWidens):
		return &Error{
			Status: http.StatusBadRequest, Code: CodeInvalidRequest,
			Message: "An override can only narrow the code policy; GET /v1/signup/settings shows its ceiling under code. " + err.Error(),
		}
	case errors.Is(err, auth.ErrOverridesOff):
		return &Error{
			Status: http.StatusBadRequest, Code: CodeInvalidRequest,
			Message: "Signup overrides are off. The application turns them on with auth.WithSignupOverrides, and signup with auth.WithSignup.",
		}
	case errors.Is(err, auth.ErrConflict):
		return &Error{
			Status: http.StatusConflict, Code: CodeVersionConflict,
			Message: "Someone changed the settings since you read them. GET /v1/signup/settings, then retry with its ETag in If-Match.",
		}
	case errors.Is(err, auth.ErrThrottled):
		return &Error{
			Status: http.StatusTooManyRequests, Code: CodeThrottled,
			Message: "Too many changes. Wait for the time in the Retry-After header, then retry.",
		}
	}
	h.log.LogAttrs(ctx, slog.LevelError, "authadmin: request failed", slog.String("error", err.Error()))
	return &Error{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Message: "The server couldn't complete the request. Retry later."}
}

// WriteJSON writes v as a JSON response with the given status. Routes
// added with [WithRoutes] use it to answer in the same format. It returns
// the error from writing the body, when the client has gone.
func WriteJSON(w http.ResponseWriter, status int, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		e := &Error{Status: http.StatusInternalServerError, Code: CodeUnavailable, Message: "The server couldn't encode the response."}
		return writeProblem(w, e.problem())
	}
	return writeBody(w, status, append(body, '\n'))
}

// WriteError writes e as an error response. Routes added with
// [WithRoutes] use it to answer in the same format.
func WriteError(w http.ResponseWriter, e *Error) error {
	return writeProblem(w, e.problem())
}

func writeBody(w http.ResponseWriter, status int, body []byte) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("authadmin: writing response: %w", err)
	}
	return nil
}

//go:embed openapi.json
var openAPI []byte

func (h *handler) serveOpenAPI(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	if err := writeBody(w, http.StatusOK, openAPI); err != nil {
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "authadmin: writing a response failed", slog.String("error", err.Error()))
	}
	return nil
}

func invalid(format string, args ...any) *Error {
	return &Error{Status: http.StatusBadRequest, Code: CodeInvalidRequest, Message: fmt.Sprintf(format, args...)}
}

// need is what a change through route action requires: a human session
// that authenticated within the freshness window with a factor stronger
// than a recovery code. auth.WithNeeds tightens it by the route's action.
func (h *handler) need(action string) auth.Need {
	return auth.Need{Action: action, Assurance: auth.AssuranceSingle, Within: h.freshness, Human: true}
}
