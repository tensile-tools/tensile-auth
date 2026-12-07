package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/internal/resourceuri"
)

//go:embed v1.openapi.json
var v1OpenAPI []byte

// Version is the server's version, stamped at build time with -ldflags.
var Version = "dev"

// AppKeyHeader carries the app key on every /v1 call.
const AppKeyHeader = "Tensile-App-Key"

// ClientIPHeader carries the end user's address on a request that the
// SDK's proxy forwards. The server trusts it only on a request that also
// carries a live app key in [AppKeyHeader].
const ClientIPHeader = "Tensile-Client-IP"

// Per-key limits on /v1, in memory on each replica, so a leaked key
// can't flood the database.
const (
	appKeyRate  = 2000
	appKeyBurst = 4000
	maxV1Body   = 64 << 10
	// rotateEvery is how often /v1/check rotates a browser session's
	// cookie, as authhttp.WithRotation does for a Go app.
	rotateEvery = 15 * time.Minute
	// maxKeyWaits is the most approval waits that one app key holds open
	// on a replica, below the library's 1,024 for the whole replica, so
	// one app can't take every slot.
	maxKeyWaits = 256
)

// v1 serves the app API.
type v1 struct {
	cfg *Config
	svc *auth.Service
	db  *database
	cop *http.CrossOriginProtection
	// emails reads users' addresses, for GET /v1/users/{id}.
	emails auth.EmailStore
	// dpop checks proofs, one verifier per origin, because a verifier
	// checks htu against its own origin, never the request's Host.
	dpop map[string]*dpop.Verifier
	// rotate is how old a session cookie gets before a check rotates it.
	rotate time.Duration
	// events feeds /v1/events/stream.
	events *broadcaster
	// client is the Mux's client key, which a check falls back to
	// when request.client_ip isn't a single IP address.
	client func(*http.Request) string

	// stopping is closed when shutdown starts, which ends every approval
	// wait; endWaits closes it.
	stopping chan struct{}
	stopOnce sync.Once

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	// keyWaits counts each app key's open approval waits, by key ID.
	keyWaits map[string]int
	// maxKeyWaits replaces the constant when it is positive, for tests.
	maxKeyWaits int
}

// appKeyIDKey carries the ID of the call's app key in its context.
type appKeyIDKey struct{}

// v1Route is one route of the app API, for the Mux and the drift test.
type v1Route struct {
	pattern string
	handler http.HandlerFunc
	appKey  bool
}

func (v *v1) routes() []v1Route {
	return []v1Route{
		{"POST /v1/check", v.check, true},
		{"GET /v1/meta", v.meta, true},
		{"GET /v1/openapi.json", v.openapi, false},
		{"GET /v1/users/{id}", v.user, true},
		{"POST /v1/agents", v.createAgent, true},
		{"POST /v1/agents/{id}/delegate", v.delegate, true},
		{"POST /v1/approvals", v.requestApproval, true},
		{"GET /v1/sessions/tree", v.sessionTree, true},
		{"GET /v1/events/stream", v.stream, true},
	}
}

// mountV1 registers the app API. Its routes are authhttp.Public to the
// Mux, because an app key isn't a principal: each checks the key itself.
func mountV1(mux *authhttp.Mux, cfg *Config, svc *auth.Service, d *deps, cop *http.CrossOriginProtection, client func(*http.Request) string) (*v1, error) {
	v := &v1{
		cfg: cfg, svc: svc, db: d.db, cop: cop, emails: d.factors, events: d.events, client: client,
		limiters: map[string]*rate.Limiter{}, rotate: rotateEvery, dpop: map[string]*dpop.Verifier{},
		keyWaits: map[string]int{}, stopping: make(chan struct{}),
	}
	for _, o := range cfg.Origins {
		ver, err := dpop.New(dpop.WithOrigin(o), dpop.WithReplays(d.replays), dpop.WithClock(svc.Runtime().Now))
		if err != nil {
			return nil, fmt.Errorf("DPoP for %s: %w", o, err)
		}
		v.dpop[o] = ver
	}
	for _, r := range v.routes() {
		h := http.Handler(r.handler)
		if r.appKey {
			h = v.requireAppKey(h)
		}
		mux.Handle(r.pattern, authhttp.Public, h)
	}
	return v, nil
}

// appKeyProblem answers a missing, malformed, revoked, or unknown app key.
var appKeyProblem = auth.Problem{
	Status: http.StatusUnauthorized, Code: "app_key_invalid", Title: "The app key isn't valid",
	Fix: "Send a live app key in the Tensile-App-Key header. Create one with tensile-auth-server app-key create NAME.",
}

func (v *v1) requireAppKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k, err := v.db.appKeyByToken(r.Context(), r.Header.Get(AppKeyHeader))
		switch {
		case errors.Is(err, errNoAppKey):
			authhttp.WriteProblem(w, r, appKeyProblem)
			return
		case err != nil:
			authhttp.WriteProblem(w, r, auth.Problem{
				Status: http.StatusServiceUnavailable, Code: "unavailable",
				Title: "The server can't reach its database", Fix: "Try again shortly.",
			})
			return
		}
		if !v.limiter(k.id).Allow() {
			w.Header().Set("Retry-After", "1")
			authhttp.WriteProblem(w, r, auth.Problem{
				Status: http.StatusTooManyRequests, Code: "throttled",
				Title: "This app key sent too many requests", Fix: "Retry after the time in Retry-After.",
			})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), appKeyIDKey{}, k.id)))
	})
}

// endWaits ends every approval wait, and refuses new ones, when shutdown
// starts.
func (v *v1) endWaits() { v.stopOnce.Do(func() { close(v.stopping) }) }

// acquireWait takes a slot for one of an app key's approval waits, or
// reports false when the key holds its limit.
func (v *v1) acquireWait(key string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	limit := maxKeyWaits
	if v.maxKeyWaits > 0 {
		limit = v.maxKeyWaits
	}
	if v.keyWaits[key] >= limit {
		return false
	}
	v.keyWaits[key]++
	return true
}

func (v *v1) releaseWait(key string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keyWaits[key]--
	if v.keyWaits[key] <= 0 {
		delete(v.keyWaits, key)
	}
}

// openWaits returns how many approval waits every app key holds.
func (v *v1) openWaits() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, c := range v.keyWaits {
		n += c
	}
	return n
}

func (v *v1) limiter(id string) *rate.Limiter {
	v.mu.Lock()
	defer v.mu.Unlock()
	l, ok := v.limiters[id]
	if !ok {
		l = rate.NewLimiter(appKeyRate, appKeyBurst)
		v.limiters[id] = l
	}
	return l
}

func (v *v1) meta(w http.ResponseWriter, _ *http.Request) {
	writeV1(w, http.StatusOK, map[string]any{"version": Version, "api_versions": []string{"v1"}, "preset": v.cfg.Preset})
}

func (v *v1) openapi(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(mergedOpenAPI); err != nil {
		return // the caller went away
	}
}

// checkRequest is the body of POST /v1/check.
type checkRequest struct {
	Credential credential     `json:"credential"`
	Request    checkedRequest `json:"request"`
	Need       *needJSON      `json:"need"`
	Approval   *approvalJSON  `json:"approval"`
	// Resource is the canonical URI of the resource server that checks,
	// for tokens bound to a resource (RFC 8707).
	Resource string `json:"resource"`
}

type credential struct {
	Cookie        string `json:"cookie"`
	Authorization string `json:"authorization"`
	DPoP          string `json:"dpop"`
}

type checkedRequest struct {
	Method    string `json:"method"`
	URL       string `json:"url"`
	ClientIP  string `json:"client_ip"`
	UserAgent string `json:"user_agent"`
	// Origin and SecFetchSite are the browser's headers, so cookie
	// requests get the same cross-origin protection as on the server.
	Origin       string `json:"origin"`
	SecFetchSite string `json:"sec_fetch_site"`
}

type needJSON struct {
	Action        string         `json:"action"`
	Human         bool           `json:"human"`
	Assurance     auth.Assurance `json:"assurance"`
	WithinSeconds int            `json:"within_seconds"`
	Scopes        []string       `json:"scopes"`
	// ApprovalTTLSeconds is how long an approval for this need lives:
	// 60 to 86,400, or 0 for the library's 5 minutes.
	ApprovalTTLSeconds int `json:"approval_ttl_seconds"`
}

func (n *needJSON) need() auth.Need {
	return auth.Need{
		Action: n.Action, Human: n.Human, Assurance: n.Assurance,
		Within: time.Duration(n.WithinSeconds) * time.Second, Scopes: n.Scopes,
		ApprovalTTL: time.Duration(n.ApprovalTTLSeconds) * time.Second,
	}
}

type approvalJSON struct {
	ID     string      `json:"id"`
	Action auth.Action `json:"action"`
}

// checkResponse is the answer to POST /v1/check.
type checkResponse struct {
	Allowed    bool              `json:"allowed"`
	Principal  *principalJSON    `json:"principal,omitempty"`
	Problem    json.RawMessage   `json:"problem,omitempty"`
	SetCookies []string          `json:"set_cookies"`
	Headers    map[string]string `json:"headers"`
}

type principalJSON struct {
	User            string    `json:"user"`
	Session         string    `json:"session"`
	Kind            string    `json:"kind"`
	Agent           *string   `json:"agent"`
	Scopes          []string  `json:"scopes"`
	Assurance       string    `json:"assurance"`
	Methods         []string  `json:"methods"`
	AuthenticatedAt time.Time `json:"authenticated_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// kindNames are the session kinds /v1 reports, named as authadmin names
// them. A refresh token never authenticates, so only session trees show
// oauth_refresh.
var kindNames = map[auth.SessionKind]string{
	auth.SessionHuman: "human", auth.SessionAgent: "agent", auth.SessionPAT: "pat", auth.SessionOAuth: "oauth",
	auth.SessionRefresh: "oauth_refresh",
}

func principalOf(p *auth.Principal) *principalJSON {
	out := &principalJSON{
		User: string(p.User), Session: string(p.Session), Kind: kindNames[p.Kind], Scopes: p.Scopes,
		Assurance: p.Assurance().String(), AuthenticatedAt: p.AuthenticatedAt, ExpiresAt: p.ExpiresAt,
		Methods: []string{},
	}
	if out.Scopes == nil {
		out.Scopes = []string{}
	}
	for _, m := range p.Methods {
		out.Methods = append(out.Methods, string(m))
	}
	if p.Agent != "" {
		a := string(p.Agent)
		out.Agent = &a
	}
	return out
}

// refusal is a /v1/check answer that refuses the end user, with the
// problem written as authhttp writes it.
func refusal(r *http.Request, p auth.Problem) checkResponse {
	rec := httptest.NewRecorder()
	authhttp.WriteProblem(rec, r, p)
	return checkResponse{Problem: rec.Body.Bytes(), SetCookies: []string{}, Headers: map[string]string{}}
}

var originRefused = auth.Problem{
	Status: http.StatusForbidden, Code: "origin_not_allowed", Title: "The request's origin isn't one of this app's",
	Fix: "Send request.url and request.origin from the app's own origins.",
}

// check authenticates a credential, applies a need, and redeems or
// requests an approval, with the same middleware a Go app runs: it
// rebuilds the end user's request and serves it through authhttp. The
// call answers 200 whenever the server could decide; the end user's
// outcome is in the body.
func (v *v1) check(w http.ResponseWriter, r *http.Request) {
	var in checkRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxV1Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		authhttp.WriteProblem(w, r, auth.Problem{
			Status: http.StatusBadRequest, Code: "invalid_input",
			Title: "The check request isn't valid JSON for this API", Fix: "Send the body that /v1/openapi.json describes.",
		})
		return
	}
	if t := in.Need; t != nil && t.ApprovalTTLSeconds != 0 &&
		(t.ApprovalTTLSeconds < int(auth.MinApprovalTTL/time.Second) || t.ApprovalTTLSeconds > int(auth.MaxApprovalTTL/time.Second)) {
		authhttp.WriteProblem(w, r, auth.Problem{
			Status: http.StatusBadRequest, Code: "invalid_input", Title: "need.approval_ttl_seconds is out of range",
			Fix: "Send 60 to 86400, or 0 for 5 minutes.",
		})
		return
	}
	target, ok := v.allowedURL(in.Request.URL)
	if !ok {
		writeV1(w, http.StatusOK, refusal(r, originRefused))
		return
	}
	ctx, limit, waiting, done := v.waitFor(r, &in)
	defer done()
	req, err := v.endUserRequest(ctx, &in, target) //nolint:contextcheck // waitFor derives ctx from r.Context()
	if err != nil {
		authhttp.WriteProblem(w, r, auth.Problem{
			Status: http.StatusBadRequest, Code: "invalid_input",
			Title: "The check request isn't valid", Fix: err.Error(),
		})
		return
	}
	if waiting {
		req.Header.Set("Prefer", "wait="+strconv.Itoa(int(limit/time.Second)))
	}
	// requireAppKey has checked the app key, so request.client_ip is
	// trusted. Without a valid one, the check counts against the app's
	// own address, as the Mux keys it.
	client := v.client(r)
	if addr, ok := parseClientIP(in.Request.ClientIP); ok {
		client = authhttp.ClientKey(addr)
	}
	out := v.decide(req, &in, client, v.dpop[target.Scheme+"://"+target.Host], limit)
	switch {
	case r.Context().Err() != nil:
		return // the app went away, and with it the agent: nothing reads an answer
	case waiting && ctx.Err() != nil && !out.Allowed:
		out = shutdownPending(r)
	}
	writeV1(w, http.StatusOK, out)
}

// waitFor returns the cap on approval waits for a check: the call's
// Prefer header, which caps the wait a refusal offers and, on a retry
// with an approval ID, is how long to wait. A waiting check takes one of
// its app key's slots and runs under a context that ends with the call
// or when shutdown starts; call done when the check ends. When shutdown
// has started or the key holds its limit, the cap is 0, so the check
// answers at once.
func (v *v1) waitFor(r *http.Request, in *checkRequest) (ctx context.Context, limit time.Duration, waiting bool, done func()) {
	ctx, limit, done = r.Context(), authhttp.PreferWait(r), func() {}
	if limit == 0 || in.Need == nil || in.Approval == nil || in.Approval.ID == "" {
		return ctx, limit, false, done
	}
	key, ok := ctx.Value(appKeyIDKey{}).(string)
	select {
	case <-v.stopping:
		ok = false
	default:
	}
	if !ok || !v.acquireWait(key) {
		return ctx, 0, false, done
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-v.stopping:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, limit, true, func() { cancel(); v.releaseWait(key) }
}

// shutdownPending answers a wait that shutdown ended: the approval is
// still pending, and the agent retries.
func shutdownPending(r *http.Request) checkResponse {
	p := auth.Describe(auth.ErrApprovalPending)
	p.Fix = "The server is restarting. Retry the request with the same headers."
	out := refusal(r, p)
	out.Headers["Retry-After"] = strconv.Itoa(p.RetryAfter)
	return out
}

// allowedURL accepts a request URL only on the configured origins. The
// browser's Origin is left to cross-origin protection, which refuses a
// cookie request from any other origin.
func (v *v1) allowedURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !slices.Contains(v.cfg.Origins, u.Scheme+"://"+u.Host) {
		return nil, false
	}
	return u, true
}

// endUserRequest rebuilds the request the end user sent the app.
func (v *v1) endUserRequest(ctx context.Context, in *checkRequest, target *url.URL) (*http.Request, error) {
	method := strings.ToUpper(in.Request.Method)
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), http.NoBody)
	if err != nil {
		return nil, errors.New("request.method or request.url isn't valid")
	}
	req.RemoteAddr = "0.0.0.0:0"
	if addr, ok := parseClientIP(in.Request.ClientIP); ok {
		req.RemoteAddr = netip.AddrPortFrom(addr, 0).String()
	}
	c := in.Credential
	set := 0
	if c.Cookie != "" {
		req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: c.Cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		set++
	}
	if c.Authorization != "" {
		req.Header.Set("Authorization", c.Authorization)
		set++
	}
	if set > 1 || (c.DPoP != "" && c.Authorization == "") {
		return nil, errors.New("credential holds one of cookie or authorization, and dpop only with authorization")
	}
	for h, val := range map[string]string{
		"DPoP": c.DPoP, "User-Agent": in.Request.UserAgent, "Origin": in.Request.Origin, "Sec-Fetch-Site": in.Request.SecFetchSite,
	} {
		if val != "" {
			req.Header.Set(h, val)
		}
	}
	if in.Approval != nil && in.Approval.ID != "" {
		req.Header.Set(authhttp.ApprovalHeader, in.Approval.ID)
	}
	return req, nil
}

// decide serves req through the middleware and the need, with client as
// the client key and wait as the cap on approval waits, and turns what
// they wrote into the answer.
func (v *v1) decide(req *http.Request, in *checkRequest, client string, proofs *dpop.Verifier, wait time.Duration) checkResponse {
	var p auth.Principal
	allowed := false
	final := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		p, allowed = auth.FromContext(r.Context())
	})
	var h http.Handler = final
	if in.Need != nil {
		n := in.Need.need()
		if in.Approval != nil {
			act := in.Approval.Action
			h = authhttp.Approvable(n, func(*http.Request) auth.Action { return act })(final)
		} else {
			h = authhttp.RequireNeed(n)(final)
		}
	}
	if in.Resource != "" {
		h = v.forResource(in.Resource, h)
	}
	opts := []authhttp.Option{
		authhttp.WithClientKey(func(*http.Request) string { return client }), authhttp.WithCrossOriginProtection(v.cop), authhttp.WithFreshHeader(10 * time.Minute),
		authhttp.WithRotation(v.rotate), authhttp.WithApprovalWait(wait),
	}
	if proofs != nil {
		opts = append(opts, authhttp.WithDPoP(proofs))
	}
	if in.Resource != "" {
		opts = append(opts, authhttp.WithResource(in.Resource))
	}
	rec := httptest.NewRecorder()
	authhttp.Middleware(v.svc, opts...)(h).ServeHTTP(rec, req)
	res := rec.Result()
	out := checkResponse{SetCookies: res.Header.Values("Set-Cookie"), Headers: map[string]string{}}
	if out.SetCookies == nil {
		out.SetCookies = []string{}
	}
	for _, name := range []string{authhttp.FreshUntilHeader, authhttp.AssuranceHeader, "WWW-Authenticate", "Retry-After"} {
		if val := res.Header.Get(name); val != "" {
			out.Headers[name] = val
		}
	}
	switch {
	case allowed:
		out.Allowed, out.Principal = true, principalOf(&p)
	case rec.Code >= 400:
		out.Problem = rec.Body.Bytes()
	default:
		// No credential, or a cookie that no longer works: the need, if
		// any, would refuse, so the answer is unauthenticated.
		out.Problem = refusal(req, auth.Problem{Status: http.StatusUnauthorized, Code: "unauthenticated", Title: "Sign in to continue", Fix: "Sign in again."}).Problem
	}
	return out
}

// forResource refuses, before any need runs, a principal that isn't an
// OAuth access token bound to resource. A check that names a resource is
// a resource server, such as an MCP server, asking whether a token was
// issued for it, so a session, an agent's token, a personal access token,
// or an OAuth token bound to no resource doesn't pass (invariant 158),
// as with mcpauth. A request without a principal goes on, and the check
// answers it as unauthenticated.
func (v *v1) forResource(resource string, next http.Handler) http.Handler {
	want, err := resourceuri.Canonical(resource)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		got, gotErr := resourceuri.Canonical(p.Resource)
		if err != nil || gotErr != nil || p.Kind != auth.SessionOAuth || got != want {
			v.svc.RecordAccessDenied(r.Context(), p, r.Method+" "+r.URL.Path, auth.ReasonAudienceMismatch)
			authhttp.WriteProblem(w, r, notForResource)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// notForResource is the 401 for a credential that wasn't issued for the
// resource a check names. It doesn't say what the credential is.
var notForResource = func() auth.Problem {
	p := auth.Describe(auth.ErrUnauthenticated)
	p.Detail = "The credential wasn't issued for this resource (RFC 8707). Only an OAuth access token issued for it is accepted here."
	p.Fix = "Get a token for this server through its OAuth flow."
	return p
}()

func writeV1(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return // the caller went away
	}
}
