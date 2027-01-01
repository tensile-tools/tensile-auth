package authhttp

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	auth "tensile.tools/auth"
)

// Rule declares what a [Mux] route requires: [Public], or a need from
// [Need]. The zero Rule declares nothing, and [Mux.Check] refuses it.
type Rule struct {
	set    bool
	public bool
	need   auth.Need
}

// Public declares a route that anyone may call, signed in or not.
var Public = Rule{set: true, public: true}

// Need declares a route that requires n. An empty n.Action becomes the
// route's pattern.
func Need(n auth.Need) Rule { return Rule{set: true, need: n} }

// IsPublic reports whether r is [Public].
func (r Rule) IsPublic() bool { return r.public }

// Requirement returns the need r declares.
func (r Rule) Requirement() auth.Need { return r.need }

// Route is a route registered with a [Mux].
type Route struct {
	// Pattern is the http.ServeMux pattern, for example "DELETE /repos/{id}".
	Pattern string
	// Rule is what the route requires.
	Rule Rule
}

// Mux is an http.ServeMux whose every route declares a [Rule]. It
// authenticates requests with [Middleware] and enforces each route's
// need with [RequireNeed]. Call [Mux.Check] when the server starts.
type Mux struct {
	svc     *auth.Service
	inner   *http.ServeMux
	handler http.Handler
	cfg     config
	opts    []Option
	routes  []Route
}

// NewMux returns a Mux for svc. opts configure [Middleware], and
// [WithAdminPrefix] and [WithOrigins] add checks to [Mux.Check].
func NewMux(svc *auth.Service, opts ...Option) *Mux {
	m := &Mux{svc: svc, inner: http.NewServeMux()}
	m.Configure(opts...)
	return m
}

// Configure adds options to the Mux's middleware, for packages that mount
// routes needing them, such as authroutes turning on [WithDeviceBound].
// Call it before serving.
func (m *Mux) Configure(opts ...Option) {
	m.opts = append(m.opts, opts...)
	m.cfg = configFor(m.svc)
	for _, opt := range m.opts {
		opt(&m.cfg)
	}
	svc, opts := m.svc, m.opts
	var inner http.Handler = m.inner
	if m.cfg.admin != "" {
		inner = m.guardAdmin(inner)
	}
	m.handler = Middleware(svc, opts...)(inner)
}

// adminNeed is what every request under the admin prefix needs, whichever
// route serves it.
var adminNeed = auth.Need{Action: "authhttp.admin", Assurance: auth.AssuranceMulti, Human: true}

// guardAdmin refuses every request whose path is under the admin prefix,
// decoded and cleaned or as ServeMux splits it into segments, unless it meets adminNeed. It runs before routing, so a route
// pattern with a host, a wildcard, or a missing trailing slash can't serve
// an admin path without it.
func (m *Mux) guardAdmin(next http.Handler) http.Handler {
	guarded := RequireNeed(adminNeed)(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if underPrefix(path.Clean("/"+r.URL.Path), m.cfg.admin) || routesUnder(r.URL, m.cfg.admin) {
			guarded.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// routesUnder reports whether ServeMux matches u's path segment by segment
// under prefix. ServeMux splits the escaped path, so in
// "/admin/..%2Fusers" the first segment is "admin" and the second is
// "../users", although the decoded path cleans to "/users".
func routesUnder(u *url.URL, prefix string) bool {
	want := strings.Split(strings.Trim(prefix, "/"), "/")
	got := strings.Split(strings.TrimPrefix(path.Clean("/"+u.EscapedPath()), "/"), "/")
	if len(got) < len(want) {
		return false
	}
	for i, w := range want {
		if seg, err := url.PathUnescape(got[i]); err != nil || seg != w {
			return false
		}
	}
	return true
}

// underPrefix reports whether p is prefix or under it, with or without
// prefix's trailing slash.
func underPrefix(p, prefix string) bool {
	base := strings.TrimSuffix(prefix, "/")
	return p == base || strings.HasPrefix(p, base+"/")
}

// patternPath returns the path of a ServeMux pattern: after the method,
// which ends at the first space or tab, and after any host.
func patternPath(pattern string) string {
	p := strings.TrimLeft(pattern, " \t")
	if i := strings.IndexAny(p, " \t"); i >= 0 && !strings.HasPrefix(p, "/") {
		p = strings.TrimLeft(p[i:], " \t")
	}
	if i := strings.Index(p, "/"); i > 0 {
		p = p[i:]
	}
	return p
}

// WithAdminPrefix makes every request under prefix, for example
// "/admin/", need a human with [auth.AssuranceMulti], whichever route
// serves it: a route with a host or a wildcard, such as "GET /{page}",
// gets the same check for admin paths. [Mux.Check] also refuses a route
// under prefix that declares a weaker rule, since the rule would mislead.
func WithAdminPrefix(prefix string) Option { return func(c *config) { c.admin = prefix } }

// WithOrigins lists the origins the application serves, for example
// "https://tensile.example". [Mux.Check] refuses an origin with http://
// other than localhost, because passkeys and Secure cookies need https.
func WithOrigins(origins ...string) Option {
	return func(c *config) { c.origins = append(c.origins, origins...) }
}

// Handle registers h for pattern under rule.
func (m *Mux) Handle(pattern string, rule Rule, h http.Handler) {
	m.routes = append(m.routes, Route{Pattern: pattern, Rule: rule})
	if rule.set && !rule.public {
		h = RequireNeed(rule.need)(h)
	}
	m.inner.Handle(pattern, h)
}

// HandleFunc registers f for pattern under rule.
func (m *Mux) HandleFunc(pattern string, rule Rule, f func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, rule, http.HandlerFunc(f))
}

// ServeHTTP serves r through the Mux's middleware and routes.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.handler.ServeHTTP(w, r) }

// Routes returns the registered routes, in order.
func (m *Mux) Routes() []Route { return append([]Route(nil), m.routes...) }

// Service returns the Mux's service.
func (m *Mux) Service() *auth.Service { return m.svc }

// Check returns an error naming every misconfiguration that would weaken
// security, so the server can refuse to start:
//
//   - a route registered with the zero Rule
//   - a route under [WithAdminPrefix] that doesn't need a human with
//     [auth.AssuranceMulti]
//   - no client key, from [WithClientIP] or [WithClientKey], so every
//     caller would share one rate-limit key
//   - no limiter on the service
//   - an origin from [WithOrigins] with http:// other than localhost
//   - a sign-in page from [WithSignInPage] that isn't a path on the
//     application's origin
func (m *Mux) Check() error {
	var errs []error
	for i := range m.routes {
		rt := &m.routes[i]
		switch n := rt.Rule.need; {
		case !rt.Rule.set:
			errs = append(errs, fmt.Errorf("%s has no rule. Pass authhttp.Need(...) or authhttp.Public", rt.Pattern))
		case m.cfg.admin != "" && underPrefix(strings.TrimSuffix(patternPath(rt.Pattern), "{$}"), m.cfg.admin) && (rt.Rule.public || !n.Human || n.Assurance < auth.AssuranceMulti):
			errs = append(errs, fmt.Errorf("%s is under the admin prefix %s, so it must need a human with auth.AssuranceMulti", rt.Pattern, m.cfg.admin))
		}
	}
	if m.cfg.client == nil {
		errs = append(errs, errors.New("no client key: every caller shares one rate-limit key. Add authhttp.WithClientIP(trustedProxies...)"))
	}
	if !m.svc.Runtime().HasLimiter() {
		errs = append(errs, errors.New("the service has no limiter, so sign-in attempts aren't throttled. Pass auth.WithLimiter"))
	}
	errs = append(errs, m.cfg.checkOrigins()...)
	if _, ok := SafeReturnTo(m.cfg.signIn); m.cfg.signIn != "" && !ok {
		errs = append(errs, fmt.Errorf("the sign-in page %q isn't a path on this origin, such as /signin. Pass that to authhttp.WithSignInPage", m.cfg.signIn))
	}
	if m.svc.Runtime().DevTools() && !m.cfg.allLocal() {
		errs = append(errs, errors.New("dev tools are on: they may run only with WithOrigins listing localhost origins alone. Remove auth.WithDevTools"))
	}
	return errors.Join(errs...)
}

// allLocal reports whether origins are set and every one is localhost.
func (c *config) allLocal() bool {
	for _, o := range c.origins {
		if u, err := url.Parse(o); err != nil || !isLocal(u.Hostname()) {
			return false
		}
	}
	return len(c.origins) > 0
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

func (c *config) checkOrigins() []error {
	var errs []error
	for _, o := range c.origins {
		u, err := url.Parse(o)
		switch {
		case err != nil || u.Host == "":
			errs = append(errs, fmt.Errorf("origin %q isn't a URL like https://tensile.example", o))
		case u.Scheme != "https" && !isLocal(u.Hostname()):
			errs = append(errs, fmt.Errorf("origin %s uses %s: passkeys and Secure cookies need https", o, u.Scheme))
		}
	}
	return errs
}
