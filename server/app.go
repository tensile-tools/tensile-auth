package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/internal/seal"
	"tensile.tools/auth/leakscan"
	"tensile.tools/auth/oauth"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/recovery"
	"tensile.tools/auth/totp"
)

// factorStore is what the factor packages need from the database. They
// get the store behind any cache: their methods change no session, so
// they gain nothing from it.
type factorStore interface {
	auth.FactorStore
	auth.EmailStore
}

// deps are the parts of the server that depend on where it runs: the
// stores, the rate-limit backend, the keys, and the mailer.
type deps struct {
	// store is what the service reads and writes: the database, or a
	// cache in front of it.
	store auth.Store
	// factors is the database itself.
	factors factorStore
	limits  ratelimit.Backend
	// replays records spent DPoP proofs, shared by every replica on
	// Postgres.
	replays dpop.ReplayCache
	// totpKeys seals TOTP secrets. Without a primary key, TOTP isn't
	// mounted.
	totpKeys seal.Keyring
	// auditKey keys the address labels in the audit log; see
	// auth.WithAuditKey. It is the stored audit key, or a key that lives
	// as long as the process in dev.
	auditKey []byte
	mailer   password.Mailer

	// db is the database; nil in dev.
	db *database
	// keys are the keys stored under the master key; nil in dev.
	keys *keySet
	// ready are the readiness checks beyond the server's own.
	ready []readyCheck
	// background runs for the life of the server, such as the cache
	// watcher. Each returns when its context ends.
	background []func(context.Context)
	// closeLimits closes the rate-limit backend's connection, if any.
	closeLimits func()
	// leakscan holds options for the leakscan handler, for tests.
	leakscan []leakscan.Option
	// svcOptions are more options for the service, for tests, such as a
	// clock.
	svcOptions []auth.Option
	// routes, when set, mounts more routes before the Mux is checked.
	routes func(*authhttp.Mux, *auth.Service)
	// out calls the app's hooks and webhooks; see deps.outbound.
	out *outbound
	// events tells /v1/events/stream subscribers about changes; nil in
	// dev.
	events *broadcaster
	// provider, when set, builds the OAuth provider once the service
	// exists. The consent and device routes are mounted only with it.
	provider func(*auth.Service) (*oauth.Provider, error)
}

// app is a built server: the service and every route, before it listens.
type app struct {
	cfg  *Config
	log  *slog.Logger
	svc  *auth.Service
	mux  *authhttp.Mux
	deps *deps
	// v1 is the app API; nil in dev.
	v1 *v1
	// provider is the OAuth provider; nil unless oauth.enabled is set.
	provider *oauth.Provider
}

// build makes the service and mounts the routes. It returns an error,
// never a panic, for a configuration that authroutes or authhttp refuse.
func build(cfg *Config, m mode, d *deps, log *slog.Logger) (*app, error) {
	p, err := preset.Get(preset.Name(cfg.Preset))
	if err != nil {
		return nil, fmt.Errorf("preset: %w", err)
	}
	limiter, err := ratelimit.New(d.limits, ratelimit.DefaultRules())
	if err != nil {
		return nil, fmt.Errorf("rate limits: %w", err)
	}
	opts := p.ServiceOptions(auth.WithLimiter(limiter), auth.WithLogger(log))
	if m == modeDev {
		opts = append(opts, auth.WithDevTools())
	}
	if d.events != nil {
		opts = append(opts, auth.WithObserver(d.events.observe))
	}
	if d.auditKey != nil {
		opts = append(opts, auth.WithAuditKey(d.auditKey))
	}
	opts = append(opts, d.svcOptions...)
	svc, err := auth.New(d.store, opts...)
	if err != nil {
		return nil, fmt.Errorf("auth service: %w", err)
	}
	routes, err := factors(cfg, &p, svc, d, appHooks(cfg, svc, d, log))
	if err != nil {
		return nil, err
	}
	client, err := newClientKey(cfg, d.db)
	if err != nil {
		return nil, err
	}
	mux, cop, err := newMux(cfg, svc, client)
	if err != nil {
		return nil, err
	}
	if merr := mount(mux, routes); merr != nil {
		return nil, merr
	}
	if m == modeDev {
		mux.Handle("/auth/dev/", authhttp.Public, http.StripPrefix("/auth/dev", authhttp.DevTools(svc)))
	}
	api, provider, err := mountServer(mux, cfg, svc, d, cop, client, log)
	if err != nil {
		return nil, err
	}
	if d.routes != nil {
		d.routes(mux, svc)
	}
	if err := mux.Check(); err != nil {
		return nil, fmt.Errorf("routes: %w", err)
	}
	return &app{cfg: cfg, log: log, svc: svc, mux: mux, deps: d, v1: api, provider: provider}, nil
}

// mountServer mounts the routes the server adds to authroutes': the app
// API and leakscan on a database, the browser routes for a person, and
// the consent and device routes with the OAuth provider.
func mountServer(mux *authhttp.Mux, cfg *Config, svc *auth.Service, d *deps, cop *http.CrossOriginProtection, client func(*http.Request) string, log *slog.Logger) (*v1, *oauth.Provider, error) {
	var api *v1
	if d.db != nil {
		var err error
		if api, err = mountV1(mux, cfg, svc, d, cop, client); err != nil {
			return nil, nil, err
		}
		// GitHub's secret scanning reaches this through the app's proxy.
		// It revokes leaked sessions and, through the revoker, app keys.
		scan, serr := leakscan.New(svc, append(d.leakscan, leakscan.WithRevoker(d.db.revokeLeakedAppKey))...)
		if serr != nil {
			return nil, nil, fmt.Errorf("leakscan: %w", serr)
		}
		mux.Handle("POST /auth/leakscan", authhttp.Public, scan)
		adminOpts := []authadmin.Option{authadmin.WithLogger(log)}
		if cfg.Webhooks.URL != "" {
			adminOpts = append(adminOpts, authadmin.WithAlertSource(webhookAlerts(d.db, svc)))
		}
		if err := mountAdmin(mux, cfg, svc, d.db, adminOpts...); err != nil {
			return nil, nil, fmt.Errorf("admin API: %w", err)
		}
	}
	mountBrowser(mux, svc)
	if cfg.Webhooks.URL != "" && d.db != nil {
		w := &deliverer{db: d.db, store: d.store, svc: svc, url: cfg.Webhooks.URL, out: d.outbound(), log: log, now: time.Now}
		d.background = append(d.background, w.run)
	}
	if d.provider == nil {
		return api, nil, nil
	}
	provider, err := d.provider(svc)
	if err != nil {
		return nil, nil, fmt.Errorf("oauth: %w", err)
	}
	mountConsent(mux, svc, provider)
	if d.keys != nil {
		mountProvider(mux, provider, d.keys)
	}
	return api, provider, nil
}

// appHooks returns the client for hooks.url, or nil without one.
func appHooks(cfg *Config, svc *auth.Service, d *deps, log *slog.Logger) *hooks {
	if cfg.Hooks.URL == "" || d.keys == nil {
		return nil
	}
	return &hooks{url: cfg.Hooks.URL, out: d.outbound(), svc: svc, factors: d.factors, log: log}
}

// factors builds the factor packages that authroutes mounts.
func factors(cfg *Config, p *preset.Preset, svc *auth.Service, d *deps, hk *hooks) (authroutes.Config, error) {
	routes := authroutes.Config{Preset: p, Scopes: defaultScopes(cfg.Sessions.DefaultScopes)}
	newUser := password.NewUserFunc(newPasswordUser)
	if hk != nil {
		routes.NewUser, routes.Scopes, newUser = hk.passkeyUser, hk.scopes, hk.passwordUser
	}
	var err error
	if routes.Passkeys, err = passkey.New(svc, d.factors, passkey.Config{RPID: cfg.RPID, RPName: cfg.RPName, Origins: cfg.Origins}); err != nil {
		return routes, fmt.Errorf("passkeys: %w", err)
	}
	if routes.Recovery, err = recovery.New(svc, d.factors); err != nil {
		return routes, fmt.Errorf("recovery codes: %w", err)
	}
	if d.totpKeys.Primary != "" {
		if routes.TOTP, err = totp.New(svc, d.factors, d.totpKeys, totp.Options{}); err != nil {
			return routes, fmt.Errorf("TOTP: %w", err)
		}
	}
	if !cfg.Passwords.Enabled {
		routes.PasskeyOnly = true
		return routes, nil
	}
	pc, err := p.PasswordConfig(password.Config{
		Mailer: d.mailer, Links: authroutes.Links(cfg.Origins[0], ""), NewUser: newUser,
		AcceptBcrypt: cfg.Passwords.AcceptBcrypt,
	})
	if err != nil {
		return routes, fmt.Errorf("passwords: %w", err)
	}
	if routes.Passwords, err = password.New(svc, d.factors, pc); err != nil {
		return routes, fmt.Errorf("passwords: %w", err)
	}
	return routes, nil
}

// newMux returns the Mux with the client key from newClientKey, the
// origins, and cross-origin protection that trusts each configured
// origin, because a proxied request's Host is the server's, not the
// app's.
func newMux(cfg *Config, svc *auth.Service, client func(*http.Request) string) (*authhttp.Mux, *http.CrossOriginProtection, error) {
	cop := http.NewCrossOriginProtection()
	for _, o := range cfg.Origins {
		if err := cop.AddTrustedOrigin(o); err != nil {
			return nil, nil, fmt.Errorf("origin %s: %w", o, err)
		}
	}
	return authhttp.NewMux(svc,
		authhttp.WithClientKey(client),
		authhttp.WithOrigins(cfg.Origins...),
		authhttp.WithCrossOriginProtection(cop),
		authhttp.WithAdminPrefix(AdminPrefix),
	), cop, nil
}

// mount runs authroutes.Mount, turning its setup panics into an error.
func mount(mux *authhttp.Mux, cfg authroutes.Config) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("routes: %v", r)
		}
	}()
	authroutes.Mount(mux, cfg)
	return nil
}

// newPasswordUser mints the ID of an email and password sign-up the way
// authroutes mints a passkey sign-up's: usr_ and 192 random bits.
func newPasswordUser(context.Context, password.NewUser) (auth.UserID, error) {
	return newUserID()
}

// newUserID mints usr_ and 192 random bits.
func newUserID() (auth.UserID, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return auth.UserID("usr_" + base64.RawURLEncoding.EncodeToString(b[:])), nil
}

func defaultScopes(scopes []string) func(*http.Request, auth.UserID) []string {
	return func(*http.Request, auth.UserID) []string { return append([]string(nil), scopes...) }
}

// newLogger returns the server's logger in the configured format.
func newLogger(w io.Writer, format string) *slog.Logger {
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, nil))
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}

// errRefused wraps every startup refusal, so Main exits with 1.
var errRefused = errors.New("the server refused to start")

// readHeaderTimeout bounds slow clients on both listeners.
const readHeaderTimeout = 10 * time.Second

// runService runs svc.Run until ctx ends, and closes done once it has
// flushed and sealed.
func runService(ctx context.Context, svc *auth.Service) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	return done
}
