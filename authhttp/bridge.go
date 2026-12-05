package authhttp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

// BridgeCookieName holds the token of the session that [Bridge] keeps for
// the application's signed-in user. The __Host- prefix makes browsers
// require Secure, Path=/ and no Domain attribute.
const BridgeCookieName = "__Host-bridge"

// DefaultBridgeMaxAge is how long a bridged session lives when
// [BridgeConfig.MaxAge] is zero.
const DefaultBridgeMaxAge = time.Hour

// AppUser is the user that the application's own login signed in, as the
// application reports it on each request.
type AppUser struct {
	// ID is the user. Required.
	ID auth.UserID
	// AuthenticatedAt is when the person last signed in to the
	// application, not when the application last saw them. Required:
	// without it, the bridge treats the request as signed out. The
	// bridge never replaces it with the current time, so a person who
	// signed in long ago signs in again before approving anything that
	// needs a recent sign-in, and a new sign-in, even by the same person,
	// starts a new session.
	AuthenticatedAt time.Time
	// Scopes the bridged session holds. Approving an authorization grants
	// only scopes the session holds.
	Scopes []string
	// Proofs are optional proofs from this sign-in, from the library's
	// factor packages, such as a passkey checked with passkey.Passkeys.
	// The bridge uses them only when it starts a session, and they must
	// then be at most auth.MaxProofAge old. With a proof stronger than a
	// federated sign-in, the session isn't [auth.Principal.BridgedOnly].
	Proofs []auth.Proof
}

// BridgeConfig configures [Bridge].
type BridgeConfig struct {
	// User returns the application's signed-in user for r, and false when
	// no one is signed in. Required. It runs on every request through
	// the bridge, and must read the application's own session, never
	// anything the bridge set.
	User func(*http.Request) (AppUser, bool)
	// MaxAge is the longest a bridged session lives. Zero means
	// DefaultBridgeMaxAge. The service's policy caps it.
	MaxAge time.Duration
	// CrossOrigin checks requests with unsafe methods. Nil means
	// http.NewCrossOriginProtection().
	CrossOrigin *http.CrossOriginProtection
	// Logger logs store failures. Nil logs to the service's logger, which
	// auth.WithLogger sets.
	Logger *slog.Logger
}

// Bridge returns middleware that makes the application's own signed-in
// user a human session for the handlers it wraps, such as the oauth
// provider's authorization endpoint and the consent page. Use it when
// the application has its own login instead of the library's sign-in:
//
//	bridge, err := authhttp.Bridge(svc, authhttp.BridgeConfig{User: currentUser})
//	provider.Register(mux, bridge)
//	mux.Handle("/consent", bridge(consentPage))
//
// The bridge keeps one short-lived session per sign-in to the
// application, in [BridgeCookieName], and reuses it. On every request it
// asks User who is signed in. It reuses the session only while User
// reports the same user, signed in no later than the session records,
// with the same scopes; when the user or their scopes change, or they
// sign out, it revokes the session before
// anything else happens, so one person's application session can never
// approve as another. A store failure answers 503.
//
// The session is started with auth.StartOptions.Bridged, so it is
// exactly as strong as the application says: it keeps the application's
// AuthenticatedAt, and it meets only needs that set auth.Need.Bridged,
// such as approving an OAuth grant. It never skips the consent page, and
// [Middleware] never accepts its token.
//
// Requests with unsafe methods must pass http.CrossOriginProtection. The
// principal the bridge sets replaces any other in the request context; a
// request without an application user passes through unchanged.
func Bridge(svc *auth.Service, cfg BridgeConfig) (func(http.Handler) http.Handler, error) {
	switch {
	case svc == nil:
		return nil, fmt.Errorf("%w: Bridge needs a service", auth.ErrInvalidInput)
	case cfg.User == nil:
		return nil, fmt.Errorf("%w: BridgeConfig.User is required", auth.ErrInvalidInput)
	case cfg.MaxAge < 0:
		return nil, fmt.Errorf("%w: BridgeConfig.MaxAge is negative", auth.ErrInvalidInput)
	}
	if cfg.MaxAge == 0 {
		cfg.MaxAge = DefaultBridgeMaxAge
	}
	if cfg.CrossOrigin == nil {
		cfg.CrossOrigin = http.NewCrossOriginProtection()
	}
	if cfg.Logger == nil {
		cfg.Logger = svc.Runtime().Logger()
	}
	b := &bridge{svc: svc, cfg: cfg}
	return b.middleware, nil
}

type bridge struct {
	svc *auth.Service
	cfg BridgeConfig
}

func (b *bridge) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), serviceKey{}, b.svc)
		r = r.WithContext(ctx)
		p, answered := b.principal(w, r)
		switch {
		case answered:
		case p == nil:
			next.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(ctx, *p)))
		}
	})
}

// principal returns the bridged session for r's application user, or nil
// when no one is signed in. It returns answered when it has written the
// response itself.
func (b *bridge) principal(w http.ResponseWriter, r *http.Request) (p *auth.Principal, answered bool) {
	user, signedIn := b.appUser(r)
	held, err := b.held(r)
	if err != nil {
		b.unavailable(w, r, "authhttp: reading the bridged session failed", err)
		return nil, true
	}
	if held != nil && (!signedIn || !matches(*held, user)) {
		// The application's user changed or signed out: end the old
		// session before anything else, and never use it.
		if rerr := revokeBridged(r.Context(), b.svc, *held); rerr != nil {
			b.unavailable(w, r, "authhttp: revoking a bridged session failed", rerr)
			return nil, true
		}
		clearNamed(w, BridgeCookieName)
		held = nil
	}
	if !signedIn {
		return nil, false
	}
	if b.cfg.CrossOrigin.Check(r) != nil {
		deny(r, auth.Principal{User: user.ID}, auth.ReasonCrossOrigin)
		WriteProblem(w, r, crossOrigin)
		return nil, true
	}
	if held != nil {
		return held, false
	}
	started, err := b.start(w, r, user)
	if err != nil {
		b.refuse(w, r, err)
		return nil, true
	}
	return &started, false
}

// appUser asks the application who is signed in. A user without an ID
// or a sign-in time counts as signed out.
func (b *bridge) appUser(r *http.Request) (AppUser, bool) {
	user, ok := b.cfg.User(r)
	if ok && (user.ID == "" || user.AuthenticatedAt.IsZero()) {
		b.cfg.Logger.LogAttrs(r.Context(), slog.LevelError,
			"authhttp: the application's user has no ID or sign-in time; treating the request as signed out")
		return AppUser{}, false
	}
	return user, ok
}

// held returns the session in the bridge cookie, or nil when there is
// none or it no longer authenticates. A cookie that doesn't authenticate
// is cleared later by the caller's revoke-and-clear or by a new cookie.
func (b *bridge) held(r *http.Request) (*auth.Principal, error) {
	raw := bridgeCookie(r)
	if raw == "" {
		return nil, nil //nolint:nilnil // no cookie is not an error
	}
	p, err := b.svc.Authenticate(r.Context(), raw)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return nil, nil //nolint:nilnil // a stale cookie is no session
	case err != nil:
		return nil, err
	}
	return &p, nil
}

// matches reports whether p is a bridged session of user's current sign-in
// to the application: a human session with the bridged method, of the
// same user, authenticated no earlier than the application's sign-in,
// holding exactly the scopes the application gives the user now. A
// change of scopes, narrower or wider, starts a new session, so a role
// the application removed never lingers in a held session.
func matches(p auth.Principal, user AppUser) bool {
	return p.Kind == auth.SessionHuman && slices.Contains(p.Methods, auth.MethodBridged) && p.User == user.ID &&
		!p.AuthenticatedAt.Before(bridgeTime(user.AuthenticatedAt)) && slices.Equal(p.Scopes, scopeSet(user.Scopes))
}

// scopeSet returns scopes sorted and without duplicates, the form a
// Principal holds them in.
func scopeSet(scopes []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(scopes)))
}

// bridgeTime is t at the precision the bridge compares: one second, since
// stores keep less than the nanoseconds an application may report.
func bridgeTime(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.UTC().Truncate(time.Second)
}

// start starts a bridged session for user and sets the bridge cookie.
func (b *bridge) start(w http.ResponseWriter, r *http.Request, user AppUser) (auth.Principal, error) {
	o := deviceOptions(r, auth.StartOptions{Scopes: user.Scopes, Bridged: true, MaxAge: b.cfg.MaxAge})
	if len(user.Proofs) > 0 {
		// The proofs set the session's time; matches still compares it
		// with the application's sign-in.
		o.Proofs = user.Proofs
	} else {
		o.AuthenticatedAt = bridgeTime(user.AuthenticatedAt)
	}
	tok, p, err := b.svc.StartSession(r.Context(), user.ID, o)
	if err != nil {
		return auth.Principal{}, err
	}
	setCookie(w, BridgeCookieName, tok.Reveal(), p.ExpiresAt)
	return p, nil
}

// refuse answers a request whose session couldn't start: a store failure
// is 503, and anything else, such as an application user without a
// sign-in time, is the application's mistake.
func (b *bridge) refuse(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, auth.ErrInvalidInput) {
		b.cfg.Logger.LogAttrs(r.Context(), slog.LevelError, "authhttp: the bridge can't start a session for the application's user",
			slog.String("error", err.Error()))
		http.Error(w, "the sign-in can't be used here", http.StatusInternalServerError)
		return
	}
	b.unavailable(w, r, "authhttp: starting a bridged session failed", err)
}

// unavailable logs a store failure as msg and answers 503, so a store
// outage neither signs anyone out nor reuses a session it couldn't check.
func (b *bridge) unavailable(w http.ResponseWriter, r *http.Request, msg string, err error) {
	b.cfg.Logger.LogAttrs(r.Context(), slog.LevelError, msg, slog.String("error", err.Error())) //nolint:sloglint // msg is one of a few constants
	WriteProblem(w, r, unavailable)
}

// EndBridge revokes the bridged session in r's bridge cookie, and clears
// the cookie. Call it from the application's sign-out handler; the bridge
// also revokes the session on the next request it sees without the user.
// Ending without a bridged session succeeds.
func EndBridge(w http.ResponseWriter, r *http.Request, svc *auth.Service) error {
	clearNamed(w, BridgeCookieName)
	raw := bridgeCookie(r)
	if raw == "" {
		return nil
	}
	p, err := svc.Authenticate(r.Context(), raw)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return nil
	case err != nil:
		return err
	}
	return revokeBridged(r.Context(), svc, p)
}

// bridgeCookie returns the token in r's bridge cookie, or "".
func bridgeCookie(r *http.Request) string {
	if c, err := r.Cookie(BridgeCookieName); err == nil {
		return c.Value
	}
	return ""
}

// revokeBridged revokes p when it is a bridged human session. Anything
// else in the bridge cookie is only cleared and never used: the bridge
// never sets it, so it doesn't end a session it didn't start.
func revokeBridged(ctx context.Context, svc *auth.Service, p auth.Principal) error {
	if p.Kind != auth.SessionHuman || !slices.Contains(p.Methods, auth.MethodBridged) {
		return nil
	}
	if err := svc.Revoke(ctx, p.Session); err != nil && !errors.Is(err, auth.ErrNotFound) {
		return err
	}
	return nil
}
