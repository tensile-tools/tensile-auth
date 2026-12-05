package authhttp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// PendingCookieName holds a pending sign-in between its first proof and
// the rest. Like the session cookie, it is HttpOnly, Secure, and
// host-only.
const PendingCookieName = "__Host-pending"

// SignInResult is what [SignIn] did.
type SignInResult struct {
	// Principal is the signed-in principal, when the sign-in completed.
	Principal auth.Principal
	// Needs lists the factors still required, for example [totp]. When it
	// is not empty, the session cookie isn't set yet: ask for each factor,
	// then call [CompleteSignIn].
	Needs []auth.Method
	// First is the first proof, for factors that need one, such as
	// totp.TOTP.Verify.
	First auth.Proof
}

// SignIn starts a sign-in with a first proof, such as one from
// passkey.Passkeys.FinishLogin or recovery.Codes.Check. When the account
// needs nothing more, it starts the session and sets the session cookie.
// Otherwise it sets the pending cookie and returns what is still needed;
// finish with [CompleteSignIn]. o works as in [auth.Service.BeginSignIn].
func SignIn(w http.ResponseWriter, r *http.Request, svc *auth.Service, first auth.Proof, o auth.StartOptions) (SignInResult, error) {
	p, err := svc.BeginSignIn(r.Context(), first, deviceOptions(r, o))
	if err != nil {
		return SignInResult{}, err
	}
	if len(p.Needs) > 0 {
		setCookie(w, PendingCookieName, p.Token, p.Until)
		return SignInResult{Needs: p.Needs, First: p.First}, nil
	}
	principal, err := finish(w, r, svc, p.Token)
	return SignInResult{Principal: principal, First: p.First}, err
}

// pendingToken returns the pending sign-in token in r's pending cookie,
// or [auth.ErrSignInIncomplete] when there is none.
func pendingToken(r *http.Request) (string, error) {
	c, err := r.Cookie(PendingCookieName)
	if err != nil || c.Value == "" {
		return "", auth.ErrSignInIncomplete
	}
	return c.Value, nil
}

// PendingSignIn returns the pending sign-in in r's pending cookie without
// using it up, so a second-factor page can show what's needed and verify
// against its first proof. It returns [auth.ErrSignInIncomplete] when
// there is none.
func PendingSignIn(r *http.Request, svc *auth.Service) (auth.Pending, error) {
	raw, err := pendingToken(r)
	if err != nil {
		return auth.Pending{}, err
	}
	return svc.PendingSignIn(r.Context(), raw)
}

// CompleteSignIn finishes the pending sign-in in r's pending cookie with
// proofs, clears that cookie, and sets the session cookie.
func CompleteSignIn(w http.ResponseWriter, r *http.Request, svc *auth.Service, proofs ...auth.Proof) (auth.Principal, error) {
	raw, err := pendingToken(r)
	if err != nil {
		return auth.Principal{}, err
	}
	clearNamed(w, PendingCookieName)
	return finish(w, r, svc, raw, proofs...)
}

func finish(w http.ResponseWriter, r *http.Request, svc *auth.Service, pending string, proofs ...auth.Proof) (auth.Principal, error) {
	tok, p, err := svc.CompleteSignIn(r.Context(), pending, proofs...)
	if err != nil {
		return auth.Principal{}, err
	}
	SetCookie(w, tok, p.ExpiresAt)
	offerDeviceBinding(w, r, svc, p)
	return p, nil
}

// StepUp steps up the session in r's session cookie with proofs and sets
// the rotated token in the cookie. Other tabs keep working through the
// old token's grace window.
func StepUp(w http.ResponseWriter, r *http.Request, svc *auth.Service, proofs ...auth.Proof) (auth.Principal, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	tok, p, err := svc.StepUp(r.Context(), c.Value, proofs...)
	if err != nil {
		return auth.Principal{}, err
	}
	SetCookie(w, tok, p.ExpiresAt)
	return p, nil
}

// SignOut revokes the session in r's session cookie, and everything
// delegated from it, and clears the cookie. Signing out without a session
// succeeds.
func SignOut(w http.ResponseWriter, r *http.Request, svc *auth.Service) error {
	ClearCookie(w)
	p, ok := auth.FromContext(r.Context())
	if !ok || p.Kind != auth.SessionHuman || p.Session == "" {
		return nil
	}
	err := svc.Revoke(auth.WithActor(r.Context(), p), p.Session)
	if errors.Is(err, auth.ErrNotFound) {
		return nil
	}
	return err
}

// WithClientIP sets the client key that the limiter and the audit log
// use, see [auth.WithClient], to the caller's IP address: an IPv4 address,
// or the /64 an IPv6 address is in, since one host usually holds a whole
// /64. The address comes from the connection, or from X-Forwarded-For
// when the connection is from one of trusted, read from the right so a
// client can't forge it. Without this option or [WithClientKey], every
// caller shares one rate-limit key, and [Mux.Check] refuses to start.
func WithClientIP(trusted ...netip.Prefix) Option {
	return func(c *config) { c.client = clientIP(slices.Clone(trusted)) }
}

// WithClientKey sets the client key from f, for deployments where the key
// comes from somewhere else, for example a header set by a load balancer
// that this package can't verify.
func WithClientKey(f func(*http.Request) string) Option {
	return func(c *config) { c.client = f }
}

// ClientIP returns the client key function that [WithClientIP] sets,
// for a [WithClientKey] function that takes the address from somewhere
// else when it can verify it and falls back to this one otherwise.
func ClientIP(trusted ...netip.Prefix) func(*http.Request) string {
	return clientIP(slices.Clone(trusted))
}

// ClientKey returns the client key that [WithClientIP] uses for addr: an
// IPv4 address, or the /64 an IPv6 address is in. An IPv4-mapped IPv6
// address is keyed as IPv4.
func ClientKey(addr netip.Addr) string {
	return clientKey(addr.Unmap())
}

func clientIP(trusted []netip.Prefix) func(*http.Request) string {
	return func(r *http.Request) string {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return ""
		}
		if isTrusted(trusted, addr) {
			addr = forwardedFor(r, trusted, addr)
		}
		return clientKey(addr.Unmap())
	}
}

func isTrusted(trusted []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// forwardedFor walks X-Forwarded-For from the right past trusted proxies
// and returns the first address it can't trust, or the last one it read.
func forwardedFor(r *http.Request, trusted []netip.Prefix, addr netip.Addr) netip.Addr {
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return addr
		}
		addr = hop
		if !isTrusted(trusted, hop) {
			return addr
		}
	}
	return addr
}

// clientKey is an IPv4 address, or the /64 an IPv6 address is in.
func clientKey(addr netip.Addr) string {
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

func setCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", Expires: expires,
		MaxAge: max(int(time.Until(expires).Seconds()), 1), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearNamed(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// withClient adds the configured client key to ctx.
func (c *config) withClient(ctx context.Context, r *http.Request) context.Context {
	if c.client == nil {
		return ctx
	}
	return auth.WithClient(ctx, c.client(r))
}
