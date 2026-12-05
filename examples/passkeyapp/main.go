// Command passkeyapp is a minimal web application that uses the library
// for passkey sign-up, sign-in, step-up, and recovery codes. It also mounts
// the admin API at /admin/api/, with the first account as its only
// administrator, so an admin panel can be developed against it.
//
// It keeps everything in memory and serves one page. To run it, run:
//
//	go run ./examples/passkeyapp
//
// Then open http://localhost:8080 in Chrome or Firefox. Both treat
// localhost as a secure context, so passkeys and the Secure session cookie
// work without TLS. In production, serve the application over HTTPS and
// set -origin to its HTTPS origin.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/recovery"
)

//go:embed index.html
var indexHTML []byte

const (
	signupCookie = "__Host-signup"
	maxBody      = 64 << 10
	maxNameLen   = 64
)

func main() {
	addr := flag.String("addr", "localhost:8080", "address to listen on")
	origin := flag.String("origin", "http://localhost:8080", "origin the browser uses to reach the app")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*addr, *origin, log); err != nil {
		log.Error("the app stopped", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

// run serves the app until it gets SIGINT or SIGTERM, then shuts down and
// waits for the audit writer to flush failure summaries.
func run(addr, origin string, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h, done, err := newApp(ctx, origin, log)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Error("shutting down failed", slog.String("error", err.Error()))
		}
	}()
	log.Info("listening", slog.String("url", origin))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

// app holds the library services and the application's own user table.
type app struct {
	log   *slog.Logger
	svc   *auth.Service
	pk    *passkey.Passkeys
	codes *recovery.Codes

	mu    sync.Mutex
	names map[auth.UserID]string
	admin auth.UserID // the first account
}

// newApp returns the application's handler for the given browser origin.
// It runs the service's audit writer until ctx ends; done closes once the
// writer has flushed.
func newApp(ctx context.Context, origin string, log *slog.Logger, opts ...auth.Option) (h http.Handler, done <-chan struct{}, err error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("invalid origin %q", origin)
	}
	store := memstore.New()
	// One server, so counters live in memory. With several servers, use
	// redislimit or pgstore.NewRateLimits instead.
	lim, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		return nil, nil, err
	}
	opts = append([]auth.Option{
		auth.WithLogger(log), auth.WithLimiter(lim),
		// Agent self-signup with overrides, so the admin API's signup
		// settings can be changed. The app mounts no signup route.
		auth.WithSignup(auth.SignupPolicy{Scopes: []string{"repo:own:read", "repo:own:write"}}),
		auth.WithSignupOverrides(),
	}, opts...)
	svc, err := auth.New(store, opts...) //nolint:contextcheck // New takes no context
	if err != nil {
		return nil, nil, err
	}
	pk, err := passkey.New(svc, store, passkey.Config{RPID: u.Hostname(), RPName: "Passkey example", Origins: []string{origin}})
	if err != nil {
		return nil, nil, err
	}
	codes, err := recovery.New(svc, store)
	if err != nil {
		return nil, nil, err
	}
	a := &app{log: log, svc: svc, pk: pk, codes: codes, names: map[auth.UserID]string{}}

	admin, err := authadmin.New(svc, a.isAdmin, authadmin.WithLogger(log))
	if err != nil {
		return nil, nil, err
	}

	signedIn := func(h http.HandlerFunc) http.Handler { return authhttp.Require(h) }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		send(w, indexHTML)
	})
	mux.HandleFunc("POST /api/signup/begin", a.signupBegin)
	mux.HandleFunc("POST /api/signup/finish", a.signupFinish)
	mux.HandleFunc("POST /api/signin/begin", a.signinBegin)
	mux.HandleFunc("POST /api/signin/finish", a.signinFinish)
	mux.HandleFunc("POST /api/recovery/redeem", a.recoveryRedeem)
	mux.Handle("GET /api/me", signedIn(a.me))
	mux.Handle("POST /api/stepup/begin", signedIn(a.stepupBegin))
	mux.Handle("POST /api/stepup/finish", signedIn(a.stepupFinish))
	mux.Handle("POST /api/passkeys/begin", signedIn(a.addPasskeyBegin))
	mux.Handle("POST /api/passkeys/finish", signedIn(a.addPasskeyFinish))
	mux.Handle("POST /api/recovery/codes", signedIn(a.recoveryCodes))
	mux.Handle("POST /api/signout", signedIn(a.signout))
	mux.Handle("/admin/api/", http.StripPrefix("/admin/api", admin))

	// The middleware authenticates the session cookie and rejects
	// cross-origin requests that carry it. clientKey feeds the limiter.
	finished := make(chan struct{})
	go func() { svc.Run(ctx); close(finished) }()
	return clientKey(authhttp.Middleware(svc, authhttp.WithLogger(log))(mux)), finished, nil
}

// signupBegin starts registering the first passkey of a new account. The
// binding cookie ties the ceremony to this browser.
func (a *app) signupBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	if !readJSON(w, r, &in) {
		return
	}
	if in.Name == "" || len(in.Name) > maxNameLen {
		writeError(w, http.StatusBadRequest, "Enter a name of 1 to 64 bytes.")
		return
	}
	id, binding := "u_"+randomHex(16), randomHex(32)
	opts, err := a.pk.BeginFirstRegistration(r.Context(), auth.UserID(id),
		passkey.User{Name: in.Name, DisplayName: in.Name, Label: "First passkey"}, binding)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.mu.Lock()
	a.names[auth.UserID(id)] = in.Name
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: signupCookie, Value: binding, Path: "/", MaxAge: 300,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeRaw(w, opts)
}

// signupFinish stores the passkey, signs the new account in with the
// registration's proof, and returns the account's first recovery codes.
func (a *app) signupFinish(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie(signupCookie)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Start sign-up again in this browser.")
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	_, proof, err := a.pk.FinishRegistration(r.Context(), ck.Value, body)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: signupCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	p, ok := a.startSession(w, r, proof)
	if !ok {
		return
	}
	a.mu.Lock()
	if a.admin == "" {
		a.admin = p.User
	}
	a.mu.Unlock()
	codes, err := a.codes.Generate(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"recoveryCodes": codes})
}

// isAdmin lets the first account, and agents it delegates to, use the
// admin API. A real application checks its own roles here.
func (a *app) isAdmin(_ *http.Request, p auth.Principal) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.admin == "" || p.User != a.admin {
		return authadmin.ErrNotAdmin
	}
	return nil
}

func (a *app) signinBegin(w http.ResponseWriter, r *http.Request) {
	opts, err := a.pk.BeginLogin(r.Context(), passkey.LoginOptions{})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (a *app) signinFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	proof, err := a.pk.FinishLogin(r.Context(), body)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if _, ok := a.startSession(w, r, proof); ok {
		writeJSON(w, map[string]any{})
	}
}

// recoveryRedeem signs in with a recovery code. The session is
// single-factor, so the page asks the user to add a passkey.
func (a *app) recoveryRedeem(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	if !readJSON(w, r, &in) {
		return
	}
	proof, left, err := a.codes.Redeem(r.Context(), in.Code)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if _, ok := a.startSession(w, r, proof); ok {
		writeJSON(w, map[string]any{"remaining": left})
	}
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	a.mu.Lock()
	name := a.names[p.User]
	a.mu.Unlock()
	left, err := a.codes.Remaining(r.Context(), p.User)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, map[string]any{
		"name":            name,
		"methods":         p.Methods,
		"multiFactor":     p.MultiFactor(),
		"fresh":           p.Fresh(a.svc.Runtime().Now(), recovery.FreshFor),
		"authenticatedAt": p.AuthenticatedAt,
		"recoveryCodes":   left,
	})
}

func (a *app) stepupBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	opts, err := a.pk.BeginStepUp(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeRaw(w, opts)
}

// stepupFinish verifies the passkey and swaps the session cookie for a new
// token whose authentication time is now.
func (a *app) stepupFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	proof, err := a.pk.FinishStepUp(r.Context(), p, body)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ck, err := r.Cookie(authhttp.CookieName)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Sign in again.")
		return
	}
	tok, np, err := a.svc.StepUp(r.Context(), ck.Value, proof)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	authhttp.SetCookie(w, tok, np.ExpiresAt)
	writeJSON(w, map[string]any{})
}

// addPasskeyBegin starts registering another passkey. Like generating
// recovery codes, it needs a recently authenticated session.
func (a *app) addPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	a.mu.Lock()
	name := a.names[p.User]
	a.mu.Unlock()
	opts, err := a.pk.BeginRegistration(r.Context(), p, passkey.User{Name: name, DisplayName: name, Label: "Added passkey"})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeRaw(w, opts)
}

// addPasskeyFinish stores the passkey. The session ID is the binding.
func (a *app) addPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	if _, _, err := a.pk.FinishRegistration(r.Context(), string(p.Session), body); err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, map[string]any{})
}

// recoveryCodes replaces the user's recovery codes. It needs a session
// that authenticated in the last 10 minutes; otherwise the page steps up.
func (a *app) recoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	codes, err := a.codes.Generate(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"recoveryCodes": codes})
}

func (a *app) signout(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := a.svc.Revoke(r.Context(), p.Session); err != nil {
		a.fail(w, r, err)
		return
	}
	authhttp.ClearCookie(w)
	writeJSON(w, map[string]any{})
}

func (a *app) startSession(w http.ResponseWriter, r *http.Request, proof auth.Proof) (auth.Principal, bool) {
	tok, p, err := a.svc.StartSession(r.Context(), proof.User, auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		a.fail(w, r, err)
		return auth.Principal{}, false
	}
	authhttp.SetCookie(w, tok, p.ExpiresAt)
	return p, true
}

// fail maps library errors to responses. Rejections carry no detail, so
// the response never says whether an account or a passkey exists; the
// reason goes to the log.
func (a *app) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrFactorRejected):
		a.log.InfoContext(r.Context(), "factor rejected",
			slog.String("path", r.URL.Path), slog.String("reason", string(auth.ReasonOf(err))))
		writeError(w, http.StatusUnauthorized, "That didn't work. Try again.")
	case errors.Is(err, auth.ErrThrottled):
		w.Header().Set("Retry-After", strconv.Itoa(int(auth.RetryAfter(err).Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
	case errors.Is(err, auth.ErrStepUpRequired):
		writeError(w, http.StatusForbidden, "step_up_required")
	default:
		a.log.ErrorContext(r.Context(), "request failed",
			slog.String("path", r.URL.Path), slog.String("error", err.Error()))
		writeError(w, http.StatusInternalServerError, "Something went wrong.")
	}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "The request is too large.")
		return nil, false
	}
	return body, true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := readBody(w, r)
	if !ok {
		return false
	}
	if err := json.Unmarshal(body, v); err != nil {
		writeError(w, http.StatusBadRequest, "The request isn't valid JSON.")
		return false
	}
	return true
}

func writeRaw(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	send(w, b)
}

// send writes a response body. A failed write means the client went away,
// and there is nobody left to tell.
func send(w http.ResponseWriter, b []byte) {
	if _, err := w.Write(b); err != nil {
		return
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encoding response", http.StatusInternalServerError)
		return
	}
	writeRaw(w, b)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	b, err := json.Marshal(map[string]string{"error": msg})
	if err != nil {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	send(w, b)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return hex.EncodeToString(b)
}

// clientKey tells the limiter which client sent the request. Behind a
// proxy, use the address the proxy reports instead.
func clientKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		next.ServeHTTP(w, r.WithContext(auth.WithClient(r.Context(), host)))
	})
}
