// Package authroutes serves every route the browser client calls, so an
// app gets passkey and email and password sign-up, sign-in, step-up, TOTP,
// recovery codes, and sign-out from one call:
//
//	mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins(origin))
//	authroutes.Mount(mux, authroutes.Config{Passkeys: pk, Passwords: pw})
//	if err := mux.Check(); err != nil { log.Fatal(err) }
//
// It also serves the browser client itself under Config.Prefix + /client/,
// so a page needs no build step: import { createAuthClient } from
// '/auth/client/index.js'.
//
// For the account elements in the browser client, it serves the signed-in
// person's own account: GET /approvals, their inbox of agent approvals,
// and /approvals/{id} with begin, finish, and deny, to decide one with a
// passkey; GET /sessions and POST /sessions/{id}/revoke and
// /sessions/revoke-others; GET /activity, their audit events and whether
// the audit chain verifies; and, with Config.Recovery, GET
// /recovery/sign-ins and POST /recovery/undo; and, with Config.TOTP, GET
// /totp/status, whether their authenticator app is on, locked, or not
// set up, and POST /totp/remove. Each of these routes refuses agents,
// and reads or changes only the signed-in person's own sessions, agents,
// events, approvals, and authenticator app.
//
// For links in email, it serves two pages that change nothing when they
// load, Config.Prefix + /password/confirm and /password/reset: each posts
// the code from the URL fragment only when the person presses its
// button, so mail scanners that open links spend nothing. Point
// password.Config.Links at them with [Links].
//
// Each route is registered with its rule, so [authhttp.Mux.Check] and
// authtest.Routes cover them like the app's own. Every response is JSON;
// every refusal is a problem (RFC 9457) that the client reads. Routes live
// under Config.Prefix, "/auth" by default, and match the client's
// defaultEndpoints.
package authroutes

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/client"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
	"tensile.tools/auth/recovery"
	"tensile.tools/auth/totp"
)

// Config says what to mount. Passkeys is required, and so is one of
// Passwords and PasskeyOnly.
type Config struct {
	// Passkeys runs the ceremonies.
	Passkeys *passkey.Passkeys
	// Passwords adds email and password sign-up, sign-in, confirmation,
	// reset, step-up, and settings. Email and password sign-in is on
	// unless PasskeyOnly is set, so Mount panics when neither is set.
	Passwords *password.Passwords
	// PasskeyOnly turns email and password sign-in off, as a visible
	// choice.
	PasskeyOnly bool
	// TOTP, when set, adds TOTP enrolment and the second-factor step.
	TOTP *totp.TOTP
	// Recovery, when set, adds recovery codes: generating them and signing
	// in with one.
	Recovery *recovery.Codes
	// Prefix is where the routes live. Default "/auth".
	Prefix string
	// NewUser creates the account for a sign-up and returns its ID. The
	// default makes a random ID; replace it to create a row in your users
	// table. name is what the person typed, at most 128 bytes.
	NewUser func(r *http.Request, name string) (auth.UserID, error)
	// Scopes returns the scopes a new session of u holds. Default none.
	Scopes func(r *http.Request, u auth.UserID) []string
	// Issuer names the app in authenticator apps, for TOTP. Default
	// "tensile-auth".
	Issuer string
	// DeviceBound turns on Device Bound Session Credentials (DBSC). Then
	// browsers that support it bind each session to a key in their
	// hardware and renew a short-lived cookie with it, so a stolen cookie
	// stops working within minutes; other browsers are unaffected. It is
	// off by default. Turning it off after it was on signs no one out: the
	// refresh route stays, and moves each bound browser back to a plain
	// cookie (see authhttp.WithDeviceBoundRetired).
	DeviceBound bool
	// DeviceBoundLifetime is how long a device-bound cookie lives. Default
	// auth.DefaultDeviceBoundLifetime, 10 minutes.
	DeviceBoundLifetime time.Duration
	// Preset, when set, is the preset the service and the password
	// package were built from. Mount checks that the configuration
	// matches it: passkey-only@1 needs PasskeyOnly, the others need
	// Passwords, and a preset with a recovery gate needs Recovery. It
	// adds GET /setup, which answers what the account has and what to
	// offer it now.
	Preset *preset.Preset
}

// Mount registers every route on mux. It panics without Config.Passkeys,
// and unless exactly one of Config.Passwords and Config.PasskeyOnly is
// set. Each panic names the Config field and the fix. They are setup
// errors, so Mount panics rather than return an error, as
// http.ServeMux.Handle does for a bad pattern.
func Mount(mux *authhttp.Mux, cfg Config) {
	switch {
	case cfg.Passkeys == nil:
		panic("authroutes: Config.Passkeys is nil: set it to the *passkey.Passkeys that passkey.New returns")
	case cfg.Passwords == nil && !cfg.PasskeyOnly:
		panic("authroutes: Config sets neither Passwords nor PasskeyOnly: set Config.Passwords to the *password.Passwords " +
			"that password.New returns to serve email and password sign-in, or set Config.PasskeyOnly to true to serve passkeys only")
	case cfg.Passwords != nil && cfg.PasskeyOnly:
		panic("authroutes: Config sets both Passwords and PasskeyOnly: remove Config.PasskeyOnly to serve email and password " +
			"sign-in, or remove Config.Passwords to serve passkeys only")
	}
	checkPreset(&cfg)
	if cfg.Prefix == "" {
		cfg.Prefix = "/auth"
	}
	if cfg.NewUser == nil {
		cfg.NewUser = randomUser
	}
	if cfg.Scopes == nil {
		cfg.Scopes = func(*http.Request, auth.UserID) []string { return nil }
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "tensile-auth"
	}
	h := &handlers{cfg: cfg, svc: mux.Service(), chain: newChainChecker(mux.Service())}
	p := cfg.Prefix
	signedIn := authhttp.Need(auth.Need{Action: "auth.session", Assurance: auth.AssuranceRecovering, Human: true})
	mux.HandleFunc("POST "+p+"/passkey/sign-up/begin", authhttp.Public, h.signUpBegin)
	mux.HandleFunc("POST "+p+"/passkey/sign-up/finish", authhttp.Public, h.signUpFinish)
	mux.HandleFunc("POST "+p+"/passkey/sign-in/begin", authhttp.Public, h.signInBegin)
	mux.HandleFunc("POST "+p+"/passkey/sign-in/finish", authhttp.Public, h.signInFinish)
	mux.HandleFunc("POST "+p+"/passkey/step-up/begin", signedIn, h.stepUpBegin)
	mux.HandleFunc("POST "+p+"/passkey/step-up/finish", signedIn, h.stepUpFinish)
	mux.HandleFunc("POST "+p+"/passkey/add/begin", signedIn, h.addBegin)
	mux.HandleFunc("POST "+p+"/passkey/add/finish", signedIn, h.addFinish)
	mux.HandleFunc("GET "+p+"/passkey/credentials", signedIn, h.credentials)
	mux.HandleFunc("POST "+p+"/sign-out", authhttp.Public, h.signOut)
	mux.HandleFunc("GET "+p+"/me", signedIn, h.me)
	mux.Handle("GET "+p+"/client/", authhttp.Public, http.StripPrefix(p+"/client/", clientFiles()))
	dbsc := http.StripPrefix(p+"/dbsc", authhttp.DeviceBound(h.svc))
	if cfg.DeviceBound {
		mux.Configure(authhttp.WithDeviceBound(p+"/dbsc", cfg.DeviceBoundLifetime))
		mux.Handle("POST "+p+"/dbsc/start", signedIn, dbsc)
	} else {
		mux.Configure(authhttp.WithDeviceBoundRetired(p+"/dbsc", cfg.DeviceBoundLifetime))
	}
	mux.Handle("POST "+p+"/dbsc/refresh", authhttp.Public, dbsc)
	if cfg.TOTP != nil {
		mux.HandleFunc("POST "+p+"/totp/verify", authhttp.Public, h.totpVerify)
		mux.HandleFunc("POST "+p+"/totp/enroll", signedIn, h.totpEnroll)
		mux.HandleFunc("POST "+p+"/totp/confirm", signedIn, h.totpConfirm)
		mux.HandleFunc("GET "+p+"/totp/status", personOnly("auth.totp.status"), h.totpStatus)
		mux.HandleFunc("POST "+p+"/totp/remove", personOnly("auth.totp.remove"), h.totpRemove)
	}
	if cfg.Recovery != nil {
		mux.HandleFunc("POST "+p+"/recovery/sign-in", authhttp.Public, h.recoverySignIn)
		mux.HandleFunc("POST "+p+"/recovery/generate", signedIn, h.recoveryGenerate)
		mux.HandleFunc("POST "+p+"/recovery/confirm", signedIn, h.recoveryConfirm)
	}
	if cfg.Preset != nil {
		mux.HandleFunc("GET "+p+"/setup", signedIn, h.setup)
	}
	if cfg.Passwords != nil {
		h.mountPasswords(mux, signedIn)
	}
	h.mountAccount(mux)
}

type handlers struct {
	cfg   Config
	svc   *auth.Service
	chain *chainChecker
}

// signUpCookie binds a sign-up's two steps to one browser.
const signUpCookie = "__Host-signup"

const maxBody = 64 << 10

func (h *handlers) signUpBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Name == "" || len(in.Name) > 128 {
		authhttp.Error(w, r, fmt.Errorf("%w: name must be 1 to 128 bytes", auth.ErrInvalidInput))
		return
	}
	user, err := h.cfg.NewUser(r, in.Name)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	binding := randomString()
	opts, err := h.cfg.Passkeys.BeginFirstRegistration(r.Context(), user,
		passkey.User{Name: in.Name, DisplayName: in.DisplayName, Label: authhttp.DeviceLabel(r.UserAgent())}, binding)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: signUpCookie, Value: binding, Path: "/", MaxAge: 600, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeRaw(w, opts)
}

func (h *handlers) signUpFinish(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(signUpCookie)
	if err != nil {
		authhttp.Error(w, r, auth.ErrSignInIncomplete)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	_, proof, err := h.cfg.Passkeys.FinishRegistration(r.Context(), c.Value, body)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: signUpCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	h.signIn(w, r, proof)
}

func (h *handlers) signInBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Conditional bool `json:"conditional"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	opts, err := h.cfg.Passkeys.BeginLogin(r.Context(), passkey.LoginOptions{Conditional: in.Conditional})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *handlers) signInFinish(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	proof, err := h.cfg.Passkeys.FinishLogin(r.Context(), body)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	h.signIn(w, r, proof)
}

// signIn starts the session, or answers what the account still needs.
func (h *handlers) signIn(w http.ResponseWriter, r *http.Request, proof auth.Proof) {
	res, err := authhttp.SignIn(w, r, h.svc, proof, auth.StartOptions{Scopes: h.cfg.Scopes(r, proof.User)})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	if len(res.Needs) > 0 {
		writeJSON(w, map[string]any{"needs": res.Needs})
		return
	}
	writeJSON(w, state(res.Principal))
}

func (h *handlers) stepUpBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	opts, err := h.cfg.Passkeys.BeginStepUp(r.Context(), p)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *handlers) stepUpFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	proof, err := h.cfg.Passkeys.FinishStepUp(r.Context(), p, body)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	stepped, err := authhttp.StepUp(w, r, h.svc, proof)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, state(stepped))
}

func (h *handlers) addBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Label string `json:"label"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Label == "" {
		in.Label = authhttp.DeviceLabel(r.UserAgent())
	}
	opts, err := h.cfg.Passkeys.BeginRegistration(r.Context(), p, passkey.User{Label: in.Label})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *handlers) addFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	cred, proof, err := h.cfg.Passkeys.FinishRegistration(r.Context(), string(p.Session), body)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	// A new passkey proves who the person is: step the session up with it,
	// which also ends recovery mode.
	stepped, err := authhttp.StepUp(w, r, h.svc, proof)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"label": cred.Label, "session": state(stepped)})
}

func (h *handlers) credentials(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	acc, err := h.cfg.Passkeys.AcceptedCredentials(r.Context(), p)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, acc)
}

func (h *handlers) signOut(w http.ResponseWriter, r *http.Request) {
	if err := authhttp.SignOut(w, r, h.svc); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) me(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, state(p))
}

func (h *handlers) totpVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	pending, err := authhttp.PendingSignIn(r, h.svc)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	proof, err := h.cfg.TOTP.Verify(r.Context(), pending.First, in.Code)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	p, err := authhttp.CompleteSignIn(w, r, h.svc, proof)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, state(p))
}

func (h *handlers) totpEnroll(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	uri, err := h.cfg.TOTP.Enroll(r.Context(), p, h.cfg.Issuer, string(p.User))
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]string{"uri": uri})
}

func (h *handlers) totpConfirm(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	proof, err := h.cfg.TOTP.Confirm(r.Context(), p, in.Code)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	stepped, err := authhttp.StepUp(w, r, h.svc, proof)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, state(stepped))
}

// totpStatusJSON is the person's TOTP factor, as GET /totp/status
// answers it. An unconfirmed factor counts as not set up.
type totpStatusJSON struct {
	Enrolled  bool       `json:"enrolled"`
	Confirmed bool       `json:"confirmed"`
	Locked    bool       `json:"locked"`
	Since     *time.Time `json:"since,omitempty"`
}

func toTOTPStatusJSON(s totp.Status) totpStatusJSON {
	out := totpStatusJSON{Enrolled: s.Enrolled, Confirmed: s.Confirmed, Locked: s.Locked}
	if !s.Since.IsZero() {
		out.Since = &s.Since
	}
	return out
}

// totpStatus answers the signed-in person's own TOTP status. It reads
// the user from the session only, so no request can name another person.
func (h *handlers) totpStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	s, err := h.cfg.TOTP.Status(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, toTOTPStatusJSON(s))
}

// totpRemove removes the signed-in person's TOTP factor. TOTP.Remove
// checks totp.NeedRemove, so it needs a sign-in from the last
// totp.FreshFor, and the client steps up when it is older.
func (h *handlers) totpRemove(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h.cfg.TOTP.Remove(r.Context(), p); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, totpStatusJSON{})
}

func (h *handlers) recoverySignIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	proof, err := h.cfg.Recovery.Check(r.Context(), in.Code)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	h.signIn(w, r, proof)
}

func (h *handlers) recoveryGenerate(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	codes, err := h.cfg.Recovery.Generate(r.Context(), p)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"codes": codes})
}

func (h *handlers) recoveryConfirm(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := h.cfg.Recovery.Confirm(r.Context(), p, in.Code); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]bool{"confirmed": true})
}

// checkPreset panics when cfg doesn't match cfg.Preset.
func checkPreset(cfg *Config) {
	p := cfg.Preset
	switch {
	case p == nil:
	case !p.Passwords && !cfg.PasskeyOnly:
		panic("authroutes: " + string(p.Name) + " has no passwords; set Config.PasskeyOnly")
	case p.Passwords && cfg.Passwords == nil:
		panic("authroutes: " + string(p.Name) + " serves passwords; set Config.Passwords from p.PasswordConfig")
	case p.Recovery.Gate && cfg.Recovery == nil:
		panic("authroutes: " + string(p.Name) + " holds full sessions until recovery codes are confirmed; set Config.Recovery")
	}
}

// setup answers what the session's account has toward a full session,
// and what to offer it now. The client passes lastOffered, when it last
// showed a skippable offer, as an RFC 3339 time, or nothing.
func (h *handlers) setup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var last time.Time
	if v := r.URL.Query().Get("lastOffered"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			authhttp.Error(w, r, fmt.Errorf("%w: lastOffered must be an RFC 3339 time", auth.ErrInvalidInput))
			return
		}
		last = t
	}
	s, err := h.svc.Setup(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]any{
		"preset": h.cfg.Preset.Name, "setup": s,
		"offer": h.cfg.Preset.ShouldOffer(s, last, h.svc.Runtime().Now()),
	})
}

// clientFiles serves the compiled browser client. Browsers revalidate on
// every load against an ETag of the file's content, so an upgrade takes
// effect at once and an unchanged file costs a 304.
func clientFiles() http.Handler {
	files := http.FileServerFS(client.FS)
	etags := map[string]string{}
	if err := fs.WalkDir(client.FS, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(client.FS, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		etags[name] = `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`
		return nil
	}); err != nil {
		panic(err) // the embedded files are always readable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if tag, ok := etags[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			w.Header().Set("ETag", tag)
		}
		files.ServeHTTP(w, r)
	})
}

// sessionJSON is what the routes answer about the signed-in session.
type sessionJSON struct {
	User         auth.UserID   `json:"user"`
	Assurance    string        `json:"assurance"`
	Methods      []auth.Method `json:"methods"`
	RecoveryOnly bool          `json:"recoveryOnly"`
	ExpiresAt    time.Time     `json:"expiresAt"`
	// EmailVerified is set after a password sign-in, so the page can ask
	// an unverified person to confirm their address.
	EmailVerified *bool `json:"emailVerified,omitempty"`
}

func state(p auth.Principal) sessionJSON {
	return sessionJSON{User: p.User, Assurance: p.Assurance().String(), Methods: p.Methods, RecoveryOnly: p.RecoveryOnly(), ExpiresAt: p.ExpiresAt}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		authhttp.Error(w, r, fmt.Errorf("%w: the body is unreadable or over %d bytes", auth.ErrInvalidInput, maxBody))
		return nil, false
	}
	return body, true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := readBody(w, r)
	if !ok {
		return false
	}
	if len(body) == 0 {
		return true
	}
	if err := json.Unmarshal(body, v); err != nil {
		authhttp.Error(w, r, fmt.Errorf("%w: the body isn't the expected JSON", auth.ErrInvalidInput))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encoding failed", http.StatusInternalServerError)
		return
	}
	writeRaw(w, b)
}

func writeRaw(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(b); err != nil { //nolint:gosec // G705: JSON with a JSON content type, which browsers don't render
		return // the client has gone
	}
}

func randomString() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand doesn't fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func randomUser(*http.Request, string) (auth.UserID, error) {
	return auth.UserID("usr_" + randomString()), nil
}
