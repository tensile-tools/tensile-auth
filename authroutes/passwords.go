package authroutes

import (
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/password"
)

// knownCookie holds a known-device token from a password sign-in. It gives
// no access: it gives this browser its own limit for the account.
const knownCookie = "__Host-known"

// knownMaxAge matches the lifetime of a known-device token.
const knownMaxAge = 90 * 24 * time.Hour

// resetCookie binds a reset to the browser that asked for it, so the
// typed code in the reset message works only there.
const resetCookie = "__Host-reset"

// mountPasswords registers the email and password routes.
func (h *handlers) mountPasswords(mux *authhttp.Mux, signedIn authhttp.Rule) {
	p := h.cfg.Prefix
	mux.HandleFunc("POST "+p+"/password/sign-up", authhttp.Public, h.passwordSignUp)
	mux.HandleFunc("POST "+p+"/password/sign-in", authhttp.Public, h.passwordSignIn)
	mux.HandleFunc("POST "+p+"/password/confirm", authhttp.Public, h.passwordConfirm)
	mux.HandleFunc("POST "+p+"/password/forgot", authhttp.Public, h.passwordForgot)
	mux.HandleFunc("POST "+p+"/password/reset", authhttp.Public, h.passwordReset)
	mux.HandleFunc("POST "+p+"/password/step-up", signedIn, h.passwordStepUp)
	mux.HandleFunc("POST "+p+"/password/change", signedIn, h.passwordChange)
	mux.HandleFunc("POST "+p+"/password/add", signedIn, h.passwordAdd)
	mux.HandleFunc("POST "+p+"/password/remove", signedIn, h.passwordRemove)
	mux.HandleFunc("POST "+p+"/email/change", signedIn, h.emailChange)
	mux.HandleFunc("POST "+p+"/email/resend", signedIn, h.emailResend)
	mux.HandleFunc("GET "+p+"/password/status", signedIn, h.passwordStatus)
	// Pages for links in email. A GET changes nothing; the page posts
	// the code to the routes above when the person presses its button.
	mux.HandleFunc("GET "+p+"/password/confirm", authhttp.Public, h.page("confirm.html"))
	mux.HandleFunc("GET "+p+"/password/reset", authhttp.Public, h.page("reset.html"))
	mux.HandleFunc("GET "+p+"/password/link.js", authhttp.Public, h.linkScript)
}

func setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(maxAge / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if maxAge < 0 {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func accepted(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	if _, err := w.Write([]byte("{}")); err != nil {
		return // the client has gone
	}
}

func (h *handlers) passwordSignUp(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	binding := randomString()
	if err := h.cfg.Passwords.SignUp(r.Context(), password.SignUpInput{Address: in.Email, Password: in.Password, Binding: binding}); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	// The binding lives as long as the confirmation code, so the browser
	// that signed up can type the code until it expires.
	setCookie(w, signUpCookie, binding, h.cfg.Passwords.ConfirmTTL())
	accepted(w)
}

func (h *handlers) passwordSignIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.cfg.Passwords.SignIn(r.Context(), in.Email, in.Password, password.SignInOptions{Device: cookieValue(r, knownCookie)})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	if !res.Device.IsZero() {
		setCookie(w, knownCookie, res.Device.Reveal(), knownMaxAge)
	}
	out, err := authhttp.SignIn(w, r, h.svc, res.Proof, auth.StartOptions{Scopes: h.cfg.Scopes(r, res.Proof.User)})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	if len(out.Needs) > 0 {
		writeJSON(w, map[string]any{"needs": out.Needs, "emailVerified": res.Verified})
		return
	}
	s := state(out.Principal)
	s.EmailVerified = &res.Verified
	writeJSON(w, s)
}

func (h *handlers) passwordConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	who, _ := auth.FromContext(r.Context())
	conf, err := h.cfg.Passwords.Confirm(r.Context(), in.Code, password.Confirmer{
		Principal: who, Binding: cookieValue(r, signUpCookie), Password: in.Password,
	})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	if conf.Kind == password.KindSignUp {
		setCookie(w, signUpCookie, "", -1)
	}
	writeJSON(w, conf)
}

func (h *handlers) passwordForgot(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	binding := randomString()
	if err := h.cfg.Passwords.Forgot(r.Context(), in.Email, password.ForgotOptions{Binding: binding, KnownDevice: cookieValue(r, knownCookie)}); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	setCookie(w, resetCookie, binding, h.cfg.Passwords.ResetTTL())
	accepted(w)
}

func (h *handlers) passwordReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code       string `json:"code"`
		Password   string `json:"password"`
		KeepTokens bool   `json:"keepTokens"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	opts := password.ResetOptions{KeepTokens: in.KeepTokens, Binding: cookieValue(r, resetCookie)}
	if _, err := h.cfg.Passwords.Reset(r.Context(), in.Code, in.Password, opts); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	// Reset ended every session, this browser's too.
	authhttp.ClearCookie(w)
	setCookie(w, resetCookie, "", -1)
	writeJSON(w, map[string]bool{"reset": true})
}

func (h *handlers) passwordStepUp(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	proof, err := h.cfg.Passwords.Verify(r.Context(), p, in.Password)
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

func (h *handlers) passwordChange(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Current          string `json:"current"`
		Next             string `json:"next"`
		EndOtherSessions bool   `json:"endOtherSessions"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.cfg.Passwords.Change(r.Context(), p, in.Current, in.Next, password.ChangeOptions{EndOtherSessions: in.EndOtherSessions})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, res)
}

func (h *handlers) passwordAdd(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.cfg.Passwords.Add(r.Context(), p, password.AddInput{Address: in.Email, Password: in.Password})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, res)
}

func (h *handlers) passwordRemove(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		EndOtherSessions bool `json:"endOtherSessions"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.cfg.Passwords.Remove(r.Context(), p, password.RemoveOptions{EndOtherSessions: in.EndOtherSessions})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, res)
}

func (h *handlers) emailChange(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Email string `json:"email"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := h.cfg.Passwords.ChangeEmail(r.Context(), p, in.Email); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	accepted(w)
}

func (h *handlers) emailResend(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h.cfg.Passwords.ResendVerification(r.Context(), p); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	accepted(w)
}

func (h *handlers) passwordStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	st, err := h.cfg.Passwords.Status(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, st)
}
