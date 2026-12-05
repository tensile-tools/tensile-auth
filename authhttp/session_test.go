package authhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

func cookieFrom(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestSignInHelpersSetAndClearCookies(t *testing.T) {
	t.Parallel()
	store := memstore.New()
	svc, err := auth.New(store)
	if err != nil {
		t.Fatal(err)
	}
	now := svc.Runtime().Now()
	req := func(cookies ...*http.Cookie) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tensile.example/auth", http.NoBody)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		return r
	}

	// A passkey signs in at once.
	w := httptest.NewRecorder()
	passkey := auth.Proof{User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: now, UserVerified: true}
	res, err := authhttp.SignIn(w, req(), svc, passkey, auth.StartOptions{})
	if err != nil || len(res.Needs) != 0 || cookieFrom(t, w, authhttp.CookieName) == nil {
		t.Fatalf("passkey SignIn: %+v, %v; session cookie %v", res, err, cookieFrom(t, w, authhttp.CookieName))
	}

	// A recovery code on an account with TOTP waits for TOTP.
	if err = store.PutTOTP(t.Context(), auth.TOTPRecord{User: "alice", Sealed: []byte("x"), CreatedAt: now, ConfirmedAt: now}); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: now}
	res, err = authhttp.SignIn(w, req(), svc, recovery, auth.StartOptions{})
	pending := cookieFrom(t, w, authhttp.PendingCookieName)
	if err != nil || !slices.Equal(res.Needs, []auth.Method{auth.MethodTOTP}) || pending == nil || cookieFrom(t, w, authhttp.CookieName) != nil {
		t.Fatalf("recovery SignIn: %+v, %v", res, err)
	}
	if !pending.HttpOnly || !pending.Secure {
		t.Fatalf("pending cookie %+v isn't HttpOnly and Secure", pending)
	}
	w = httptest.NewRecorder()
	totp := auth.Proof{User: "alice", Method: auth.MethodTOTP, Factor: "totp", At: now}
	p, err := authhttp.CompleteSignIn(w, req(pending), svc, totp)
	session := cookieFrom(t, w, authhttp.CookieName)
	if err != nil || !p.MultiFactor() || session == nil || cookieFrom(t, w, authhttp.PendingCookieName).MaxAge >= 0 {
		t.Fatalf("CompleteSignIn: %+v, %v", p, err)
	}
	if _, err := authhttp.CompleteSignIn(httptest.NewRecorder(), req(), svc, totp); !errors.Is(err, auth.ErrSignInIncomplete) {
		t.Fatalf("CompleteSignIn without a pending cookie: err = %v", err)
	}

	// Step-up rotates the cookie.
	w = httptest.NewRecorder()
	if _, err := authhttp.StepUp(w, req(session), svc, passkey); err != nil {
		t.Fatal(err)
	}
	rotated := cookieFrom(t, w, authhttp.CookieName)
	if rotated == nil || rotated.Value == session.Value {
		t.Fatal("StepUp didn't rotate the session cookie")
	}

	// Sign-out revokes the session and clears the cookie.
	signOut := authhttp.Middleware(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := authhttp.SignOut(w, r, svc); err != nil {
			t.Error(err)
		}
	}))
	w = httptest.NewRecorder()
	signOut.ServeHTTP(w, req(rotated))
	if c := cookieFrom(t, w, authhttp.CookieName); c == nil || c.MaxAge >= 0 {
		t.Fatal("SignOut didn't clear the cookie")
	}
	if _, err := svc.Authenticate(t.Context(), rotated.Value); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("the signed-out session still works: %v", err)
	}
}
