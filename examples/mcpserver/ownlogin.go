package main

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// appCookieName is the session cookie of the application's own login,
// which the -own-login mode stands in for. It isn't a tensile-auth
// session.
const appCookieName = "__Host-notes-app"

// appLoginTTL is how long the application's own session lasts. It is
// longer than oauth.ApproveFreshFor on purpose: approving a connection
// asks a person who signed in more than 10 minutes ago to sign in again.
const appLoginTTL = 12 * time.Hour

// appLogin is one sign-in to the application.
type appLogin struct {
	user     auth.UserID
	signedIn time.Time
}

// appLogins is the application's own session store, in memory.
type appLogins struct {
	mu   sync.Mutex
	byID map[string]appLogin
}

// user is the BridgeConfig.User function: it reads the application's own
// session cookie, never anything the bridge set.
func (l *appLogins) user(r *http.Request) (authhttp.AppUser, bool) {
	c, err := r.Cookie(appCookieName)
	if err != nil {
		return authhttp.AppUser{}, false
	}
	l.mu.Lock()
	s, ok := l.byID[c.Value]
	l.mu.Unlock()
	if !ok || time.Since(s.signedIn) > appLoginTTL {
		return authhttp.AppUser{}, false
	}
	return authhttp.AppUser{ID: s.user, AuthenticatedAt: s.signedIn, Scopes: Scopes}, true
}

// ownLogin is the application's own demo sign-in: it signs anyone in by
// name, with its own session cookie. Signing in again, as anyone,
// replaces the session, and the bridge starts a new tensile-auth session
// for it.
func (a *App) ownLogin(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.FormValue("next"))
	if r.Method != http.MethodPost {
		a.render(w, "login", map[string]any{"Next": next, "OwnLogin": true})
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		http.Error(w, "sign in from this site's own page", http.StatusForbidden)
		return
	}
	user := strings.TrimSpace(r.PostFormValue("user"))
	if user == "" || len(user) > 39 || strings.ContainsAny(user, " /\\") {
		http.Error(w, "choose a user name of 1 to 39 characters without spaces or slashes", http.StatusBadRequest)
		return
	}
	id := rand.Text()
	a.logins.mu.Lock()
	if old, err := r.Cookie(appCookieName); err == nil {
		delete(a.logins.byID, old.Value)
	}
	a.logins.byID[id] = appLogin{user: auth.UserID(user), signedIn: time.Now()}
	a.logins.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: appCookieName, Value: id, Path: "/", MaxAge: int(appLoginTTL / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // G710: localPath allows only local paths
}

// ownLogout ends the application's own session and the bridged session.
func (a *App) ownLogout(w http.ResponseWriter, r *http.Request) {
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		http.Error(w, "sign out from this site's own page", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(appCookieName); err == nil {
		a.logins.mu.Lock()
		delete(a.logins.byID, c.Value)
		a.logins.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: appCookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if err := authhttp.EndBridge(w, r, a.Service); err != nil {
		a.fail(w, "ending the bridged session", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
