package authhttp

import (
	"errors"
	"net/http"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// Header names of Device Bound Session Credentials (DBSC).
const (
	DeviceRegistrationHeader = "Secure-Session-Registration"
	DeviceResponseHeader     = "Secure-Session-Response"
	DeviceChallengeHeader    = "Secure-Session-Challenge"
	DeviceSessionIDHeader    = "Sec-Secure-Session-Id"
)

type deviceBound struct {
	prefix   string
	lifetime time.Duration
	// retired means DBSC is off: nothing new is bound, and bound browsers
	// are moved back to plain cookies on their next refresh.
	retired bool
}

// WithDeviceBound turns on Device Bound Session Credentials (DBSC). It is
// off by default. After a sign-in, browsers that support it bind the
// session to a key in their hardware, and the session cookie then lives
// only lifetime (0 means auth.DefaultDeviceBoundLifetime, 10 minutes). To
// renew it, the browser proves the key at prefix + "/refresh", so a stolen
// cookie stops working within lifetime and can't be renewed elsewhere.
// Serve [DeviceBound] at prefix. Browsers without DBSC ignore it and keep
// a plain cookie.
//
// To turn DBSC off after it was on, replace this option with
// [WithDeviceBoundRetired] and keep [DeviceBound] served. Removing both
// signs out every bound browser within lifetime: its refresh fails, and
// its short-lived cookie expires.
func WithDeviceBound(prefix string, lifetime time.Duration) Option {
	return withDevice(prefix, lifetime, false)
}

// WithDeviceBoundRetired turns DBSC off without signing anyone out. It
// binds no new sessions. A browser that bound a session earlier proves
// its key at prefix + "/refresh" one last time, as before, and gets a
// plain cookie for the session's whole lifetime and an instruction to end
// the device-bound session. Until then, the bound session's tokens still
// expire after lifetime, so a copied cookie doesn't become long-lived.
// Serve [DeviceBound] at prefix, with refresh public.
//
// Keep it until the longest session that could have been bound has
// expired; after that, remove it and the route.
func WithDeviceBoundRetired(prefix string, lifetime time.Duration) Option {
	return withDevice(prefix, lifetime, true)
}

func withDevice(prefix string, lifetime time.Duration, retired bool) Option {
	if lifetime <= 0 {
		lifetime = auth.DefaultDeviceBoundLifetime
	}
	d := &deviceBound{prefix: strings.TrimSuffix(prefix, "/"), lifetime: lifetime, retired: retired}
	return func(c *config) { c.device = d }
}

// offerDeviceBinding asks a DBSC browser to bind the session behind p.
func offerDeviceBinding(w http.ResponseWriter, r *http.Request, svc *auth.Service, p auth.Principal) {
	d := configFrom(r).device
	if d == nil || d.retired || p.Kind != auth.SessionHuman {
		return
	}
	ch, err := svc.RegistrationChallenge(r.Context(), p)
	if err != nil {
		return // without a challenge, the session stays a plain cookie
	}
	w.Header().Set(DeviceRegistrationHeader, `(ES256 RS256);path="`+d.prefix+`/start";challenge="`+ch+`"`)
}

// deviceExpired reports whether p's token is past the device-bound
// lifetime of a bound session: a cookie the browser should have renewed,
// so most likely a copy taken elsewhere. It applies in retired mode too.
func (c *config) deviceExpired(r *http.Request, svc *auth.Service, p auth.Principal) (bool, error) {
	if c.device == nil || p.IssuedAt.IsZero() || p.Kind != auth.SessionHuman {
		return false, nil
	}
	if svc.Runtime().Now().Sub(p.IssuedAt) <= c.device.lifetime+time.Minute {
		return false, nil
	}
	return svc.DeviceBound(r.Context(), p.Session)
}

// DeviceBound serves the DBSC endpoints under the prefix given to
// [WithDeviceBound] or [WithDeviceBoundRetired]: POST start binds the
// signed-in session to the browser's key, and POST refresh renews the
// cookie after a proof of it. Mount it behind [Middleware], with start
// for signed-in sessions and refresh public: the browser refreshes after
// the cookie expired. In retired mode, start binds nothing and refresh
// moves the session back to a plain cookie.
func DeviceBound(svc *auth.Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /start", func(w http.ResponseWriter, r *http.Request) {
		d := configFrom(r).device
		p, ok := auth.FromContext(r.Context())
		if d != nil && d.retired {
			writeJSON(w, map[string]bool{"continue": false})
			return
		}
		if d == nil || !ok {
			WriteProblem(w, r, auth.Describe(auth.ErrDeviceProof))
			return
		}
		binding, tok, err := svc.BindDevice(r.Context(), p, r.Header.Get(DeviceResponseHeader))
		if err != nil {
			Error(w, r, err)
			return
		}
		SetCookie(w, tok, svc.Runtime().Now().Add(d.lifetime))
		writeJSON(w, sessionInstructions(d, binding.ID))
	})
	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) { refreshDevice(w, r, svc) })
	return mux
}

// refreshDevice answers a DBSC refresh: a challenge, then a renewed
// cookie after a proof, or in retired mode a plain cookie and the end of
// the device-bound session.
func refreshDevice(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	d := configFrom(r).device
	id := strings.Trim(r.Header.Get(DeviceSessionIDHeader), `"`)
	if d == nil || id == "" {
		WriteProblem(w, r, auth.Describe(auth.ErrDeviceProof))
		return
	}
	proof := r.Header.Get(DeviceResponseHeader)
	if proof == "" {
		ch, err := svc.RefreshChallenge(r.Context(), id)
		if err != nil {
			Error(w, r, err) // a 401 ends the browser's device-bound session
			return
		}
		w.Header().Set(DeviceChallengeHeader, `"`+ch+`";id="`+id+`"`)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	refresh := svc.RefreshDevice
	if d.retired {
		refresh = svc.UnbindDevice
	}
	tok, p, err := refresh(r.Context(), id, proof)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		// The session ended: tell the browser to drop the binding.
		writeJSON(w, endInstructions(id))
		return
	case err != nil:
		Error(w, r, err) // a 401 ends the browser's device-bound session
		return
	}
	if d.retired {
		// A plain cookie for the session's lifetime, and the end of
		// the device-bound session.
		SetCookie(w, tok, p.ExpiresAt)
		writeJSON(w, endInstructions(id))
		return
	}
	SetCookie(w, tok, minTime(svc.Runtime().Now().Add(d.lifetime), p.ExpiresAt))
	writeJSON(w, sessionInstructions(d, id))
}

// endInstructions tells the browser to end the device-bound session id.
func endInstructions(id string) map[string]any {
	return map[string]any{"session_identifier": id, "continue": false}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

type deviceScope struct {
	IncludeSite bool `json:"include_site"`
}

type deviceCredential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes"`
}

type deviceInstructions struct {
	SessionIdentifier string             `json:"session_identifier"`
	RefreshURL        string             `json:"refresh_url"`
	Scope             deviceScope        `json:"scope"`
	Credentials       []deviceCredential `json:"credentials"`
}

func sessionInstructions(d *deviceBound, id string) deviceInstructions {
	return deviceInstructions{
		SessionIdentifier: id,
		RefreshURL:        d.prefix + "/refresh",
		Scope:             deviceScope{IncludeSite: false},
		Credentials: []deviceCredential{{
			Type: "cookie", Name: CookieName, Attributes: "Path=/; Secure; HttpOnly; SameSite=Lax",
		}},
	}
}
