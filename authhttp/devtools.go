package authhttp

import (
	"encoding/json"
	"net/http"
	"time"

	auth "tensile.tools/auth"
)

// FreshUntilHeader tells the browser client until when the session passes
// step-up checks, so it can prompt before a request instead of after a
// refusal. See [WithFreshHeader].
const FreshUntilHeader = "Tensile-Auth-Fresh-Until"

// AssuranceHeader carries the session's assurance next to
// [FreshUntilHeader].
const AssuranceHeader = "Tensile-Auth-Assurance"

// WithFreshHeader sets Tensile-Auth-Fresh-Until on responses to human
// sessions that are fresh within d, to when that ends in RFC 3339, and
// Tensile-Auth-Assurance to the session's level. Use the window the app's
// sensitive routes use, for example 10 minutes.
func WithFreshHeader(d time.Duration) Option { return func(c *config) { c.fresh = d } }

func (c *config) freshHeaders(w http.ResponseWriter, svc *auth.Service, p auth.Principal) {
	if c.fresh <= 0 || p.Kind != auth.SessionHuman {
		return
	}
	w.Header().Set(AssuranceHeader, p.Assurance().String())
	if p.Fresh(svc.Runtime().Now(), c.fresh) {
		w.Header().Set(FreshUntilHeader, p.AuthenticatedAt.Add(c.fresh).UTC().Format(time.RFC3339))
	}
}

// DevTools serves the browser client's developer panel, under a prefix
// such as "/auth/dev/": GET state shows the caller's principal, POST stale
// makes the session look a day older, and POST recovery switches to a
// session in recovery mode. It answers 404 unless the service has
// auth.WithDevTools, which [Mux.Check] refuses outside localhost. Mount it
// behind [Middleware].
func DevTools(svc *auth.Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			unauthorized(w, r)
			return
		}
		writeJSON(w, devState(p))
	})
	mux.HandleFunc("POST /stale", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(CookieName)
		if err != nil {
			unauthorized(w, r)
			return
		}
		tok, p, err := svc.DevAge(r.Context(), c.Value, 24*time.Hour)
		if err != nil {
			Error(w, r, err)
			return
		}
		SetCookie(w, tok, p.ExpiresAt)
		writeJSON(w, devState(p))
	})
	mux.HandleFunc("POST /recovery", func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok || p.Kind != auth.SessionHuman {
			unauthorized(w, r)
			return
		}
		tok, np, err := svc.DevRecoverySession(r.Context(), p.User)
		if err != nil {
			Error(w, r, err)
			return
		}
		SetCookie(w, tok, np.ExpiresAt)
		writeJSON(w, devState(np))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !svc.Runtime().DevTools() {
			WriteProblem(w, r, auth.Describe(auth.ErrNotFound))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type devStateJSON struct {
	User            auth.UserID    `json:"user"`
	Session         auth.SessionID `json:"session"`
	Kind            string         `json:"kind"`
	Assurance       string         `json:"assurance"`
	Methods         []auth.Method  `json:"methods"`
	Scopes          []string       `json:"scopes"`
	AuthenticatedAt time.Time      `json:"authenticated_at"`
	IssuedAt        time.Time      `json:"issued_at"`
	ExpiresAt       time.Time      `json:"expires_at"`
	RecoveryOnly    bool           `json:"recovery_only"`
}

func devState(p auth.Principal) devStateJSON {
	kind := "human"
	if p.IsAgent() {
		kind = "agent"
	}
	return devStateJSON{
		User: p.User, Session: p.Session, Kind: kind, Assurance: p.Assurance().String(), Methods: p.Methods,
		Scopes: p.Scopes, AuthenticatedAt: p.AuthenticatedAt, IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt,
		RecoveryOnly: p.RecoveryOnly(),
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}
