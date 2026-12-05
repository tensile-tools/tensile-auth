package oauth

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// errorPages finishes the responses of the authorization endpoint. It
// adds iss (RFC 9207) to every redirect that carries a code or an error,
// including the errors zitadel/oidc raises and redirects itself, and it
// shows errors that can't be redirected to the client, such as an
// unregistered redirect URI, as an HTML page for the person in the
// browser instead of JSON. Other endpoints pass through.
func errorPages(next http.Handler, issuer, interaction string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathAuthorize {
			next.ServeHTTP(w, r)
			return
		}
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if loc := rec.header.Get("Location"); loc != "" && rec.status >= 300 && rec.status < 400 {
			rec.header.Set("Location", withIss(loc, issuer, interaction))
		}
		ct := rec.header.Get("Content-Type")
		if rec.status < http.StatusBadRequest || !strings.HasPrefix(ct, "application/json") {
			for k, v := range rec.header {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.status)
			_, _ = w.Write(rec.body.Bytes()) //nolint:errcheck // the client left
			return
		}
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(rec.body.Bytes(), &e) //nolint:errcheck // an empty error still renders
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.WriteHeader(rec.status)
		_ = errorPage.Execute(w, e) //nolint:errcheck // the client left
	})
}

// withIss returns the authorization response loc with iss set to issuer
// when it carries a code or an error, in its query or, for a fragment
// response, its fragment. A redirect to the interaction page, or one that
// doesn't parse, is returned unchanged.
func withIss(loc, issuer, interaction string) string {
	if interaction != "" && strings.HasPrefix(loc, interaction) {
		return loc
	}
	u, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	set := func(raw string) (string, bool) {
		q, err := url.ParseQuery(raw)
		if err != nil || (!q.Has("code") && !q.Has("error")) {
			return raw, false
		}
		q.Set("iss", issuer)
		return q.Encode(), true
	}
	if q, ok := set(u.RawQuery); ok {
		u.RawQuery = q
	} else if f, ok := set(u.Fragment); ok {
		u.Fragment, u.RawFragment = f, ""
	}
	return u.String()
}

var errorPage = template.Must(template.New("error").Parse(`<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>Sign-in request failed</title>
<style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}</style>
<h1>This sign-in request can't continue</h1>
<p>The application that sent you here made an invalid request, so you weren't sent back to it.</p>
<p><code>{{.Error}}</code>{{with .Description}}: {{.}}{{end}}</p>`))

// recorder buffers a response.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(status int)      { r.status = status }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
