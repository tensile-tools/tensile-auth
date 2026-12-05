package authroutes

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"strings"

	"tensile.tools/auth/password"
)

// pageFiles holds the pages that open links from email.
//
//go:embed pages/*.html pages/*.js
var pageFiles embed.FS

var pageTemplates = template.Must(template.ParseFS(pageFiles, "pages/*.html"))

// Links returns the pages that Mount serves for links in email, for
// password.Config.Links: origin is the application's origin, for example
// "https://app.example.com", and prefix is Config.Prefix, "/auth" when
// empty.
func Links(origin, prefix string) password.Links {
	if prefix == "" {
		prefix = "/auth"
	}
	base := strings.TrimSuffix(origin, "/") + prefix
	return password.Links{Confirm: base + "/password/confirm", Reset: base + "/password/reset"}
}

// pageCSP lets a link page run only its own script and talk only to its
// own origin, and forbids framing, so no other site can trick a person
// into pressing its button.
const pageCSP = "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

// page renders the page that opens links of one kind. It changes nothing:
// it shows a button that posts the code from the URL fragment, which the
// server never sees.
func (h *handlers) page(name string) http.HandlerFunc {
	var b bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&b, name, struct{ Prefix string }{h.cfg.Prefix}); err != nil {
		panic("authroutes: rendering " + name + ": " + err.Error())
	}
	body := b.Bytes()
	return func(w http.ResponseWriter, _ *http.Request) {
		pageHeaders(w, "text/html; charset=utf-8")
		if _, err := w.Write(body); err != nil {
			return // the client has gone
		}
	}
}

func (*handlers) linkScript(w http.ResponseWriter, _ *http.Request) {
	body, err := pageFiles.ReadFile("pages/link.js")
	if err != nil {
		http.Error(w, "missing script", http.StatusInternalServerError)
		return
	}
	pageHeaders(w, "text/javascript; charset=utf-8")
	if _, err := w.Write(body); err != nil {
		return // the client has gone
	}
}

func pageHeaders(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}
