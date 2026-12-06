package authhttp

import (
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// ReturnToParam is the query parameter that carries the path a sign-in
// page sends the person back to after they sign in.
const ReturnToParam = "return_to"

// maxReturnTo caps the length of a return-to path, in bytes.
const maxReturnTo = 2048

// WithSignInPage sets the application's sign-in page, a path on its own
// origin such as "/signin". With it, a signed-out person whose browser
// opens a page that needs a person gets a 303 redirect to that page, with
// the page they opened in the return_to query parameter, instead of a
// 401 problem. The sign-in elements read return_to and go back there
// after sign-in.
//
// The redirect applies to the approval page from [WithApprovalURL] or
// auth.WithApprovalURL, and to every path in pages and under it, for
// example oauth.DefaultDevicePage. It applies only to GET and HEAD
// requests whose Accept header prefers text/html over JSON, so an API
// client or a fetch still gets the 401 problem. [Mux.Check] refuses a
// sign-in page that isn't a path on the application's origin.
func WithSignInPage(signIn string, pages ...string) Option {
	return func(c *config) {
		c.signIn = signIn
		c.signInFirst = append(c.signInFirst, pages...)
	}
}

// SafeReturnTo returns s when a sign-in page may send the browser to it
// after sign-in, and false for anything else. Only a path on the same
// origin passes: it starts with one "/", has no scheme, host, or
// fragment, no backslash, no space or control character, no "." or ".."
// segment, plain or percent-encoded, and is at most 2048 bytes.
// "//evil.example" and "/\evil.example" fail, because browsers read both
// as another host. "/.//evil.example" and "/x/..//evil.example" fail,
// because a URL parser removes the dot segments and leaves a path that
// starts with "//".
func SafeReturnTo(s string) (string, bool) {
	if !plainPath(s) {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	// A decoded path that starts with "//" or "/\" is another host to
	// some browsers once a page decodes it again.
	if strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/\\") || strings.ContainsAny(u.Path, "\\\r\n") {
		return "", false
	}
	// A dot segment, in the raw or the decoded path, is removed when the
	// path is resolved, so "/.//evil.example" resolves to "//evil.example".
	raw, _, _ := strings.Cut(s, "?")
	if hasDotSegment(raw) || hasDotSegment(u.Path) {
		return "", false
	}
	return s, true
}

// hasDotSegment reports whether p has a "." or ".." segment, where "%2e"
// and "%2E" count as ".".
func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		switch strings.ReplaceAll(strings.ToLower(seg), "%2e", ".") {
		case ".", "..":
			return true
		}
	}
	return false
}

// plainPath reports whether s is at most 2048 bytes, starts with one "/"
// that isn't followed by "/" or "\", and has no backslash, fragment,
// space, or control character.
func plainPath(s string) bool {
	if s == "" || len(s) > maxReturnTo || s[0] != '/' || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c == 0x7f || c == '\\' || c == '#' {
			return false
		}
	}
	return true
}

// signInRedirect sends a signed-out browser that opened a sign-in-first
// page to the sign-in page, and reports whether it did.
func (c *config) signInRedirect(w http.ResponseWriter, r *http.Request) bool {
	if c.signIn == "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) || !prefersHTML(r) {
		return false
	}
	if _, ok := SafeReturnTo(c.signIn); !ok || !c.isSignInFirst(r) {
		return false
	}
	to := c.signIn
	if back, ok := SafeReturnTo(r.URL.RequestURI()); ok {
		sep := "?"
		if strings.Contains(to, "?") {
			sep = "&"
		}
		to += sep + ReturnToParam + "=" + url.QueryEscape(back)
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
	return true
}

// isSignInFirst reports whether r opens the approval page or a page from
// WithSignInPage.
func (c *config) isSignInFirst(r *http.Request) bool {
	p := path.Clean("/" + r.URL.Path)
	for _, page := range c.signInFirst {
		if underPrefix(p, page) {
			return true
		}
	}
	for _, approve := range []string{c.approve, c.svcApprove} {
		if approve == "" {
			continue
		}
		u, err := url.Parse(approve)
		if err != nil || u.Path == "" || u.Path == "/" {
			continue
		}
		prefix := u.Path
		if strings.HasSuffix(prefix, "/") && strings.HasPrefix(p, prefix) && len(p) > len(prefix) || p == prefix {
			return true
		}
	}
	return false
}

// prefersHTML reports whether r's Accept header ranks text/html, or
// application/xhtml+xml, above JSON. A wildcard counts for neither, so
// fetch's default "*/*" isn't a browser navigation.
func prefersHTML(r *http.Request) bool {
	var htmlQ, jsonQ float64
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		q := 1.0
		if v, ok := params["q"]; ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		switch mt {
		case "text/html", "application/xhtml+xml":
			htmlQ = max(htmlQ, q)
		case "application/json", "application/problem+json":
			jsonQ = max(jsonQ, q)
		}
	}
	return htmlQ > 0 && htmlQ > jsonQ
}
