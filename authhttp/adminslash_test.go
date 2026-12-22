package authhttp_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

// Over a real connection, a path that ServeMux routes with first
// segment "admin" must hold the admin need.
func TestAdminPrefixHoldsForEncodedSlashes(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(allowAll{}))
	if err != nil {
		t.Fatal(err)
	}
	m := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithAdminPrefix("/admin/"))
	m.HandleFunc("GET /{section}/{id}", authhttp.Public, func(w http.ResponseWriter, r *http.Request) {
		if _, werr := io.WriteString(w, "SERVED section="+r.PathValue("section")+" id="+r.PathValue("id")); werr != nil {
			return
		}
	})
	if err = m.Check(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(m)
	defer srv.Close()
	for _, target := range []string{"/admin/users", "/admin/..%2Fusers", "/admin/x%2F..%2F..%2Fusers", "/%61dmin/users"} {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(c, "GET "+target+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		status, _, _ := strings.Cut(string(b), "\r\n")
		if !strings.Contains(status, "401") {
			t.Errorf("%s = %q, want 401", target, status)
		}
	}
}
