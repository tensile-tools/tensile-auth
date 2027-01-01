package oauth_test

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"tensile.tools/auth/oauth"
)

// A client that hangs up during a shared metadata fetch doesn't
// fail the other requests waiting for it.
func TestHangUpDoesntFailASharedCIMDFetch(t *testing.T) {
	t.Parallel()
	d := newDocServer(t)
	id := d.url("/client.json")
	d.serve("/client.json", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, werr := io.WriteString(w, claudeLike(id)); werr != nil {
			return
		}
	})
	e := newEnv(t, withMCP, withCIMD(d, oauth.CIMDOpen))
	e.signed = true
	params := docParams(id, "http://127.0.0.1:4000/callback")
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(c, "GET "+oauth.PathAuthorize+"?"+params.Encode()+" HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	got := make(chan int, 1)
	go func() { s, _ := e.authorizeRaw(params); got <- s }()
	time.Sleep(100 * time.Millisecond)
	_ = c.Close()
	if s := <-got; s != http.StatusFound {
		t.Fatalf("a waiting request fails when another client hangs up: %d", s)
	}
}
