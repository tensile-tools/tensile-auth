package authadmin_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

func ExampleNew() {
	svc, err := auth.New(memstore.New())
	if err != nil {
		panic(err)
	}
	admins := map[auth.UserID]bool{"alice": true}
	admin, err := authadmin.New(svc, func(_ *http.Request, p auth.Principal) error {
		if !admins[p.User] {
			return authadmin.ErrNotAdmin
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/admin/", authhttp.Middleware(svc)(http.StripPrefix("/admin", admin)))

	ctx := context.Background()
	tok, _, err := svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/admin/v1/users/alice", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	fmt.Println(rec.Code, rec.Body.String()[:40])
	// Output: 200 {"user":{"id":"alice","live_sessions":1,
}
