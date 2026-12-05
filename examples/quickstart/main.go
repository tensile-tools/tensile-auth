// Command quickstart is passkey sign-in in one file: run it, open
// http://localhost:8080, and press Continue.
package main

import (
	"context"
	_ "embed"
	"log"
	"log/slog"
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/ratelimit"
)

//go:embed index.html
var page []byte

const origin = "http://localhost:8080"

func main() {
	mux, err := newServer(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("open %s", origin)
	srv := &http.Server{Addr: "localhost:8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// newServer builds the whole app: the auth service, passkeys, every
// sign-in route, and the page. svc.Run seals the audit log until ctx
// ends.
func newServer(ctx context.Context) (http.Handler, error) {
	store := memstore.New()
	limiter, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		return nil, err
	}
	svc, err := auth.New(store, auth.WithLimiter(limiter), auth.WithLogger(slog.Default())) //nolint:contextcheck // New takes no context
	if err != nil {
		return nil, err
	}
	go svc.Run(ctx)
	pk, err := passkey.New(svc, store, passkey.Config{RPID: "localhost", RPName: "Quickstart", Origins: []string{origin}})
	if err != nil {
		return nil, err
	}
	mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins(origin))
	authroutes.Mount(mux, authroutes.Config{Passkeys: pk, PasskeyOnly: true})
	mux.HandleFunc("GET /{$}", authhttp.Public, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if _, werr := w.Write(page); werr != nil {
			return // the browser went away
		}
	})
	err = mux.Check()
	return mux, err
}
