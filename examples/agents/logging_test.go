package main

// logging_test.go: the auth middleware logs through the service's logger
// when the mux has no logger of its own, so a store failure isn't lost.

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/ratelimit"
)

func TestMiddlewareLogsThroughServiceLogger(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	_, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)

	var buf bytes.Buffer
	lim, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(ta.store, auth.WithLimiter(lim), auth.WithLogger(slog.New(slog.NewTextHandler(&buf, nil))))
	if err != nil {
		t.Fatal(err)
	}
	handler := authhttp.Middleware(svc)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	// Closing the store's database makes the next lookup fail.
	if err := ta.store.Close(); err != nil {
		t.Fatalf("close the store: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/api/v1/households", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(buf.String(), "authenticating request failed") {
		t.Errorf("the middleware didn't log the store failure through the service's logger: %q", buf.String())
	}
}
