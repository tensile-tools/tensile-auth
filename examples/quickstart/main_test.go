package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQuickstartStartsAndServesThePageAndClient(t *testing.T) {
	t.Parallel()
	h, err := newServer(t.Context())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	for path, want := range map[string]string{"/": "createAuthClient", "/auth/client/index.js": "createAuthClient"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:8080"+path, http.NoBody))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("GET %s: %d", path, w.Code)
		}
	}
}
