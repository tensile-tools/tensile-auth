package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPayAsksShowsTheLinkAndWaits runs pay against a server that refuses
// the first request with an approval and runs the held retry.
func TestPayAsksShowsTheLinkAndWaits(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer agent-token" || r.URL.Path != "/api/v1/tasks/7/paid" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Tensile-Approval") == "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			writeJSON(t, w, map[string]any{
				"code": "human_required", "title": "A person must do this",
				"challenge": map[string]any{"approval": map[string]any{
					"id": "apr_1", "url": "https://errands.test/approve/apr_1", "summary": "Pay $120.00 to the plumber",
					"expires_in": 300, "wait_hint": "wait=60",
				}},
			})
			return
		}
		if r.Header.Get("Tensile-Approval") != "apr_1" || r.Header.Get("Prefer") != "wait=60" {
			http.Error(w, "the retry lacks the approval or the wait", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := &cli{api: srv.URL, token: "agent-token", http: srv.Client()}
	var out bytes.Buffer
	if err := c.pay(t.Context(), []string{"7"}, &out); err != nil {
		t.Fatalf("pay: %v\n%s", err, out.String())
	}
	for _, want := range []string{"Pay $120.00 to the plumber", "https://errands.test/approve/apr_1", "▀", "Task 7 is paid"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
	if calls.Load() != 2 {
		t.Errorf("%d requests, want 2: the ask and one held retry", calls.Load())
	}
}

func TestPayStopsWhenThePersonDeclines(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		if r.Header.Get("Tensile-Approval") == "" {
			writeJSON(t, w, map[string]any{"code": "human_required", "challenge": map[string]any{"approval": map[string]any{
				"id": "apr_1", "url": "https://errands.test/approve/apr_1", "summary": "Pay", "expires_in": 300,
			}}})
			return
		}
		writeJSON(t, w, map[string]any{"code": "approval_denied", "title": "Request denied"})
	}))
	defer srv.Close()
	c := &cli{api: srv.URL, token: "agent-token", http: srv.Client()}
	if err := c.pay(t.Context(), []string{"7"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("pay after a denial: err = %v", err)
	}
}

// writeJSON writes v as the response body.
func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}
