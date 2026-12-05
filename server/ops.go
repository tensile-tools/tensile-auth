package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// readyTimeout bounds each readiness check.
const readyTimeout = time.Second

// ops serves the health endpoints on the ops listener, which the app's
// proxy never reaches.
type ops struct {
	log      *slog.Logger
	stopping atomic.Bool
	mu       sync.Mutex
	checks   []readyCheck
}

type readyCheck struct {
	name  string
	check func(context.Context) error
}

func newOps(log *slog.Logger) *ops { return &ops{log: log} }

// add registers a readiness check.
func (o *ops) add(name string, check func(context.Context) error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.checks = append(o.checks, readyCheck{name, check})
}

// ready runs every check and returns the failed ones by name.
func (o *ops) ready(ctx context.Context) map[string]string {
	failed := map[string]string{}
	if o.stopping.Load() {
		failed["shutdown"] = "the server is shutting down"
	}
	o.mu.Lock()
	checks := append([]readyCheck(nil), o.checks...)
	o.mu.Unlock()
	for _, c := range checks {
		cctx, cancel := context.WithTimeout(ctx, readyTimeout)
		err := c.check(cctx)
		cancel()
		if err != nil {
			failed[c.name] = err.Error()
		}
	}
	return failed
}

func (o *ops) handler() http.Handler {
	mux := http.NewServeMux()
	// livez checks nothing but that the process serves HTTP, so an
	// orchestrator restarts only a hung process.
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeOps(w, http.StatusOK, map[string]any{"live": true})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		failed := o.ready(r.Context())
		if len(failed) > 0 {
			o.log.LogAttrs(r.Context(), slog.LevelWarn, "not ready", slog.Any("failed", failed))
			writeOps(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "failed": failed})
			return
		}
		writeOps(w, http.StatusOK, map[string]any{"ready": true})
	})
	return mux
}

func writeOps(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return // the caller went away
	}
}
