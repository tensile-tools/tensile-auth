package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// streamKeepAlive is how often an idle event stream sends a comment, so
// proxies keep the connection open.
const streamKeepAlive = 15 * time.Second

// broadcaster tells every /v1/events/stream subscriber when the auth
// tables change, so an SDK cache drops what it holds. It is up only while
// it hears every change: on Postgres, while pgstore.Watch listens; on
// SQLite, always, because one process makes every change.
type broadcaster struct {
	mu   sync.Mutex
	up   bool
	subs map[chan struct{}]struct{}
}

func newBroadcaster(up bool) *broadcaster {
	return &broadcaster{up: up, subs: map[chan struct{}]struct{}{}}
}

// subscribe returns a channel that receives a value after each change,
// and is closed when the broadcaster goes down or the server shuts down.
// It returns false while the broadcaster is down.
func (b *broadcaster) subscribe() (chan struct{}, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.up {
		return nil, false
	}
	ch := make(chan struct{}, 1)
	b.subs[ch] = struct{}{}
	return ch, true
}

func (b *broadcaster) unsubscribe(ch chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.subs[ch]; ok {
		delete(b.subs, ch)
		close(ch)
	}
}

// publish tells every subscriber about a change. A subscriber that hasn't
// read the last one yet needs no second: one invalidation clears all.
func (b *broadcaster) publish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// closeAll ends every stream, so a subscriber reconnects and clears its
// cache. It runs when the broadcaster goes down and at shutdown, which
// would otherwise wait for streams that never end.
func (b *broadcaster) closeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		delete(b.subs, ch)
		close(ch)
	}
}

// Invalidate implements pgstore.Invalidator: Watch heard a change.
func (b *broadcaster) Invalidate() { b.publish() }

// SetBypass implements pgstore.Invalidator: Watch can't listen (true), or
// listens again (false). While it can't, no stream is served, so no SDK
// trusts a cache that could miss a change.
func (b *broadcaster) SetBypass(on bool) {
	b.mu.Lock()
	b.up = !on
	b.mu.Unlock()
	if on {
		b.closeAll()
	}
}

// fanout passes Watch's calls to the cache, if any, and the broadcaster.
type fanout struct {
	cache interface {
		Invalidate()
		SetBypass(bool)
	}
	b *broadcaster
}

func (f fanout) Invalidate() {
	if f.cache != nil {
		f.cache.Invalidate()
	}
	f.b.Invalidate()
}

func (f fanout) SetBypass(on bool) {
	if f.cache != nil {
		f.cache.SetBypass(on)
	}
	f.b.SetBypass(on)
}

// quietEvents are the events that change nothing a cache holds: refused
// attempts and their summaries. Every other event publishes.
var quietEvents = map[auth.EventKind]bool{
	auth.EventFactorRejected: true, auth.EventAttemptThrottled: true, auth.EventTokenRejected: true,
	auth.EventAccessDenied: true, auth.EventFailuresSkipped: true,
}

// observe publishes a change that this process made. On Postgres, Watch
// hears it too, and other replicas' changes; on SQLite, this is how
// subscribers hear every change.
func (b *broadcaster) observe(_ context.Context, ev auth.Event) {
	if !quietEvents[ev.Kind] {
		b.publish()
	}
}

var streamUnavailable = auth.Problem{
	Status: http.StatusServiceUnavailable, Code: "unavailable", Title: "The server can't hear every change right now",
	Fix: "Bypass the cache, and connect again in a few seconds.",
}

// stream serves GET /v1/events/stream: server-sent events that tell the
// SDK to clear its cache. It sends ready once subscribed, then
// invalidate after each change. The stream ends when the server stops
// hearing changes; the SDK bypasses its cache until it reconnects.
func (v *v1) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	ch, up := v.events.subscribe()
	if !up || !ok {
		w.Header().Set("Retry-After", "1")
		authhttp.WriteProblem(w, r, streamUnavailable)
		return
	}
	defer v.events.unsubscribe(ch)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(s string) bool {
		if _, err := fmt.Fprint(w, s); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send("retry: 1000\nevent: ready\ndata: {}\n\n") {
		return
	}
	tick := time.NewTicker(streamKeepAlive)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case _, open := <-ch:
			if !open {
				return
			}
			if !send("event: invalidate\ndata: {}\n\n") {
				return
			}
		case <-tick.C:
			if !send(": keep-alive\n\n") {
				return
			}
		}
	}
}
