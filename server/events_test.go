package server

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// openStream connects to /v1/events/stream and returns its lines.
func (s *v1Server) openStream(t *testing.T, key string) (status int, lines <-chan string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url+"/v1/events/stream", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set(AppKeyHeader, key)
	}
	res, err := http.DefaultClient.Do(req) //nolint:bodyclose // the reader goroutine closes it
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan string, 64)
	go func() {
		defer res.Body.Close()
		defer close(out)
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			out <- sc.Text()
		}
	}()
	return res.StatusCode, out
}

// waitEvent returns once lines carries "event: name", or fails after
// within.
func waitEvent(t *testing.T, lines <-chan string, name string, within time.Duration) {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("the stream ended before event %s", name)
			}
			if l == "event: "+name {
				return
			}
		case <-deadline:
			t.Fatalf("no event %s within %v", name, within)
		}
	}
}

func TestARevocationReachesTheStreamWithin100ms(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	if status, _ := s.openStream(t, ""); status != http.StatusUnauthorized {
		t.Errorf("a stream without an app key: %d", status)
	}
	if status, _ := s.openStream(t, "tsx_nope"); status != http.StatusUnauthorized {
		t.Errorf("a stream with a wrong app key: %d", status)
	}
	_, p, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	status, lines := s.openStream(t, s.key)
	if status != http.StatusOK {
		t.Fatalf("stream: %d", status)
	}
	waitEvent(t, lines, "ready", time.Second)
	start := time.Now()
	if err := s.a.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, lines, "invalidate", 100*time.Millisecond)
	t.Logf("the revocation reached the stream in %v", time.Since(start))
}

func TestTheStreamEndsWhileChangesCantBeHeard(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	status, lines := s.openStream(t, s.key)
	if status != http.StatusOK {
		t.Fatalf("stream: %d", status)
	}
	waitEvent(t, lines, "ready", time.Second)
	// The watcher lost its connection: every stream ends, so each SDK
	// bypasses its cache, and no new stream starts until it listens again.
	s.a.deps.events.SetBypass(true)
	deadline := time.After(time.Second)
	for open := true; open; {
		select {
		case _, open = <-lines:
		case <-deadline:
			t.Fatal("the stream didn't end when the watcher went down")
		}
	}
	if down, body := s.callWith(t, http.MethodGet, "/v1/events/stream", nil, nil); down != http.StatusServiceUnavailable || !strings.Contains(string(body), "unavailable") {
		t.Errorf("a stream while the watcher is down: %d %s", down, body)
	}
	s.a.deps.events.SetBypass(false)
	status, lines = s.openStream(t, s.key)
	if status != http.StatusOK {
		t.Fatalf("stream after the watcher came back: %d", status)
	}
	waitEvent(t, lines, "ready", time.Second)
}
