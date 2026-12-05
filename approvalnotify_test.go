package auth_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// syncBuffer is a log destination that tests can read while goroutines
// write to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// waitFor waits until the log holds want.
func (s *syncBuffer) waitFor(t *testing.T, want string) {
	t.Helper()
	for range 500 {
		s.mu.Lock()
		ok := strings.Contains(s.b.String(), want)
		s.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the log never said %q", want)
}

type notified struct {
	a   auth.Approval
	url string
}

func TestApprovalNotifierRunsOncePerNewApproval(t *testing.T) {
	t.Parallel()
	calls := make(chan notified, 8)
	f := newFixture(t, auth.WithApprovalURL("https://app.example/approve/"),
		auth.WithApprovalNotifier(func(_ context.Context, a auth.Approval, url string) error {
			calls <- notified{a, url}
			return nil
		}))
	ctx := t.Context()
	// A refused request notifies nobody.
	if _, _, _, err := approvalFixture(t, f, auth.Need{Human: true, Scopes: []string{"repo"}}); !errors.Is(err, auth.ErrScopeMissing) {
		t.Fatalf("an agent without the scope: err = %v", err)
	}
	_, agent, req, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-calls:
		if n.a.ID != req.ID || n.url != "https://app.example/approve/"+req.ID || n.a.Action.Summary != req.Action.Summary {
			t.Fatalf("the notification: %+v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification for a new approval")
	}
	// Asking again returns the pending approval and notifies nobody.
	for range 3 {
		if _, err = f.svc.RequestApproval(ctx, agent, req.Action, testNeed); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case n := <-calls:
		t.Fatalf("a notification for a repeated request: %+v", n)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestApprovalNotifierNeverBlocksOrFailsTheRequest checks that a slow,
// failing, or panicking notifier leaves the request alone, logs, and that
// the request's end doesn't cancel the notification.
func TestApprovalNotifierNeverBlocksOrFailsTheRequest(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	release := make(chan struct{})
	gotCtx := make(chan error, 1)
	var mode sync.Map
	f := newFixture(t, auth.WithLogger(slog.New(slog.NewTextHandler(&log, nil))),
		auth.WithApprovalNotifier(func(ctx context.Context, a auth.Approval, _ string) error {
			m, _ := mode.Load(a.Action.Resource)
			switch m {
			case "block":
				<-release
				gotCtx <- ctx.Err()
			case "fail":
				return errors.New("mail server down")
			case "panic":
				panic("boom")
			}
			return nil
		}))
	_, human := f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	_, agent := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	ask := func(resource, m string) {
		t.Helper()
		mode.Store(resource, m)
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		_, err := f.svc.RequestApproval(ctx, agent, auth.Action{Kind: "repo.delete", Resource: resource, Summary: "Delete " + resource}, testNeed)
		cancel()
		if err != nil || time.Since(start) > 2*time.Second {
			t.Fatalf("asking with a notifier that does %s: %v after %v", m, err, time.Since(start))
		}
	}
	ask("acme/slow", "block")
	ask("acme/fail", "fail")
	log.waitFor(t, "mail server down")
	ask("acme/panic", "panic")
	log.waitFor(t, "approval notifier panicked")
	close(release)
	select {
	case err := <-gotCtx:
		if err != nil {
			t.Fatalf("the notification's context ended with the request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the slow notification never finished")
	}
}

// TestApprovalNotificationsAreBounded checks that notifications that hang
// hold at most MaxApprovalNotifications goroutines; more are logged and
// dropped.
func TestApprovalNotificationsAreBounded(t *testing.T) {
	t.Parallel()
	var log syncBuffer
	release := make(chan struct{})
	f := newFixture(t, auth.WithLogger(slog.New(slog.NewTextHandler(&log, nil))),
		auth.WithApprovalNotifier(func(context.Context, auth.Approval, string) error {
			<-release
			return nil
		}))
	_, human := f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	_, agent := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	for i := range auth.MaxApprovalNotifications + 1 {
		res := "acme/" + strings.Repeat("x", i+1)
		if _, err := f.svc.RequestApproval(t.Context(), agent, auth.Action{Kind: "repo.delete", Resource: res, Summary: "Delete " + res}, testNeed); err != nil {
			t.Fatal(err)
		}
	}
	log.waitFor(t, "approval notifier busy")
	close(release)
}
