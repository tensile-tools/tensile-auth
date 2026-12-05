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
	"tensile.tools/auth/memstore"
)

type fakeLimiter struct {
	mu       sync.Mutex
	wait     time.Duration
	err      error
	allowed  []auth.Attempt
	reported []bool
}

func (l *fakeLimiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.allowed = append(l.allowed, a)
	return l.wait, l.err
}

func (l *fakeLimiter) Report(_ context.Context, _ auth.Attempt, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reported = append(l.reported, ok)
}

func TestLimiterThrottlesAndSeesTheClient(t *testing.T) {
	t.Parallel()
	l := &fakeLimiter{wait: 3 * time.Second}
	svc, err := auth.New(memstore.New(), auth.WithLimiter(l))
	if err != nil {
		t.Fatal(err)
	}
	rt := svc.Runtime()
	ctx := auth.WithClient(t.Context(), "203.0.113.7")
	err = rt.Allow(ctx, "passkey.finish_login", "")
	if !errors.Is(err, auth.ErrThrottled) || auth.RetryAfter(err) != 3*time.Second {
		t.Fatalf("Allow = %v (retry %v), want ErrThrottled after 3s", err, auth.RetryAfter(err))
	}
	rt.Report(ctx, "passkey.finish_login", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	if len(l.allowed) != 1 || l.allowed[0].Client != "203.0.113.7" || l.allowed[0].User != "" ||
		l.allowed[0].Action != "passkey.finish_login" || len(l.reported) != 1 || l.reported[0] {
		t.Fatalf("limiter saw %+v and reports %v", l.allowed, l.reported)
	}
	l.wait = 0
	if err := rt.Allow(ctx, "totp.verify", "alice"); err != nil {
		t.Fatalf("Allow with no wait = %v", err)
	}
}

func TestAllowTargetNamesTheTargetOnly(t *testing.T) {
	t.Parallel()
	l := &fakeLimiter{wait: time.Second}
	svc, err := auth.New(memstore.New(), auth.WithLimiter(l))
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithClient(t.Context(), "203.0.113.7")
	if err = svc.Runtime().AllowTarget(ctx, "password.sign_in", "abc123"); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("AllowTarget = %v, want ErrThrottled", err)
	}
	want := auth.Attempt{Action: "password.sign_in", Client: "203.0.113.7", Target: "abc123"}
	if len(l.allowed) != 1 || l.allowed[0] != want {
		t.Fatalf("limiter saw %+v, want %+v", l.allowed, want)
	}
	svc.FlushFailures(ctx)
	evs, err := svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventAttemptThrottled}})
	if err != nil || len(evs) != 1 || evs[0].User != "" || evs[0].Action != "password.sign_in" {
		t.Fatalf("throttled events = %+v, %v", evs, err)
	}
}

func TestLimiterOutageIsNotRejection(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(&fakeLimiter{err: errors.New("valkey down")}))
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"Allow":       func() error { return svc.Runtime().Allow(t.Context(), "passkey.finish_login", "") },
		"AllowTarget": func() error { return svc.Runtime().AllowTarget(t.Context(), "password.sign_in", "abc") },
	} {
		switch err := call(); {
		case err == nil:
			t.Fatalf("%s: a failing limiter let the attempt through", name)
		case errors.Is(err, auth.ErrThrottled), errors.Is(err, auth.ErrFactorRejected):
			t.Fatalf("%s: a limiter outage looks like a client error: %v", name, err)
		}
	}
}

func TestMissingLimiterIsLogged(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := auth.New(memstore.New(), auth.WithLogger(logger)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "no rate limiter") {
		t.Fatalf("no warning without a limiter; logs: %q", logs.String())
	}
	logs.Reset()
	if _, err := auth.New(memstore.New(), auth.WithLogger(logger), auth.WithLimiter(&fakeLimiter{})); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 {
		t.Fatalf("warning logged with a limiter: %q", logs.String())
	}
}

func TestFactorErrorsAreIndistinguishable(t *testing.T) {
	t.Parallel()
	reasons := []auth.Reason{
		auth.ReasonFactorUnknown, auth.ReasonFactorInvalid, auth.ReasonCeremonyInvalid,
		auth.ReasonCodeReused, auth.ReasonCloneSuspected, auth.ReasonFactorLocked,
	}
	msgs := map[string]bool{}
	for _, r := range reasons {
		err := auth.RejectFactor(r)
		if !errors.Is(err, auth.ErrFactorRejected) || errors.Is(err, auth.ErrUnauthenticated) || auth.ReasonOf(err) != r {
			t.Fatalf("RejectFactor(%s) = %v (reason %s)", r, err, auth.ReasonOf(err))
		}
		msgs[err.Error()] = true
	}
	if len(msgs) != 1 {
		t.Fatalf("factor errors differ by cause: %v", msgs)
	}
}
