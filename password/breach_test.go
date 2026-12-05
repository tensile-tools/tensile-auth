package password_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// breaches reports the passwords in set, or fails with err.
type breaches struct {
	mu   sync.Mutex
	set  map[string]bool
	err  error
	seen []string
}

func (b *breaches) Breached(_ context.Context, pw string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = append(b.seen, pw)
	return b.set[pw], b.err
}

func TestBreachedPasswordsAreRefused(t *testing.T) {
	t.Parallel()
	b := &breaches{set: map[string]bool{newPassword: true}}
	f := newFixture(t, func(c *password.Config) { c.Breached = b })
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, who := f.session(t, "alice", auth.MethodPassword)
	var pe *password.PolicyError
	if _, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); !errors.As(err, &pe) || pe.Rule != password.RuleBreached {
		t.Fatalf("Change to a breached password: err = %v", err)
	}
	if err := f.pw.SignUp(ctx, password.SignUpInput{Address: "b@example.com", Password: newPassword, Binding: "x"}); !errors.Is(err, password.ErrBreached) {
		t.Fatalf("SignUp with a breached password: err = %v", err)
	}
	code := resetCode(t, f, "alice@example.com")
	if _, err := f.pw.Reset(ctx, code, newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrBreached) {
		t.Fatalf("Reset to a breached password: err = %v", err)
	}
	// The reset code survives the refusal.
	if _, err := f.pw.Reset(ctx, code, "an unbreached long passphrase", password.ResetOptions{}); err != nil {
		t.Fatalf("Reset after a breach refusal: %v", err)
	}
	// The policy runs before the network check: a short password never
	// leaves the process.
	if err := f.pw.SignUp(ctx, password.SignUpInput{Address: "c@example.com", Password: "short", Binding: "x"}); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("SignUp with a short password: %v", err)
	}
	for _, s := range b.seen {
		if s == "short" {
			t.Fatal("a password that failed the local policy reached the breach check")
		}
	}
	if p := auth.Describe(&password.PolicyError{Rule: password.RuleBreached}); p.Code != password.CodeBreached {
		t.Fatalf("problem = %+v", p)
	}
}

func TestBreachOutageFollowsTheSetting(t *testing.T) {
	t.Parallel()
	down := &breaches{err: errors.New("network down")}
	accept := newFixture(t, func(c *password.Config) { c.Breached = down })
	if err := accept.pw.SignUp(t.Context(), password.SignUpInput{Address: "a@example.com", Password: newPassword, Binding: "x"}); err != nil {
		t.Fatalf("AcceptOnOutage: %v", err)
	}
	if !strings.Contains(accept.logged(), "breached-password check failed") {
		t.Fatalf("the outage wasn't logged: %s", accept.logged())
	}
	refuse := newFixture(t, func(c *password.Config) { c.Breached = down; c.BreachOutage = password.RefuseOnOutage })
	err := refuse.pw.SignUp(t.Context(), password.SignUpInput{Address: "a@example.com", Password: newPassword, Binding: "x"})
	var pe *password.PolicyError
	if err == nil || errors.As(err, &pe) || errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("RefuseOnOutage: err = %v, want a server error", err)
	}
	if auth.Describe(err).Status != 500 {
		t.Fatalf("RefuseOnOutage problem = %+v", auth.Describe(err))
	}
}
