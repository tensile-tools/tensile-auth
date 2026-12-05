package password_test

import (
	"errors"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
	"tensile.tools/auth/ratelimit"
)

// entryPoints calls every entry point of the package once, as a signed-in
// human where one is needed, and returns each one's error.
func entryPoints(t *testing.T, f *fixture, who auth.Principal) map[string]error {
	t.Helper()
	ctx := t.Context()
	out := map[string]error{}
	out["SignUp"] = f.pw.SignUp(ctx, password.SignUpInput{Address: "new@example.com", Password: goodPassword, Binding: "b"})
	_, out["Confirm"] = f.pw.Confirm(ctx, "tse_whatever", password.Confirmer{Binding: "b"})
	_, out["SignIn"] = f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{})
	_, out["Verify"] = f.pw.Verify(ctx, who, goodPassword)
	out["ResendVerification"] = f.pw.ResendVerification(ctx, who)
	for name, call := range extraEntryPoints {
		out[name] = call(t, f, who)
	}
	return out
}

// extraEntryPoints are added by the tests of later flows.
var extraEntryPoints = map[string]func(*testing.T, *fixture, auth.Principal) error{}

func TestLimiterRunsBeforeAnyWork(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", false)
	_, who := f.session(t, "alice", auth.MethodPassword)
	f.lim.block("*")
	f.store.take()
	f.mail.take()
	before := password.Hashes(f.pw)
	for name, err := range entryPoints(t, f, who) {
		if !errors.Is(err, auth.ErrThrottled) {
			t.Errorf("%s: err = %v, want ErrThrottled", name, err)
		}
	}
	if calls := f.store.take(); len(calls) != 0 {
		t.Errorf("throttled calls reached the store: %v", calls)
	}
	if n := password.Hashes(f.pw) - before; n != 0 {
		t.Errorf("throttled calls ran %d hashes", n)
	}
	if msgs := f.mail.take(); len(msgs) != 0 {
		t.Errorf("throttled calls sent %d messages", len(msgs))
	}
}

func TestMailerOutageDoesntChangeTheAnswer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "held", "held@example.com", true)
	f.mail.err = errors.New("smtp down")
	for _, address := range []string{"held@example.com", "free@example.com"} {
		if err := f.pw.SignUp(t.Context(), password.SignUpInput{Address: address, Password: goodPassword, Binding: "b"}); err != nil {
			t.Fatalf("SignUp(%s) with the mailer down: %v", address, err)
		}
	}
	for name, err := range forgotWithOutage(t, f) {
		if err != nil {
			t.Fatalf("%s with the mailer down: %v", name, err)
		}
	}
	if !strings.Contains(f.logged(), "the mailer failed") {
		t.Fatalf("the outage wasn't logged: %s", f.logged())
	}
}

// forgotWithOutage is filled in by the tests of the reset flow.
var forgotWithOutage = func(*testing.T, *fixture) map[string]error { return nil }

func TestSecretsNeverReachEventsLogsOrErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	f.mail.err = errors.New("smtp down: every message is logged")
	var errs []error
	record := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	address := "Secret.Person@example.com"
	record(f.pw.SignUp(ctx, password.SignUpInput{Address: address, Password: goodPassword, Binding: "b"}))
	record(f.pw.SignUp(ctx, password.SignUpInput{Address: address, Password: "short", Binding: "b"}))
	_, err := f.pw.SignIn(ctx, address, otherPassword, password.SignInOptions{})
	record(err)
	res, err := f.pw.SignIn(ctx, address, goodPassword, password.SignInOptions{})
	record(err)
	code := f.mail.last(t, password.MessageVerify).Token.Reveal()
	_, err = f.pw.Confirm(ctx, code, password.Confirmer{Password: otherPassword})
	record(err)
	_, who := f.session(t, res.Proof.User, auth.MethodPassword)
	_, err = f.pw.Verify(ctx, who, otherPassword)
	record(err)
	for _, call := range extraSecretCalls {
		record(call(t, f, who))
	}
	pw, err := f.store.Store.Password(ctx, res.Proof.User)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{goodPassword, otherPassword, "secret.person", "Secret.Person", pw.Hash, code, code[4:], res.Device.Reveal()}
	var haystack []string
	for _, e := range f.events(t) {
		haystack = append(haystack, strings.Join([]string{string(e.Kind), string(e.User), e.Factor, e.Action, string(e.Reason), e.Client, e.Detail, e.Source}, " "))
	}
	haystack = append(haystack, f.logged())
	for _, e := range errs {
		haystack = append(haystack, e.Error(), auth.Describe(e).Detail, auth.Describe(e).Fix)
	}
	for _, h := range haystack {
		for _, s := range secrets {
			if s != "" && strings.Contains(h, s) {
				t.Fatalf("%q leaked into %q", s, h)
			}
		}
	}
	if len(f.events(t, auth.EventEmailAdded)) == 0 || f.logged() == "" {
		t.Fatal("the test saw no events or logs to check")
	}
}

// extraSecretCalls are added by the tests of later flows.
var extraSecretCalls []func(*testing.T, *fixture, auth.Principal) error

func TestDefaultRulesNameEveryAction(t *testing.T) {
	t.Parallel()
	rules := ratelimit.DefaultRules()
	for _, action := range []string{
		password.ActionSignUp, password.ActionConfirm, password.ActionSignIn, password.ActionVerify, password.ActionChange,
		password.ActionForgot, password.ActionReset, password.ActionAdd, password.ActionChangeEmail, password.ActionResend,
	} {
		if _, ok := rules.Actions[action]; !ok {
			t.Errorf("ratelimit.DefaultRules has no rule for %s", action)
		}
	}
}
