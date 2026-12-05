package password_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/emailcode"
	"tensile.tools/auth/password"
)

// sloppy retypes a code as a person might: lower case, a space for the
// dash, and O for 0, I for 1.
func sloppy(code string) string {
	s := strings.ToLower(strings.Replace(code, "-", " ", 1))
	return strings.NewReplacer("0", "o", "1", "i").Replace(s)
}

// otherCode returns a well-formed typed code other than code.
func otherCode(code string) string {
	if strings.HasPrefix(code, "0") {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

func TestTypedCodesFinishOnTheStartingDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()

	// A sign-up: only the browser that signed up can type the code.
	signUp(t, f, "typed@example.com", goodPassword, "browser-1")
	m := f.mail.last(t, password.MessageConfirmSignUp)
	code := m.Code.Reveal()
	for name, by := range map[string]password.Confirmer{
		"another browser":      {Binding: "browser-2"},
		"no browser":           {},
		"the password instead": {Password: goodPassword},
	} {
		if _, err := f.pw.Confirm(ctx, code, by); !errors.Is(err, password.ErrCodeInvalid) {
			t.Fatalf("a typed code from %s: err = %v, want ErrCodeInvalid", name, err)
		}
	}
	conf, err := f.pw.Confirm(ctx, sloppy(code), password.Confirmer{Binding: "browser-1"})
	if err != nil || conf.Kind != password.KindSignUp || !conf.Created {
		t.Fatalf("Confirm with the typed code = %+v, %v", conf, err)
	}
	// The typed code spent the link.
	if _, err = f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Binding: "browser-1"}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("the link after the typed code: err = %v, want ErrCodeInvalid", err)
	}

	// An address change: only the session that asked can type the code.
	_, asked := f.session(t, conf.User, auth.MethodPassword)
	_, other := f.session(t, conf.User, auth.MethodPassword)
	if err = f.pw.ChangeEmail(ctx, asked, "moved@example.com"); err != nil {
		t.Fatal(err)
	}
	m = f.mail.last(t, password.MessageConfirmChange)
	if _, err = f.pw.Confirm(ctx, m.Code.Reveal(), password.Confirmer{Principal: other}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a typed code from another session: err = %v, want ErrCodeInvalid", err)
	}
	if conf, err = f.pw.Confirm(ctx, m.Code.Reveal(), password.Confirmer{Principal: asked}); err != nil || conf.Kind != password.KindChangeEmail {
		t.Fatalf("Confirm of the address change = %+v, %v", conf, err)
	}

	// A reset from a browser the account trusts: only that browser can
	// type the code.
	res, err := f.pw.SignIn(ctx, "moved@example.com", goodPassword, password.SignInOptions{})
	if err != nil || res.Device.IsZero() {
		t.Fatalf("SignIn = %+v, %v", res, err)
	}
	f.mail.take()
	if err = f.pw.Forgot(ctx, "moved@example.com", password.ForgotOptions{Binding: "reset-1", KnownDevice: res.Device.Reveal()}); err != nil {
		t.Fatal(err)
	}
	m = f.mail.last(t, password.MessageReset)
	if _, err = f.pw.Reset(ctx, m.Code.Reveal(), newPassword, password.ResetOptions{Binding: "reset-2"}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a typed reset code from another browser: err = %v, want ErrCodeInvalid", err)
	}
	if _, err = f.pw.Reset(ctx, m.Code.Reveal(), newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a typed reset code without a browser: err = %v, want ErrCodeInvalid", err)
	}
	// A policy failure keeps the code.
	if _, err = f.pw.Reset(ctx, m.Code.Reveal(), "short", password.ResetOptions{Binding: "reset-1"}); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("a typed reset with a short password: err = %v, want ErrTooShort", err)
	}
	if u, rerr := f.pw.Reset(ctx, sloppy(m.Code.Reveal()), newPassword, password.ResetOptions{Binding: "reset-1"}); rerr != nil || u != conf.User {
		t.Fatalf("Reset with the typed code = %q, %v", u, rerr)
	}
}

func TestALinkOnAnotherDeviceStillNeedsTheDesignsRule(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "phone@example.com", goodPassword, "laptop")
	link := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
	// The phone has neither the binding nor a session: the link alone
	// confirms nothing and keeps the code.
	if _, err := f.pw.Confirm(ctx, link, password.Confirmer{}); !errors.Is(err, password.ErrSignInToConfirm) {
		t.Fatalf("the link alone: err = %v, want ErrSignInToConfirm", err)
	}
	if conf, err := f.pw.Confirm(ctx, link, password.Confirmer{Password: goodPassword}); err != nil || !conf.Created {
		t.Fatalf("the link with the password = %+v, %v", conf, err)
	}
}

func TestTypedCodesDieAfterFiveWrongGuesses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "guess@example.com", goodPassword, "browser")
	m := f.mail.last(t, password.MessageConfirmSignUp)
	f.lim.take()
	for range emailcode.MaxTries {
		if _, err := f.pw.Confirm(ctx, otherCode(m.Code.Reveal()), password.Confirmer{Binding: "browser"}); !errors.Is(err, password.ErrCodeInvalid) {
			t.Fatalf("a wrong guess: err = %v, want ErrCodeInvalid", err)
		}
	}
	// Every guess passed the limiter for the client and for the device.
	var targeted int
	for _, a := range f.lim.take() {
		if a.Action == password.ActionConfirm && a.Target != "" {
			targeted++
		}
	}
	if targeted != emailcode.MaxTries {
		t.Fatalf("%d guesses passed the device limit, want %d", targeted, emailcode.MaxTries)
	}
	if _, err := f.pw.Confirm(ctx, m.Code.Reveal(), password.Confirmer{Binding: "browser"}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("the right code after 5 wrong guesses: err = %v, want ErrCodeInvalid", err)
	}
	// The link in the same email still works.
	if conf, err := f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Binding: "browser"}); err != nil || !conf.Created {
		t.Fatalf("the link after the typed code died = %+v, %v", conf, err)
	}
	// A throttled device can't guess.
	signUp(t, f, "throttled@example.com", goodPassword, "browser")
	f.lim.block(password.ActionConfirm)
	if _, err := f.pw.Confirm(ctx, f.mail.last(t, password.MessageConfirmSignUp).Code.Reveal(), password.Confirmer{Binding: "browser"}); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("a throttled guess: err = %v, want ErrThrottled", err)
	}
}

func TestConfirmingNeverStartsASession(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	signUp(t, f, "later@example.com", goodPassword, "browser")
	m := f.mail.last(t, password.MessageVerify)
	conf, err := f.pw.Confirm(ctx, m.Code.Reveal(), password.Confirmer{Binding: "browser"})
	if err != nil || conf.Kind != password.KindVerify {
		t.Fatalf("Confirm of a verify code by the browser that signed up = %+v, %v", conf, err)
	}
	if evs := f.events(t, auth.EventSessionStarted); len(evs) != 0 {
		t.Fatalf("a typed code started a session: %+v", evs)
	}
	if sessions, serr := f.svc.Sessions(ctx, conf.User); serr != nil || len(sessions) != 0 {
		t.Fatalf("sessions after Confirm = %+v, %v", sessions, serr)
	}
	if st, serr := f.pw.Status(ctx, conf.User); serr != nil || !st.Verified {
		t.Fatalf("Status = %+v, %v", st, serr)
	}
}

func TestCodeLifetimesFollowTheirKind(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	signUp(t, f, "slow@example.com", goodPassword, "b")
	confirm := f.mail.last(t, password.MessageConfirmSignUp)
	if err := f.pw.Forgot(ctx, "alice@example.com", password.ForgotOptions{}); err != nil {
		t.Fatal(err)
	}
	reset := f.mail.last(t, password.MessageReset)
	if f.pw.ConfirmTTL() != 24*time.Hour || f.pw.ResetTTL() != 10*time.Minute {
		t.Fatalf("ConfirmTTL %v and ResetTTL %v, want 24h and 10m", f.pw.ConfirmTTL(), f.pw.ResetTTL())
	}
	if !confirm.ExpiresAt.Equal(t0.Add(24*time.Hour)) || !reset.ExpiresAt.Equal(t0.Add(10*time.Minute)) || reset.ValidFor() != "10 minutes" {
		t.Fatalf("expiries %v and %v (%q)", confirm.ExpiresAt, reset.ExpiresAt, reset.ValidFor())
	}
	f.clock.Advance(10 * time.Minute)
	if _, err := f.pw.Reset(ctx, reset.Token.Reveal(), newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a reset code after 10 minutes: err = %v, want ErrCodeInvalid", err)
	}
	f.clock.Advance(24*time.Hour - 10*time.Minute - time.Second)
	if conf, err := f.pw.Confirm(ctx, confirm.Token.Reveal(), password.Confirmer{Binding: "b"}); err != nil || !conf.Created {
		t.Fatalf("a confirmation a second before 24 hours = %+v, %v", conf, err)
	}
	long := newFixture(t, func(c *password.Config) { c.ConfirmTTL = 72 * time.Hour })
	signUp(t, long, "long@example.com", goodPassword, "b")
	if m := long.mail.last(t, password.MessageConfirmSignUp); !m.ExpiresAt.Equal(t0.Add(72*time.Hour)) || m.ValidFor() != "3 days" {
		t.Fatalf("a 72-hour confirmation expires at %v (%q)", m.ExpiresAt, m.ValidFor())
	}
}

func TestMessagesCarryTheLinkAndTheCode(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *password.Config) {
		c.Links = password.Links{Confirm: "https://app.example/auth/password/confirm", Reset: "https://app.example/auth/password/reset"}
	})
	ctx := t.Context()
	signUp(t, f, "mail@example.com", goodPassword, "b")
	m := f.mail.last(t, password.MessageConfirmSignUp)
	code := m.Code.Reveal()
	if m.Link.Reveal() != "https://app.example/auth/password/confirm#code="+m.Token.Reveal() {
		t.Fatalf("link %q doesn't carry the link code in its fragment", m.Link.Reveal())
	}
	if len(code) != 9 || code[4] != '-' || !emailcode.IsTyped(code) || m.ValidFor() != "24 hours" {
		t.Fatalf("typed code %q valid for %q, want ABCD-EFGH for 24 hours", code, m.ValidFor())
	}
	if _, err := f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Binding: "b"}); err != nil {
		t.Fatal(err)
	}
	if m.CodePurpose() != "This code confirms your email address." || password.NeverShare != "Never share this code. We will never ask you for it." {
		t.Fatalf("the code's purpose %q", m.CodePurpose())
	}
	f.account(t, "alice", "alice@example.com", true)
	res, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.pw.Forgot(ctx, "alice@example.com", password.ForgotOptions{Binding: "r", KnownDevice: res.Device.Reveal()}); err != nil {
		t.Fatal(err)
	}
	if m = f.mail.last(t, password.MessageReset); !strings.HasPrefix(m.Link.Reveal(), "https://app.example/auth/password/reset#code=") || m.Code.IsZero() || m.CodePurpose() != "This code resets your password." {
		t.Fatalf("reset message = %+v", m)
	}
	// No device started an administrator's reset: the message has only
	// the link.
	if err := f.pw.StartReset(ctx, "alice", password.StartResetOptions{}); err != nil {
		t.Fatal(err)
	}
	if m = f.mail.last(t, password.MessageReset); !m.Code.IsZero() || m.Link.IsZero() {
		t.Fatalf("an administrator's reset message = %+v, want a link and no typed code", m)
	}
	// Notices carry nothing.
	if err := f.pw.Forgot(ctx, "nobody@example.com", password.ForgotOptions{Binding: "r"}); err != nil {
		t.Fatal(err)
	}
	if m = f.mail.last(t, password.MessageNoAccount); !m.Code.IsZero() || !m.Link.IsZero() || !m.Token.IsZero() || m.ValidFor() != "" {
		t.Fatalf("a notice = %+v", m)
	}
}

func TestResetCodesAreTypedOnlyForTrustedDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	f.account(t, "mallory", "mallory@example.com", true)
	own, err := f.pw.SignIn(ctx, "mallory@example.com", goodPassword, password.SignInOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// An attacker asks for a reset of alice's address from their own
	// browser, with no token or with a token of their own account: the
	// message carries the link only, so there is no code to talk alice
	// into reading out.
	for name, o := range map[string]password.ForgotOptions{
		"no token":          {Binding: "attacker"},
		"another account's": {Binding: "attacker", KnownDevice: own.Device.Reveal()},
		"not a token":       {Binding: "attacker", KnownDevice: "tsn_nonsense"},
	} {
		if err = f.pw.Forgot(ctx, "alice@example.com", o); err != nil {
			t.Fatal(err)
		}
		m := f.mail.last(t, password.MessageReset)
		if !m.Code.IsZero() || m.Token.IsZero() || m.CodePurpose() != "" {
			t.Fatalf("%s: a reset from an untrusted browser carries a typed code: %+v", name, m)
		}
		// Whatever alice reads out, the attacker's browser holds no typed
		// code to redeem.
		if _, err = f.pw.Reset(ctx, "ABCD-EFGH", newPassword, password.ResetOptions{Binding: "attacker"}); !errors.Is(err, password.ErrCodeInvalid) {
			t.Fatalf("%s: a relayed code from the attacker's browser: err = %v, want ErrCodeInvalid", name, err)
		}
	}
	// Alice's own trusted browser gets a typed code that works only there.
	trusted, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.pw.Forgot(ctx, "alice@example.com", password.ForgotOptions{Binding: "alice", KnownDevice: trusted.Device.Reveal()}); err != nil {
		t.Fatal(err)
	}
	m := f.mail.last(t, password.MessageReset)
	if m.Code.IsZero() {
		t.Fatal("a reset from the account's trusted browser has no typed code")
	}
	if _, err = f.pw.Reset(ctx, m.Code.Reveal(), newPassword, password.ResetOptions{Binding: "attacker"}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("alice's code relayed to the attacker's browser: err = %v, want ErrCodeInvalid", err)
	}
	// The link works on any device, by a post from the opened page.
	if _, err = f.pw.Reset(ctx, m.Token.Reveal(), newPassword, password.ResetOptions{}); err != nil {
		t.Fatalf("the reset link: %v", err)
	}
	// After the password changed, the old token no longer counts as
	// trusted.
	if err = f.pw.Forgot(ctx, "alice@example.com", password.ForgotOptions{Binding: "alice", KnownDevice: trusted.Device.Reveal()}); err != nil {
		t.Fatal(err)
	}
	if m = f.mail.last(t, password.MessageReset); !m.Code.IsZero() {
		t.Fatal("a known-device token from before the password change still earns a typed code")
	}
}

func TestAddressChangeNeedsItsSessionAndTheCode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	f.account(t, "mallory", "mallory@example.com", true)
	_, alice := f.session(t, "alice", auth.MethodPassword)
	_, mallory := f.session(t, "mallory", auth.MethodPassword)
	if err := f.pw.ChangeEmail(ctx, alice, "alice.new@example.com"); err != nil {
		t.Fatal(err)
	}
	m := f.mail.last(t, password.MessageConfirmChange)
	// Neither the typed code nor the link works in another account's
	// session, or without a session.
	for _, code := range []string{m.Code.Reveal(), m.Token.Reveal()} {
		for name, by := range map[string]password.Confirmer{"another account's session": {Principal: mallory}, "no session": {}} {
			if _, err := f.pw.Confirm(ctx, code, by); err == nil {
				t.Fatalf("%s confirmed alice's address change", name)
			}
		}
	}
	if st, err := f.pw.Status(ctx, "alice"); err != nil || st.Address != "alice@example.com" {
		t.Fatalf("Status after the refusals = %+v, %v", st, err)
	}
	if conf, err := f.pw.Confirm(ctx, m.Code.Reveal(), password.Confirmer{Principal: alice}); err != nil || conf.User != "alice" {
		t.Fatalf("Confirm in alice's session = %+v, %v", conf, err)
	}
}
