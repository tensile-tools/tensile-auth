package password_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

func verifyLater(c *password.Config) { c.Verification = password.VerifyLater }

func signUp(t *testing.T, f *fixture, address, pw, binding string) {
	t.Helper()
	if err := f.pw.SignUp(t.Context(), password.SignUpInput{Address: address, Password: pw, Binding: binding}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
}

// signUpWork signs up once and returns the store calls, the Argon2
// computations, and the messages it made.
func signUpWork(t *testing.T, f *fixture, address string) (calls map[string]int, hashes int64, msgs []password.Message) {
	t.Helper()
	f.store.take()
	f.mail.take()
	before := password.Hashes(f.pw)
	signUp(t, f, address, goodPassword, "browser")
	return f.store.take(), password.Hashes(f.pw) - before, f.mail.take()
}

func TestVerifyFirstCreatesNothingBeforeConfirmation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "New.Person@example.com", goodPassword, "browser-1")
	if len(f.created) != 0 {
		t.Fatalf("the hook ran before confirmation: %+v", f.created)
	}
	if _, _, err := f.store.Store.PasswordByEmail(ctx, "new.person@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("the address exists before confirmation: %v", err)
	}
	if _, err := f.pw.SignIn(ctx, "new.person@example.com", goodPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn before confirmation: err = %v", err)
	}
	m := f.mail.last(t, password.MessageConfirmSignUp)
	if m.To != "New.Person@example.com" || m.User != "" || m.Token.IsZero() || !m.ExpiresAt.Equal(t0.Add(24*time.Hour)) || m.Code.IsZero() || m.ValidFor() != "24 hours" {
		t.Fatalf("confirm_sign_up = %+v", m)
	}
	conf, err := f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Binding: "browser-1"})
	if err != nil || conf.Kind != password.KindSignUp || !conf.Created || conf.User == "" || conf.Address != "New.Person@example.com" {
		t.Fatalf("Confirm = %+v, %v", conf, err)
	}
	if len(f.created) != 1 || !f.created[0].Verified || f.created[0].Key != "new.person@example.com" {
		t.Fatalf("hook calls = %+v, want one verified sign-up", f.created)
	}
	res, err := f.pw.SignIn(ctx, "new.person@example.com", goodPassword, password.SignInOptions{})
	if err != nil || res.Proof.User != conf.User || !res.Verified {
		t.Fatalf("SignIn after confirmation = %+v, %v", res, err)
	}
	if evs := f.events(t, auth.EventEmailAdded, auth.EventEmailVerified, auth.EventPasswordSet); len(evs) != 3 {
		t.Fatalf("events = %+v, want email_added, email_verified, and password_set", evs)
	}
}

func TestVerifyLaterSignsInAtOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	signUp(t, f, "later@example.com", goodPassword, "b")
	res, err := f.pw.SignIn(ctx, "later@example.com", goodPassword, password.SignInOptions{})
	if err != nil || res.Verified {
		t.Fatalf("SignIn after a VerifyLater sign-up = %+v, %v; want an unverified sign-in", res, err)
	}
	m := f.mail.last(t, password.MessageVerify)
	_, p := f.session(t, res.Proof.User, auth.MethodPassword)
	conf, err := f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Principal: p})
	if err != nil || conf.Kind != password.KindVerify || conf.User != res.Proof.User {
		t.Fatalf("Confirm = %+v, %v", conf, err)
	}
	if st, serr := f.pw.Status(ctx, res.Proof.User); serr != nil || !st.Verified || !st.Password || st.Address != "later@example.com" {
		t.Fatalf("Status = %+v", st)
	}
	// ResendVerification does nothing for a verified address.
	f.mail.take()
	if err := f.pw.ResendVerification(ctx, p); err != nil || len(f.mail.take()) != 0 {
		t.Fatalf("ResendVerification for a verified address: %v", err)
	}
}

func TestSignUpAnswersTheSameForEveryAddress(t *testing.T) {
	t.Parallel()
	for _, mode := range []password.Verification{password.VerifyFirst, password.VerifyLater} {
		f := newFixture(t, func(c *password.Config) { c.Verification = mode })
		f.account(t, "held", "held@example.com", true)
		f.account(t, "squat", "squat@example.com", false)
		// One ceremony for the link and one for the typed code, which
		// replaces the browser's earlier typed code: two writes, a delete,
		// and two hashes, one of them the typed code's.
		want := map[string]int{"PasswordByEmail": 1, "PutCeremony": 2, "ConsumeCeremony": 1}
		paths := map[string]string{"held verified": "held@example.com", "held unverified": "squat@example.com"}
		if mode == password.VerifyFirst {
			paths["free"] = "free@example.com"
		}
		kinds := map[password.MessageKind]bool{}
		for name, address := range paths {
			calls, hashes, msgs := signUpWork(t, f, address)
			if !maps.Equal(calls, want) || hashes != 2 || len(msgs) != 1 {
				t.Errorf("mode %d, %s: calls %v, %d hashes, %d messages; want %v, 2, and 1", mode, name, calls, hashes, len(msgs), want)
				continue
			}
			kinds[msgs[0].Kind] = true
		}
		if !kinds[password.MessageAccountExists] || !kinds[password.MessageConfirmSignUp] {
			t.Errorf("mode %d: message kinds = %v", mode, kinds)
		}
	}
	// A closed sign-up does the same work.
	closed := newFixture(t, func(c *password.Config) { c.NewUser = nil })
	calls, hashes, msgs := signUpWork(t, closed, "anyone@example.com")
	if calls["PasswordByEmail"] != 1 || calls["PutCeremony"] != 2 || calls["ConsumeCeremony"] != 1 || hashes != 2 || len(msgs) != 1 || msgs[0].Kind != password.MessageSignUpClosed {
		t.Fatalf("a closed sign-up: %v, %d hashes, %+v", calls, hashes, msgs)
	}
}

func TestSignUpReturnsOnlyInputErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	cases := map[string]struct {
		in   password.SignUpInput
		want error
	}{
		"short":         {password.SignUpInput{Address: "a@example.com", Password: "short", Binding: "b"}, password.ErrTooShort},
		"bad address":   {password.SignUpInput{Address: "not-an-address", Password: goodPassword, Binding: "b"}, password.ErrEmailInvalid},
		"address words": {password.SignUpInput{Address: "staple.battery@example.com", Password: "staple.battery-1", Binding: "b"}, password.ErrContext},
		"no binding":    {password.SignUpInput{Address: "a@example.com", Password: goodPassword}, auth.ErrInvalidInput},
		"huge state":    {password.SignUpInput{Address: "a@example.com", Password: goodPassword, Binding: "b", State: make([]byte, 4097)}, auth.ErrInvalidInput},
	}
	for name, c := range cases {
		if err := f.pw.SignUp(ctx, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	// The policy error comes first, then the address.
	if err := f.pw.SignUp(ctx, password.SignUpInput{Address: "bad", Password: "short", Binding: "b"}); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("both wrong: err = %v, want the policy error", err)
	}
}

func TestSignUpNeedsTheHook(t *testing.T) {
	t.Parallel()
	closed := newFixture(t, func(c *password.Config) { c.NewUser = nil })
	signUp(t, closed, "a@example.com", goodPassword, "b")
	if m := closed.mail.last(t, password.MessageSignUpClosed); m.To != "a@example.com" || !m.Token.IsZero() {
		t.Fatalf("sign_up_closed = %+v", m)
	}
	for _, mode := range []password.Verification{password.VerifyFirst, password.VerifyLater} {
		f := newFixture(t, func(c *password.Config) { c.Verification = mode })
		f.refuse = true
		signUp(t, f, "b@example.com", goodPassword, "b")
		if mode == password.VerifyFirst {
			code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
			if _, err := f.pw.Confirm(t.Context(), code, password.Confirmer{Binding: "b"}); !errors.Is(err, password.ErrCodeInvalid) {
				t.Fatalf("Confirm with a refusing hook: err = %v, want ErrCodeInvalid", err)
			}
		}
		f.mail.last(t, password.MessageSignUpClosed)
		if _, _, err := f.store.Store.PasswordByEmail(t.Context(), "b@example.com"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("mode %d: a refused sign-up holds the address: %v", mode, err)
		}
	}
}

func TestSignUpHookCantAttachToAnExistingAccount(t *testing.T) {
	t.Parallel()
	for _, mode := range []password.Verification{password.VerifyFirst, password.VerifyLater} {
		f := newFixture(t, func(c *password.Config) { c.Verification = mode })
		ctx := t.Context()
		// alice signs in with a passkey; a buggy hook returns her account.
		if err := f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("c"), User: "alice", CreatedAt: t0}, false, auth.Event{Kind: auth.EventPasskeyAdded}); err != nil {
			t.Fatal(err)
		}
		pw := newWithHook(t, f, mode, "alice")
		if err := pw.SignUp(ctx, password.SignUpInput{Address: "evil@example.com", Password: goodPassword, Binding: "b"}); err != nil {
			t.Fatal(err)
		}
		if mode == password.VerifyFirst {
			code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
			if _, err := pw.Confirm(ctx, code, password.Confirmer{Binding: "b"}); !errors.Is(err, password.ErrCodeInvalid) {
				t.Fatalf("Confirm onto an existing account: err = %v, want ErrCodeInvalid", err)
			}
		} else {
			f.mail.last(t, password.MessageAccountExists)
			if !strings.Contains(f.logged(), "the hook must return only new accounts") {
				t.Fatalf("no warning logged: %s", f.logged())
			}
		}
		if _, err := f.store.EmailByUser(ctx, "alice"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("mode %d: an address attached to an existing account: %v", mode, err)
		}
	}
}

func TestACodeAloneConfirmsNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	signUp(t, f, "later@example.com", goodPassword, "b")
	code := f.mail.last(t, password.MessageVerify).Token.Reveal()
	u := auth.UserID("user-1")
	_, other := f.session(t, "mallory", auth.MethodPasskey)
	for name, by := range map[string]password.Confirmer{
		"nothing":               {},
		"another user":          {Principal: other},
		"a binding":             {Binding: "b"},
		"a principal by hand":   {Principal: auth.Principal{User: u}},
		"an agent of the owner": {Principal: auth.Principal{User: u, Agent: "agt_1", Session: "ses_x", Kind: auth.SessionAgent}},
	} {
		if _, err := f.pw.Confirm(ctx, code, by); !errors.Is(err, password.ErrSignInToConfirm) {
			t.Errorf("%s: err = %v, want ErrSignInToConfirm", name, err)
		}
	}
	// The code was kept: the owner's password confirms it.
	if conf, err := f.pw.Confirm(ctx, code, password.Confirmer{Password: goodPassword}); err != nil || conf.User != u {
		t.Fatalf("Confirm with the password = %+v, %v", conf, err)
	}
	if _, err := f.pw.Confirm(ctx, code, password.Confirmer{Password: goodPassword}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Confirm twice: err = %v, want ErrCodeInvalid", err)
	}
}

func TestSignUpConfirmNeedsItsBrowserOrItsPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "a@example.com", goodPassword, "browser-a")
	code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
	if _, err := f.pw.Confirm(ctx, code, password.Confirmer{Binding: "browser-b"}); !errors.Is(err, password.ErrSignInToConfirm) {
		t.Fatalf("Confirm from another browser: err = %v, want ErrSignInToConfirm", err)
	}
	if conf, err := f.pw.Confirm(ctx, code, password.Confirmer{Binding: "browser-b", Password: goodPassword}); err != nil || !conf.Created {
		t.Fatalf("Confirm from another browser with the password = %+v, %v", conf, err)
	}
}

func TestAWrongPasswordSpendsTheCode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "a@example.com", goodPassword, "browser-a")
	code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
	if _, err := f.pw.Confirm(ctx, code, password.Confirmer{Password: otherPassword}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Confirm with a wrong password: err = %v, want ErrCodeInvalid", err)
	}
	if _, err := f.pw.Confirm(ctx, code, password.Confirmer{Binding: "browser-a"}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Confirm after a wrong password: err = %v, want ErrCodeInvalid", err)
	}
	if len(f.created) != 0 {
		t.Fatal("the hook ran")
	}
}

func TestCodesNeverSignIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signUp(t, f, "a@example.com", goodPassword, "b")
	code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
	conf, err := f.pw.Confirm(ctx, code, password.Confirmer{Binding: "b"})
	if err != nil {
		t.Fatal(err)
	}
	// Confirmation has no proof or token, and no session started.
	if b, jerr := json.Marshal(conf); jerr != nil || strings.Contains(string(b), "Proof") || strings.Contains(string(b), "Token") {
		t.Fatalf("Confirmation carries a credential: %s", b)
	}
	if evs := f.events(t, auth.EventSessionStarted); len(evs) != 0 {
		t.Fatalf("a code started a session: %+v", evs)
	}
	if sessions, err := f.svc.Sessions(ctx, conf.User); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions after Confirm = %+v, %v", sessions, err)
	}
	// A code isn't a known-device token either.
	if res, err := f.pw.SignIn(ctx, "a@example.com", goodPassword, password.SignInOptions{Device: code}); err != nil || res.Device.IsZero() {
		t.Fatalf("SignIn with an email code as the device = %+v, %v", res, err)
	}
}

func TestAnUnverifiedAddressReservesNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	// A squatter signs up with the owner's address and never confirms it.
	signUp(t, f, "owner@example.com", "the squatters own password", "squatter")
	squatter := auth.UserID("user-1")
	f.mail.take()
	// The owner signs up too: the address is held unverified, so the owner
	// gets a confirm_sign_up code.
	signUp(t, f, "owner@example.com", goodPassword, "owner")
	code := f.mail.last(t, password.MessageConfirmSignUp).Token.Reveal()
	conf, err := f.pw.Confirm(ctx, code, password.Confirmer{Binding: "owner"})
	if err != nil || conf.User == squatter {
		t.Fatalf("the owner's Confirm = %+v, %v", conf, err)
	}
	if _, err = f.pw.SignIn(ctx, "owner@example.com", "the squatters own password", password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("the squatter still signs in: %v", err)
	}
	if st, serr := f.pw.Status(ctx, squatter); serr != nil || st.Address != "" || st.Password {
		t.Fatalf("the squatter keeps %+v", st)
	}
	rel := f.events(t, auth.EventEmailReleased)
	if len(rel) != 1 || rel[0].User != squatter {
		t.Fatalf("email_released = %+v, want one for the squatter", rel)
	}
	res, err := f.pw.SignIn(ctx, "owner@example.com", goodPassword, password.SignInOptions{})
	if err != nil || res.Proof.User != conf.User || !res.Verified {
		t.Fatalf("the owner's SignIn = %+v, %v", res, err)
	}
}

func TestResendVerificationIssuesAFreshCode(t *testing.T) {
	t.Parallel()
	f := newFixture(t, verifyLater)
	ctx := t.Context()
	signUp(t, f, "later@example.com", goodPassword, "b")
	_, p := f.session(t, "user-1", auth.MethodPassword)
	f.mail.take()
	if err := f.pw.ResendVerification(ctx, p); err != nil {
		t.Fatal(err)
	}
	m := f.mail.last(t, password.MessageVerify)
	if m.To != "later@example.com" || m.User != "user-1" || m.Token.IsZero() {
		t.Fatalf("verify = %+v", m)
	}
	_, agent := f.session(t, "user-1")
	agent.Kind, agent.Agent = auth.SessionAgent, "agt"
	if err := f.pw.ResendVerification(ctx, agent); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("ResendVerification from an agent: err = %v, want a human-required refusal", err)
	}
}

// newWithHook returns a Passwords on f's service and store whose hook
// always returns u, as a buggy hook might.
func newWithHook(t *testing.T, f *fixture, mode password.Verification, u auth.UserID) *password.Passwords {
	t.Helper()
	pw, err := password.New(f.svc, f.store, password.Config{
		Mailer: f.mail, Verification: mode,
		NewUser: func(context.Context, password.NewUser) (auth.UserID, error) { return u, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	password.UseParams(pw, password.LowParams)
	return pw
}
