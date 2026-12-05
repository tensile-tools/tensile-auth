package password_test

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

const newPassword = "a brand new long passphrase"

func init() {
	extraEntryPoints["Change"] = func(t *testing.T, f *fixture, who auth.Principal) error {
		_, err := f.pw.Change(t.Context(), who, goodPassword, newPassword, password.ChangeOptions{})
		return err
	}
	extraEntryPoints["Forgot"] = func(t *testing.T, f *fixture, _ auth.Principal) error {
		return f.pw.Forgot(t.Context(), "alice@example.com", password.ForgotOptions{})
	}
	extraEntryPoints["Reset"] = func(t *testing.T, f *fixture, _ auth.Principal) error {
		_, err := f.pw.Reset(t.Context(), "tse_x", newPassword, password.ResetOptions{})
		return err
	}
	extraEntryPoints["ChangeEmail"] = func(t *testing.T, f *fixture, who auth.Principal) error {
		return f.pw.ChangeEmail(t.Context(), who, "next@example.com")
	}
	extraEntryPoints["Add"] = func(t *testing.T, f *fixture, who auth.Principal) error {
		_, err := f.pw.Add(t.Context(), who, password.AddInput{Address: "a@example.com", Password: newPassword})
		return err
	}
	extraEntryPoints["Remove"] = func(t *testing.T, f *fixture, who auth.Principal) error {
		_, err := f.pw.Remove(t.Context(), who, password.RemoveOptions{})
		return err
	}
	forgotWithOutage = func(t *testing.T, f *fixture) map[string]error {
		return map[string]error{
			"Forgot for a held address":    f.pw.Forgot(t.Context(), "held@example.com", password.ForgotOptions{}),
			"Forgot for a free address":    f.pw.Forgot(t.Context(), "free@example.com", password.ForgotOptions{}),
			"Forgot for a malformed input": f.pw.Forgot(t.Context(), "nonsense", password.ForgotOptions{}),
		}
	}
	extraSecretCalls = append(extraSecretCalls,
		func(t *testing.T, f *fixture, who auth.Principal) error {
			_, err := f.pw.Change(t.Context(), who, otherPassword, newPassword, password.ChangeOptions{})
			return err
		},
		func(t *testing.T, f *fixture, _ auth.Principal) error {
			return f.pw.Forgot(t.Context(), "Secret.Person@example.com", password.ForgotOptions{})
		},
		func(t *testing.T, f *fixture, who auth.Principal) error {
			return f.pw.ChangeEmail(t.Context(), who, "Other.Secret@example.com")
		},
	)
}

// resetCode asks for a reset of address and returns the code sent.
func resetCode(t *testing.T, f *fixture, address string) string {
	t.Helper()
	f.mail.take()
	if err := f.pw.Forgot(t.Context(), address, password.ForgotOptions{}); err != nil {
		t.Fatal(err)
	}
	return f.mail.last(t, password.MessageReset).Token.Reveal()
}

func TestForgotAnswersTheSameForEveryAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	f.account(t, "squat", "squat@example.com", false)
	f.account(t, "bare", "bare@example.com", true)
	if err := f.store.DeletePassword(t.Context(), "bare", auth.Event{Kind: auth.EventPasswordRemoved}); err != nil {
		t.Fatal(err)
	}
	// A binding alone adds no typed code: only a browser the account
	// trusts gets one. A presented known-device token costs one read on
	// every path.
	for _, o := range []password.ForgotOptions{{}, {Binding: "browser-1"}, {Binding: "browser-1", KnownDevice: "tsn_unknown"}} {
		binding := o.Binding
		want := map[string]int{"PasswordByEmail": 1, "PutCeremony": 1}
		wantHashes := int64(0)
		kinds := map[string]password.MessageKind{}
		for name, address := range map[string]string{
			"reset": "alice@example.com", "unverified": "squat@example.com", "no password": "bare@example.com", "no account": "nobody@example.com",
		} {
			f.store.take()
			f.mail.take()
			before := password.Hashes(f.pw)
			if err := f.pw.Forgot(t.Context(), address, o); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			calls, msgs, hashes := f.store.take(), f.mail.take(), password.Hashes(f.pw)-before
			if !maps.Equal(calls, want) || len(msgs) != 1 || hashes != wantHashes {
				t.Errorf("binding %q, %s: calls %v, %d hashes, and %d messages; want %v, %d, and 1", binding, name, calls, hashes, len(msgs), want, wantHashes)
				continue
			}
			kinds[name] = msgs[0].Kind
		}
		checkForgotKinds(t, kinds)
	}
}

func checkForgotKinds(t *testing.T, kinds map[string]password.MessageKind) {
	t.Helper()
	wantKinds := map[string]password.MessageKind{
		"reset": password.MessageReset, "unverified": password.MessageResetUnverified,
		"no password": password.MessageResetNoPassword, "no account": password.MessageNoAccount,
	}
	if !maps.Equal(kinds, wantKinds) {
		t.Fatalf("message kinds = %v, want %v", kinds, wantKinds)
	}
}

func TestResetNeedsAVerifiedAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "squat", "typo@example.com", false)
	f.mail.take()
	if err := f.pw.Forgot(t.Context(), "typo@example.com", password.ForgotOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, m := range f.mail.take() {
		if !m.Token.IsZero() {
			t.Fatalf("an unverified address got a code: %+v", m)
		}
	}
	if err := f.pw.StartReset(t.Context(), "squat", password.StartResetOptions{}); !errors.Is(err, password.ErrNoVerifiedEmail) {
		t.Fatalf("StartReset for an unverified address: err = %v, want ErrNoVerifiedEmail", err)
	}
}

func TestResetEndsEverySession(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		f := newFixture(t)
		ctx := t.Context()
		f.account(t, "alice", "alice@example.com", true)
		browser, human := f.session(t, "alice", auth.MethodPassword)
		pat, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "ci"})
		if err != nil {
			t.Fatal(err)
		}
		code := resetCode(t, f, "alice@example.com")
		user, err := f.pw.Reset(ctx, code, newPassword, password.ResetOptions{KeepTokens: keep})
		if err != nil || user != "alice" {
			t.Fatalf("Reset = %q, %v", user, err)
		}
		if _, err = f.svc.Authenticate(ctx, browser.Reveal()); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("keep %v: the browser session survived a reset: %v", keep, err)
		}
		_, err = f.svc.Authenticate(ctx, pat.Reveal())
		if keep != (err == nil) {
			t.Fatalf("keep %v: personal access token after a reset: err = %v", keep, err)
		}
		if _, err = f.pw.SignIn(ctx, "alice@example.com", newPassword, password.SignInOptions{}); err != nil {
			t.Fatalf("SignIn with the new password: %v", err)
		}
		if _, err = f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("SignIn with the old password: %v", err)
		}
		f.mail.last(t, password.MessagePasswordResetDone)
	}
}

func TestResetNeverBypassesSecondFactors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	if err := f.store.PutTOTP(ctx, auth.TOTPRecord{User: "alice", Sealed: []byte("x"), CreatedAt: t0, ConfirmedAt: t0}); err != nil {
		t.Fatal(err)
	}
	code := resetCode(t, f, "alice@example.com")
	if _, err := f.pw.Reset(ctx, code, newPassword, password.ResetOptions{}); err != nil {
		t.Fatal(err)
	}
	if sessions, err := f.svc.Sessions(ctx, "alice"); err != nil || len(sessions) != 0 {
		t.Fatalf("a reset started a session: %+v, %v", sessions, err)
	}
	if _, err := f.store.TOTP(ctx, "alice"); err != nil {
		t.Fatalf("a reset changed TOTP: %v", err)
	}
	res, err := f.pw.SignIn(ctx, "alice@example.com", newPassword, password.SignInOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := f.svc.BeginSignIn(ctx, res.Proof, auth.StartOptions{})
	if err != nil || !slices.Equal(pending.Needs, []auth.Method{auth.MethodTOTP}) {
		t.Fatalf("BeginSignIn after a reset: Needs %v, %v; want [totp]", pending.Needs, err)
	}
}

func TestResetHonorsARemovedPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	code := resetCode(t, f, "alice@example.com")
	if err := f.store.DeletePassword(ctx, "alice", auth.Event{Kind: auth.EventPasswordRemoved}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Reset(ctx, code, newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Reset after the password was removed: err = %v, want ErrCodeInvalid", err)
	}
	if _, err := f.store.Store.Password(ctx, "alice"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Reset brought a removed password back: %v", err)
	}
}

func TestAPasswordChangeVoidsResetCodes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	early := resetCode(t, f, "alice@example.com")
	late := resetCode(t, f, "alice@example.com")
	if _, err := f.pw.Reset(ctx, late, newPassword, password.ResetOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Reset(ctx, early, "yet another long passphrase", password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a reset code from before a password change: err = %v, want ErrCodeInvalid", err)
	}
	// A policy failure keeps the code.
	code := resetCode(t, f, "alice@example.com")
	if _, err := f.pw.Reset(ctx, code, "short", password.ResetOptions{}); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("Reset with a short password: err = %v", err)
	}
	if _, err := f.pw.Reset(ctx, code, "the third long passphrase", password.ResetOptions{}); err != nil {
		t.Fatalf("Reset after a policy failure: %v", err)
	}
}

func TestCodesAreBoundToUserAndAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, alice := f.session(t, "alice", auth.MethodPassword)
	// An address change voids the reset codes for the old address.
	code := resetCode(t, f, "alice@example.com")
	if err := f.pw.ChangeEmail(ctx, alice, "alice.new@example.com"); err != nil {
		t.Fatal(err)
	}
	change := f.mail.last(t, password.MessageConfirmChange).Token.Reveal()
	// Another user's session can't confirm alice's change.
	f.account(t, "bob", "bob@example.com", true)
	_, bob := f.session(t, "bob", auth.MethodPassword)
	if _, err := f.pw.Confirm(ctx, change, password.Confirmer{Principal: bob}); !errors.Is(err, password.ErrSignInToConfirm) {
		t.Fatalf("Confirm by another user: err = %v, want ErrSignInToConfirm", err)
	}
	if _, err := f.pw.Confirm(ctx, change, password.Confirmer{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Reset(ctx, code, newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("a reset code for the old address: err = %v, want ErrCodeInvalid", err)
	}
	// A reset code is no confirmation code, and the other way round.
	reset := resetCode(t, f, "alice.new@example.com")
	if _, err := f.pw.Confirm(ctx, reset, password.Confirmer{Principal: alice}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Confirm with a reset code: err = %v", err)
	}
	if _, err := f.pw.Reset(ctx, change, newPassword, password.ResetOptions{}); !errors.Is(err, password.ErrCodeInvalid) {
		t.Fatalf("Reset with a used confirmation code: err = %v", err)
	}
}

func TestChangeNeedsAFreshSessionAndTheCurrentPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, who := f.session(t, "alice", auth.MethodPassword)
	_, err := f.pw.Change(ctx, who, otherPassword, newPassword, password.ChangeOptions{})
	if !errors.Is(err, auth.ErrFactorRejected) || auth.Describe(err).Code != password.CodePasswordWrong {
		t.Fatalf("Change with a wrong current password: err = %v", err)
	}
	if _, err = f.pw.Change(ctx, who, goodPassword, "short", password.ChangeOptions{}); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("Change to a short password: err = %v", err)
	}
	if _, err = f.pw.Change(ctx, who, goodPassword, "alice@example.com", password.ChangeOptions{}); !errors.Is(err, password.ErrContext) {
		t.Fatalf("Change to the address: err = %v", err)
	}
	f.clock.Advance(password.FreshFor + time.Second)
	if _, err = f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("Change from a stale session: err = %v, want ErrStepUpRequired", err)
	}
	_, fresh := f.session(t, "alice", auth.MethodPassword)
	if _, err = f.pw.Change(ctx, fresh, goodPassword, newPassword, password.ChangeOptions{}); err != nil {
		t.Fatalf("Change: %v", err)
	}
	if _, err = f.pw.SignIn(ctx, "alice@example.com", newPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with the new password: %v", err)
	}
	f.mail.last(t, password.MessagePasswordChanged)
}

func TestChangeCanEndOtherSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	other, _ := f.session(t, "alice", auth.MethodPassword)
	mine, who := f.session(t, "alice", auth.MethodPassword)
	res, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{EndOtherSessions: true})
	if err != nil || res.SessionsEnded != 1 {
		t.Fatalf("Change = %+v, %v; want one other session ended", res, err)
	}
	if _, err = f.svc.Authenticate(ctx, other.Reveal()); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("the other session survived: %v", err)
	}
	if _, err = f.svc.Authenticate(ctx, mine.Reveal()); err != nil {
		t.Fatalf("the caller's session ended: %v", err)
	}
}

func TestFactorChangesNeedAFreshHumanSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, stale := f.session(t, "alice", auth.MethodPassword)
	f.clock.Advance(password.FreshFor + time.Second)
	_, human := f.session(t, "alice", auth.MethodPassword)
	agent, err := f.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	_, agentP, err := f.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: agent.ID})
	if err != nil {
		t.Fatal(err)
	}
	for name, who := range map[string]auth.Principal{"stale": stale, "agent": agentP} {
		if _, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("Change from %s: err = %v", name, err)
		}
		if err := f.pw.ChangeEmail(ctx, who, "x@example.com"); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("ChangeEmail from %s: err = %v", name, err)
		}
		if _, err := f.pw.Add(ctx, who, password.AddInput{Password: newPassword}); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("Add from %s: err = %v", name, err)
		}
		if _, err := f.pw.Remove(ctx, who, password.RemoveOptions{}); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("Remove from %s: err = %v", name, err)
		}
	}
	// A password session on a strong account is never fresh.
	if err := f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("pk"), User: "alice", CreatedAt: t0}, false, auth.Event{Kind: auth.EventPasskeyAdded}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Change(ctx, human, goodPassword, newPassword, password.ChangeOptions{}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("Change from a password session on a strong account: err = %v", err)
	}
	_, pk := f.session(t, "alice", auth.MethodPasskey)
	if _, err := f.pw.Change(ctx, pk, goodPassword, newPassword, password.ChangeOptions{}); err != nil {
		t.Fatalf("Change from a passkey session: %v", err)
	}
}

func TestRemoveKeepsTheLastSignInMethod(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, who := f.session(t, "alice", auth.MethodPassword)
	if _, err := f.pw.Remove(ctx, who, password.RemoveOptions{}); !errors.Is(err, password.ErrLastSignInMethod) {
		t.Fatalf("Remove the only method: err = %v, want ErrLastSignInMethod", err)
	}
	if err := f.store.InsertIdentity(ctx, auth.IdentityRecord{Issuer: "https://idp.example", Subject: "s", User: "alice", CreatedAt: t0, LastUsedAt: t0}, false, auth.Event{Kind: auth.EventIdentityLinked}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Remove(ctx, who, password.RemoveOptions{}); err != nil {
		t.Fatalf("Remove with a linked identity: %v", err)
	}
	if st, err := f.pw.Status(ctx, "alice"); err != nil || st.Password || st.Address != "alice@example.com" {
		t.Fatalf("Status after Remove = %+v, %v; want the address and no password", st, err)
	}
	f.mail.last(t, password.MessagePasswordRemoved)
	if _, err := f.pw.Remove(ctx, who, password.RemoveOptions{}); !errors.Is(err, password.ErrNoPassword) {
		t.Fatalf("Remove twice: err = %v, want ErrNoPassword", err)
	}
	// Add puts one back at once, since the address is verified.
	added, err := f.pw.Add(ctx, who, password.AddInput{Password: newPassword})
	if err != nil || !added.Set {
		t.Fatalf("Add = %+v, %v", added, err)
	}
	if _, err := f.pw.Add(ctx, who, password.AddInput{Password: newPassword}); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("Add twice: err = %v, want ErrFactorExists", err)
	}
}

func TestAddressChangeConfirmsTheNewAndTellsTheOld(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, who := f.session(t, "alice", auth.MethodPassword)
	if err := f.pw.ChangeEmail(ctx, who, "Alice.New@example.com"); err != nil {
		t.Fatal(err)
	}
	if req := f.mail.last(t, password.MessageChangeRequested); req.To != "alice@example.com" || req.Other != "Alice.New@example.com" {
		t.Fatalf("change_requested = %+v", req)
	}
	m := f.mail.last(t, password.MessageConfirmChange)
	if m.To != "Alice.New@example.com" {
		t.Fatalf("confirm_change = %+v", m)
	}
	// The account keeps its address until the new one is confirmed.
	if st, serr := f.pw.Status(ctx, "alice"); serr != nil || st.Address != "alice@example.com" {
		t.Fatalf("the address changed before confirmation: %+v", st)
	}
	// The account's password confirms it too.
	conf, err := f.pw.Confirm(ctx, m.Token.Reveal(), password.Confirmer{Password: goodPassword})
	if err != nil || conf.Kind != password.KindChangeEmail || conf.Address != "Alice.New@example.com" {
		t.Fatalf("Confirm = %+v, %v", conf, err)
	}
	if done := f.mail.last(t, password.MessageEmailChanged); done.To != "alice@example.com" || done.Other != "Alice.New@example.com" {
		t.Fatalf("email_changed = %+v", done)
	}
	if _, err = f.pw.SignIn(ctx, "alice.new@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with the new address and the kept password: %v", err)
	}
	if _, err = f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn with the old address: %v", err)
	}
}

func TestAddressChangesAnswerTheSame(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", false) // unverified: no change_requested
	f.account(t, "held", "held@example.com", true)
	f.account(t, "squat", "squat@example.com", false)
	_, who := f.session(t, "alice", auth.MethodPassword)
	_, bare := f.session(t, "nomail", auth.MethodPasskey)
	want := map[string]int{"PasswordByEmail": 1, "PutCeremony": 2, "ConsumeCeremony": 1}
	for name, call := range map[string]func(string) error{
		"ChangeEmail": func(a string) error { return f.pw.ChangeEmail(ctx, who, a) },
		"Add": func(a string) error {
			_, err := f.pw.Add(ctx, bare, password.AddInput{Address: a, Password: newPassword})
			return err
		},
	} {
		for _, address := range []string{"free@example.com", "held@example.com", "squat@example.com"} {
			f.store.take()
			f.mail.take()
			if err := call(address); err != nil {
				t.Fatalf("%s(%s): %v", name, address, err)
			}
			calls, msgs := f.store.take(), f.mail.take()
			delete(calls, "Password") // Add checks for an existing password first
			if !maps.Equal(calls, want) || len(msgs) != 1 {
				t.Errorf("%s(%s): calls %v and %d messages, want %v and 1", name, address, calls, len(msgs), want)
			}
			if address == "held@example.com" && (msgs[0].Kind != password.MessageAddressInUse || !msgs[0].Token.IsZero()) {
				t.Errorf("%s(%s): message %+v, want address_in_use", name, address, msgs[0])
			}
		}
	}
}

func TestEveryPathSendsOneMessage(t *testing.T) {
	t.Parallel()
	for _, mode := range []password.Verification{password.VerifyFirst, password.VerifyLater} {
		f := newFixture(t, func(c *password.Config) { c.Verification = mode })
		f.account(t, "held", "held@example.com", true)
		for _, address := range []string{"held@example.com", "free@example.com", "nonsense", "free@example.com"} {
			f.mail.take()
			serr := f.pw.SignUp(t.Context(), password.SignUpInput{Address: address, Password: goodPassword, Binding: "b"})
			if ferr := f.pw.Forgot(t.Context(), address, password.ForgotOptions{}); ferr != nil || (serr != nil) != (address == "nonsense") {
				t.Fatalf("%s: SignUp %v, Forgot %v", address, serr, ferr)
			}
			want := 2
			if address == "nonsense" {
				want = 0
			}
			if n := len(f.mail.take()); n != want {
				t.Errorf("mode %d, %s: %d messages from a sign-up and a forgot, want %d", mode, address, n, want)
			}
		}
	}
}

func TestAdminResetNeverRevealsOrSetsAPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	browser, _ := f.session(t, "alice", auth.MethodPassword)
	_, admin := f.session(t, "admin", auth.MethodPasskey)
	if err := f.pw.StartReset(auth.WithActor(ctx, admin), "alice", password.StartResetOptions{Invalidate: true}); err != nil {
		t.Fatal(err)
	}
	// The code goes to alice only; the administrator gets nothing back.
	m := f.mail.last(t, password.MessageReset)
	if m.To != "alice@example.com" || m.User != "alice" {
		t.Fatalf("reset = %+v", m)
	}
	if _, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn with an invalidated password: %v", err)
	}
	if _, err := f.svc.Authenticate(ctx, browser.Reveal()); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("a session survived an invalidation: %v", err)
	}
	if st, serr := f.pw.Status(ctx, "alice"); serr != nil || st.Password {
		t.Fatalf("Status reports an invalidated password as usable: %+v", st)
	}
	for _, kind := range []auth.EventKind{auth.EventPasswordInvalidated, auth.EventPasswordResetRequested} {
		evs := f.events(t, kind)
		if len(evs) != 1 || evs[0].User != "alice" || evs[0].Actor.User != "admin" {
			t.Fatalf("%s events = %+v, want one with the administrator as actor", kind, evs)
		}
	}
	// Forgot still works for an invalidated password, and the code from
	// StartReset sets a new one.
	if _, err := f.pw.Reset(ctx, m.Token.Reveal(), newPassword, password.ResetOptions{}); err != nil {
		t.Fatalf("Reset after an invalidation: %v", err)
	}
	if _, err := f.pw.SignIn(ctx, "alice@example.com", newPassword, password.SignInOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryHoldCoversPasswordChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	if _, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{User: "alice", Method: auth.MethodRecovery, At: t0}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordEvent(ctx, auth.Event{Kind: auth.EventRecoveryCodeUsed, At: t0, User: "alice"}); err != nil {
		t.Fatal(err)
	}
	_, who := f.session(t, "alice", auth.MethodPasskey)
	hold := func(err error) bool {
		var r *auth.Refusal
		return errors.As(err, &r) && r.Code == auth.CodeRecoveryHold
	}
	if _, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); !hold(err) {
		t.Errorf("Change during the hold: err = %v", err)
	}
	if err := f.pw.ChangeEmail(ctx, who, "x@example.com"); !hold(err) {
		t.Errorf("ChangeEmail during the hold: err = %v", err)
	}
	if _, err := f.pw.Add(ctx, who, password.AddInput{Password: newPassword}); !hold(err) {
		t.Errorf("Add during the hold: err = %v", err)
	}
}

func TestAddWithAnAddressNeedsConfirmation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, who := f.session(t, "pk-user", auth.MethodPasskey)
	added, err := f.pw.Add(ctx, who, password.AddInput{Address: "pk@example.com", Password: newPassword})
	if err != nil || added.Set {
		t.Fatalf("Add with an address = %+v, %v; want a pending confirmation", added, err)
	}
	if _, err = f.pw.SignIn(ctx, "pk@example.com", newPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn before confirmation: %v", err)
	}
	code := f.mail.last(t, password.MessageConfirmAdd).Token.Reveal()
	// Only a session of the account confirms an add: not even the password.
	if _, err = f.pw.Confirm(ctx, code, password.Confirmer{Password: newPassword}); !errors.Is(err, password.ErrSignInToConfirm) {
		t.Fatalf("Confirm an add with the password: err = %v", err)
	}
	if _, err = f.pw.Confirm(ctx, code, password.Confirmer{Principal: who}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pw.SignIn(ctx, "pk@example.com", newPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn after confirmation: %v", err)
	}
}

func TestEveryChangeIsAuditedAndNotified(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "198.51.100.4")
	f.account(t, "alice", "alice@example.com", true)
	if err := f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("pk"), User: "alice", CreatedAt: t0}, false, auth.Event{Kind: auth.EventPasskeyAdded}); err != nil {
		t.Fatal(err)
	}
	_, who := f.session(t, "alice", auth.MethodPasskey)
	if _, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := f.pw.ChangeEmail(ctx, who, "alice2@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Confirm(ctx, f.mail.last(t, password.MessageConfirmChange).Token.Reveal(), password.Confirmer{Principal: who}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pw.Remove(ctx, who, password.RemoveOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []auth.EventKind{auth.EventPasswordChanged, auth.EventEmailChangeRequested, auth.EventEmailChanged, auth.EventPasswordRemoved} {
		evs := f.events(t, kind)
		if len(evs) != 1 || evs[0].User != "alice" || evs[0].Session != who.Session || evs[0].Client != "198.51.100.4" || evs[0].Factor == "" {
			t.Errorf("%s events = %+v", kind, evs)
		}
	}
	var kinds []password.MessageKind
	for _, m := range f.mail.take() {
		kinds = append(kinds, m.Kind)
	}
	for _, want := range []password.MessageKind{password.MessagePasswordChanged, password.MessageChangeRequested, password.MessageEmailChanged, password.MessagePasswordRemoved} {
		if !slices.Contains(kinds, want) {
			t.Errorf("messages %v lack %s", kinds, want)
		}
	}
	if !strings.HasPrefix(f.events(t, auth.EventEmailChanged)[0].Factor, "email:") {
		t.Fatal("email_changed doesn't name the address by its label")
	}
}
