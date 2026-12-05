package password_test

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/password"
)

func TestNewNeedsALimiter(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := password.New(svc, memstore.New(), password.Config{Mailer: &mailbox{}}); !errors.Is(err, password.ErrConfig) {
		t.Fatalf("New without a limiter: err = %v, want ErrConfig", err)
	}
}

func TestLengthBoundsCantBeWeakened(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(&limiter{}), auth.WithAuditKey(make([]byte, auth.MinAuditKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	bad := map[string]password.Config{
		"no mailer":           {},
		"MinLength 7":         {MinLength: 7},
		"MaxLength 63":        {MaxLength: 63},
		"MaxLength 1025":      {MaxLength: 1025},
		"Min above Max":       {MinLength: 100, MaxLength: 64},
		"weak params":         {Params: password.LowParams},
		"ConfirmTTL 30s":      {ConfirmTTL: 30 * time.Second},
		"ConfirmTTL 73h":      {ConfirmTTL: 73 * time.Hour},
		"ResetTTL 30s":        {ResetTTL: 30 * time.Second},
		"ResetTTL 11m":        {ResetTTL: 11 * time.Minute},
		"Links with fragment": {Links: password.Links{Confirm: "https://app.example/c#x"}},
		"Links relative":      {Links: password.Links{Reset: "/reset"}},
		"negative MaxHashes":  {MaxHashes: -1},
		"unknown Verify mode": {Verification: 7},
		"DevMailer, no tools": {Mailer: password.DevMailer(&strings.Builder{})},
	}
	for name, cfg := range bad {
		if cfg.Mailer == nil && name != "no mailer" {
			cfg.Mailer = &mailbox{}
		}
		if _, nerr := password.New(svc, st, cfg); !errors.Is(nerr, password.ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, nerr)
		}
	}
	for name, cfg := range map[string]password.Config{
		"defaults": {}, "MinLength 8": {MinLength: 8}, "MaxLength 64": {MaxLength: 64}, "MaxLength 1024": {MaxLength: 1024},
		"ConfirmTTL 72h": {ConfirmTTL: 72 * time.Hour}, "ResetTTL 10m": {ResetTTL: 10 * time.Minute},
		"Links": {Links: password.Links{Confirm: "https://app.example/auth/password/confirm", Reset: "http://localhost:8080/reset"}},
	} {
		cfg.Mailer = &mailbox{}
		if _, nerr := password.New(svc, st, cfg); nerr != nil {
			t.Errorf("%s: %v", name, nerr)
		}
	}
	dev, err := auth.New(memstore.New(), auth.WithLimiter(&limiter{}), auth.WithDevTools(), auth.WithAuditKey(make([]byte, auth.MinAuditKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := password.New(dev, st, password.Config{Mailer: password.DevMailer(&strings.Builder{})}); err != nil {
		t.Fatalf("DevMailer with dev tools: %v", err)
	}
}

func TestSignInReturnsAPasswordProof(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "Alice@Example.com", true)
	res, err := f.pw.SignIn(ctx, " alice@example.COM ", goodPassword, password.SignInOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Proof.User != "alice" || res.Proof.Method != auth.MethodPassword || res.Proof.Factor != "password" ||
		!res.Proof.At.Equal(t0) || !res.Verified || res.Device.IsZero() {
		t.Fatalf("SignIn = %+v", res)
	}
	if _, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{res.Proof}}); err != nil {
		t.Fatalf("StartSession with the proof: %v", err)
	}
}

func TestPasswordIsCheckedAsReceived(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	for _, typed := range []string{
		" " + goodPassword, goodPassword + " ", strings.ToUpper(goodPassword),
		goodPassword[:len(goodPassword)-1], goodPassword + "\x00",
	} {
		if _, err := f.pw.SignIn(t.Context(), "alice@example.com", typed, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Errorf("SignIn with %q: err = %v, want ErrFactorRejected", typed, err)
		}
	}
	// NFC is the one change: a decomposed form matches the composed one.
	f.account(t, "bob", "bob@example.com", true)
	ctx := t.Context()
	composed := "crème brûlée on a sunny day"
	old, err := f.store.Store.Password(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.RehashPassword(ctx, "bob", old.Hash, password.HashWith(password.LowParams, composed)); err != nil {
		t.Fatal(err)
	}
	decomposed := strings.NewReplacer("è", "è", "û", "û").Replace(composed)
	if _, err := f.pw.SignIn(ctx, "bob@example.com", decomposed, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with the decomposed form: %v", err)
	}
}

func TestPasswordsNeverExpire(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	f.clock.Advance(10 * 365 * 24 * time.Hour)
	if _, err := f.pw.SignIn(t.Context(), "alice@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn 10 years later: %v", err)
	}
	// The policy never runs at sign-in: a password shorter than a raised
	// minimum keeps working.
	g := newFixture(t, func(c *password.Config) { c.MinLength = 40 })
	g.account(t, "bob", "bob@example.com", true)
	if _, err := g.pw.SignIn(t.Context(), "bob@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with a password below a raised minimum: %v", err)
	}
}

func TestSignInRehashesOldParams(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	before, err := f.store.Store.Password(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	// Params changed since the password was stored.
	stronger := password.LowParams
	stronger.Time++
	password.UseParams(f.pw, stronger)
	if _, err = f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatal(err)
	}
	after, err := f.store.Store.Password(ctx, "alice")
	if err != nil || after.Hash == before.Hash || after.Version != before.Version || !strings.Contains(after.Hash, ",t=2,") {
		t.Fatalf("after sign-in: %+v, %v; want a rehash with t=2 at the same version", after, err)
	}
	if evs := f.events(t, auth.EventPasswordChanged); len(evs) != 0 {
		t.Fatalf("a rehash was audited as a change: %+v", evs)
	}
	// The new hash signs in, and with current parameters nothing changes.
	if _, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatal(err)
	}
	if again, aerr := f.store.Store.Password(ctx, "alice"); aerr != nil || again.Hash != after.Hash {
		t.Fatal("a current hash was rehashed")
	}
}

func TestBadStoredHashesAreServerErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	r := f.account(t, "alice", "alice@example.com", true)
	huge := "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g"
	old, err := f.store.Store.Password(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.RehashPassword(ctx, "alice", old.Hash, huge); err != nil {
		t.Fatal(err)
	}
	before := password.Hashes(f.pw)
	_, err = f.pw.SignIn(ctx, r.Address, goodPassword, password.SignInOptions{})
	if err == nil || errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn with a tampered hash: err = %v, want a server error", err)
	}
	if password.Hashes(f.pw) != before {
		t.Fatal("a tampered hash was computed")
	}
	if !strings.Contains(f.logged(), "stored password hash doesn't parse") {
		t.Fatalf("the bad hash wasn't logged: %s", f.logged())
	}
}

// signInWork signs in once and returns the store calls and Argon2
// computations it made.
func signInWork(t *testing.T, f *fixture, address, pw string) (calls map[string]int, hashes int64, err error) {
	t.Helper()
	f.store.take()
	before := password.Hashes(f.pw)
	_, err = f.pw.SignIn(t.Context(), address, pw, password.SignInOptions{})
	return f.store.take(), password.Hashes(f.pw) - before, err
}

func TestSignInFailuresLookTheSame(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	f.account(t, "bob", "bob@example.com", true)
	if err := f.store.DeletePassword(t.Context(), "bob", auth.Event{Kind: auth.EventPasswordRemoved}); err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		"wrong password":   {"alice@example.com", otherPassword},
		"unknown address":  {"nobody@example.com", goodPassword},
		"no password":      {"bob@example.com", goodPassword},
		"bad address":      {"not an address", goodPassword},
		"bad password":     {"alice@example.com", "\xff\xfe"},
		"huge password":    {"alice@example.com", strings.Repeat("x", 100_000)},
		"empty everything": {"", ""},
	}
	for name, c := range cases {
		_, err := f.pw.SignIn(t.Context(), c[0], c[1], password.SignInOptions{})
		if !errors.Is(err, auth.ErrFactorRejected) || err.Error() != auth.ErrFactorRejected.Error() {
			t.Errorf("%s: err = %v, want exactly ErrFactorRejected", name, err)
		}
		if p := auth.Describe(err); p.Code != auth.CodeFactorRejected || p.Status != 401 {
			t.Errorf("%s: problem = %+v", name, p)
		}
	}
}

func TestSignInDoesTheSameWorkForEveryAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	f.account(t, "bob", "bob@example.com", true)
	if err := f.store.DeletePassword(t.Context(), "bob", auth.Event{Kind: auth.EventPasswordRemoved}); err != nil {
		t.Fatal(err)
	}
	want, wantHashes, err := signInWork(t, f, "alice@example.com", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	// A successful sign-in also stores a known-device token; leave it out.
	want["PutCeremony"]--
	if want["PutCeremony"] == 0 {
		delete(want, "PutCeremony")
	}
	for name, c := range map[string][2]string{
		"wrong password": {"alice@example.com", otherPassword}, "unknown address": {"nobody@example.com", goodPassword},
		"no password": {"bob@example.com", goodPassword}, "bad address": {"x", goodPassword},
		"huge password": {"alice@example.com", strings.Repeat("x", 100_000)},
	} {
		got, hashes, err := signInWork(t, f, c[0], c[1])
		if !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("%s: %v", name, err)
		}
		if !maps.Equal(got, want) || hashes != wantHashes || hashes != 1 {
			t.Errorf("%s: store calls %v and %d hashes, want %v and %d", name, got, hashes, want, wantHashes)
		}
	}
}

func TestFailuresNeverLockAnAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	for range 150 {
		if _, err := f.pw.SignIn(t.Context(), "alice@example.com", otherPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatal(err)
		}
	}
	if _, err := f.pw.SignIn(t.Context(), "alice@example.com", goodPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn after 150 failures: %v", err)
	}
	if st, err := f.pw.Status(t.Context(), "alice"); err != nil || !st.Password {
		t.Fatalf("Status after failures = %+v, %v", st, err)
	}
}

func TestTargetLimitsDontRevealAccounts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	target := func(address string) string {
		t.Helper()
		f.lim.take()
		if _, err := f.pw.SignIn(t.Context(), address, otherPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("SignIn(%s): %v", address, err)
		}
		var targets []string
		for _, a := range f.lim.take() {
			if a.Target != "" {
				if a.User != "" || a.Action != password.ActionSignIn {
					t.Fatalf("a targeted attempt names a user or another action: %+v", a)
				}
				targets = append(targets, a.Target)
			}
		}
		if len(targets) != 1 || len(targets[0]) != 32 {
			t.Fatalf("targets = %v, want one key of 32 hexadecimal digits", targets)
		}
		return targets[0]
	}
	// One key for every spelling of an address, whether or not it has an
	// account, and nothing in it that names the address.
	known, unknown := target("alice@example.com"), target("nobody@example.com")
	if target(" ALICE@example.com") != known || known == unknown || strings.Contains(known, "alice") {
		t.Fatal("target keys depend on spelling, collide, or reveal the address")
	}
	f.lim.block(password.ActionSignIn)
	for _, a := range []string{"alice@example.com", "nobody@example.com"} {
		if _, err := f.pw.SignIn(t.Context(), a, goodPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrThrottled) {
			t.Fatalf("throttled sign-in for %s: err = %v", a, err)
		}
	}
}

func TestKnownDevicesKeepTheirOwnBudget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	res, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{})
	if err != nil || res.Device.IsZero() || !strings.HasPrefix(res.Device.Reveal(), "tsn_") {
		t.Fatalf("SignIn = %+v, %v; want a known-device token", res, err)
	}
	device := res.Device.Reveal()
	plainTarget := func(o password.SignInOptions) string {
		t.Helper()
		f.lim.take()
		if _, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, o); err != nil {
			t.Fatal(err)
		}
		for _, a := range f.lim.take() {
			if a.Target != "" {
				return a.Target
			}
		}
		t.Fatal("no targeted attempt")
		return ""
	}
	shared := plainTarget(password.SignInOptions{})
	own := plainTarget(password.SignInOptions{Device: device})
	if own == shared {
		t.Fatal("a known device counts against the shared budget")
	}
	// A device token for the right account gets no new token.
	if again, err := f.pw.SignIn(ctx, "alice@example.com", goodPassword, password.SignInOptions{Device: device}); err != nil || !again.Device.IsZero() {
		t.Fatalf("SignIn with a working device token = %+v, %v; want no new token", again, err)
	}
	// It doesn't work for another address, a malformed token, or after a
	// password change.
	f.account(t, "bob", "bob@example.com", true)
	f.lim.take()
	if _, err := f.pw.SignIn(ctx, "bob@example.com", goodPassword, password.SignInOptions{Device: device}); err != nil {
		t.Fatal(err)
	}
	if plainTarget(password.SignInOptions{Device: "tsn_garbage"}) != shared {
		t.Fatal("a malformed device token got its own budget")
	}
	ps := auth.PasswordSet{User: "alice", Hash: password.HashWith(password.LowParams, goodPassword), Want: 1, At: f.clock.Now()}
	if err := f.store.SetPassword(ctx, ps, auth.Event{Kind: auth.EventPasswordChanged}); err != nil {
		t.Fatal(err)
	}
	if plainTarget(password.SignInOptions{Device: device}) != shared {
		t.Fatal("a device token from before a password change kept its own budget")
	}
}

func TestFactorErrorsAreIndistinguishableForPasswords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.account(t, "alice", "alice@example.com", true)
	_, wrong := f.pw.SignIn(t.Context(), "alice@example.com", otherPassword, password.SignInOptions{})
	_, unknown := f.pw.SignIn(t.Context(), "nobody@example.com", otherPassword, password.SignInOptions{})
	if auth.Describe(wrong) != auth.Describe(unknown) || wrong.Error() != unknown.Error() {
		t.Fatalf("a wrong password and an unknown address differ: %v, %v", wrong, unknown)
	}
	if auth.ReasonOf(wrong) != auth.ReasonFactorInvalid || auth.ReasonOf(unknown) != auth.ReasonFactorUnknown {
		t.Fatalf("reasons = %q, %q", auth.ReasonOf(wrong), auth.ReasonOf(unknown))
	}
}

func TestFailedPasswordAttemptsAreAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "203.0.113.5")
	f.account(t, "alice", "alice@example.com", true)
	for _, a := range []string{"alice@example.com", "nobody@example.com"} {
		if _, err := f.pw.SignIn(ctx, a, otherPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("SignIn(%s): %v", a, err)
		}
	}
	evs := f.events(t, auth.EventFactorRejected)
	if len(evs) != 2 {
		t.Fatalf("factor_rejected events = %+v, want 2", evs)
	}
	if e := evs[0]; e.User != "alice" || e.Action != password.ActionSignIn || e.Client != "203.0.113.5" || e.Reason != auth.ReasonFactorInvalid {
		t.Fatalf("the failure against alice = %+v", e)
	}
	if e := evs[1]; e.User != "" || e.Reason != auth.ReasonFactorUnknown || e.Client != "203.0.113.5" {
		t.Fatalf("the failure against an unknown address = %+v", e)
	}
	f.lim.block(password.ActionSignIn)
	if _, err := f.pw.SignIn(ctx, "alice@example.com", otherPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("a throttled SignIn: %v", err)
	}
	if th := f.events(t, auth.EventAttemptThrottled); len(th) != 1 || th[0].Action != password.ActionSignIn || th[0].Client != "203.0.113.5" {
		t.Fatalf("attempt_throttled events = %+v", th)
	}
}

func TestVerifyChecksTheSessionsUser(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	f.account(t, "alice", "alice@example.com", true)
	_, p := f.session(t, "alice", auth.MethodPassword)
	proof, err := f.pw.Verify(ctx, p, goodPassword)
	if err != nil || proof.User != "alice" || proof.Method != auth.MethodPassword {
		t.Fatalf("Verify = %+v, %v", proof, err)
	}
	_, err = f.pw.Verify(ctx, p, otherPassword)
	if !errors.Is(err, auth.ErrFactorRejected) || auth.Describe(err).Code != password.CodePasswordWrong {
		t.Fatalf("Verify with a wrong password: err = %v (%+v)", err, auth.Describe(err))
	}
	_, nobody := f.session(t, "carol")
	if _, err = f.pw.Verify(ctx, nobody, goodPassword); !errors.Is(err, password.ErrNoPassword) {
		t.Fatalf("Verify without a password: err = %v, want ErrNoPassword", err)
	}
	if _, err = f.pw.Verify(ctx, auth.Principal{User: "alice"}, goodPassword); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("Verify without a session: err = %v, want ErrInvalidInput", err)
	}
	var limited bool
	for _, a := range f.lim.take() {
		limited = limited || (a.Action == password.ActionVerify && a.User == "alice")
	}
	if !limited {
		t.Fatal("Verify didn't pass the limiter for the user")
	}
}

func TestNewNeedsAnAuditKey(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New(), auth.WithLimiter(&limiter{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := password.New(svc, memstore.New(), password.Config{Mailer: &mailbox{}}); !errors.Is(err, password.ErrConfig) {
		t.Fatalf("New without an audit key: err = %v, want ErrConfig", err)
	}
}
