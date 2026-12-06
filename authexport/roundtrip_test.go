package authexport_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/bcrypt"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authexport"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/recovery"
	"tensile.tools/auth/totp"
)

const (
	goodPassword  = "correct horse battery staple"
	wrongPassword = "purple monkey dishwasher lamp"
)

// mailbox discards messages.
type mailbox struct{}

func (mailbox) Send(context.Context, password.Message) error { return nil }

// world is an install: a store and the real packages over it.
type world struct {
	st    Store
	clock *clock
	svc   *auth.Service
	pw    *password.Passwords
	tp    *totp.TOTP
	pk    *passkey.Passkeys
	rc    *recovery.Codes
	keys  totp.Keyring
	next  auth.UserID // the user the NewUser hook creates next
}

func newWorld(t *testing.T, st Store, c *clock, keys totp.Keyring) *world {
	t.Helper()
	w := &world{st: st, clock: c, keys: keys}
	svc, err := auth.New(st, auth.WithClock(c.Now), auth.WithLimiter(allowAll{}), auth.WithAuditKey(testAuditKey()))
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	if w.pw, err = password.New(svc, st, password.Config{
		Mailer: mailbox{}, Verification: password.VerifyLater, AcceptBcrypt: true,
		NewUser: func(context.Context, password.NewUser) (auth.UserID, error) { return w.next, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if w.tp, err = totp.New(svc, st, keys, totp.Options{}); err != nil {
		t.Fatal(err)
	}
	if w.pk, err = passkey.New(svc, st, passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}}); err != nil {
		t.Fatal(err)
	}
	if w.rc, err = recovery.New(svc, st); err != nil {
		t.Fatal(err)
	}
	return w
}

// signUp creates u with an address and a password through the password
// package.
func (w *world) signUp(t *testing.T, u auth.UserID, address string) {
	t.Helper()
	w.next = u
	if err := w.pw.SignUp(t.Context(), password.SignUpInput{Address: address, Password: goodPassword, Binding: "b"}); err != nil {
		t.Fatalf("SignUp %s: %v", u, err)
	}
	if _, err := w.st.Password(t.Context(), u); err != nil {
		t.Fatalf("SignUp didn't create %s: %v", u, err)
	}
}

func (w *world) verify(t *testing.T, u auth.UserID, address string) {
	t.Helper()
	key, err := password.NormalizeEmail(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.st.VerifyEmail(t.Context(), u, key, w.clock.Now(), auth.Event{Kind: auth.EventEmailVerified, At: w.clock.Now()}); err != nil {
		t.Fatal(err)
	}
}

// session starts a human session for u with proof.
func (w *world) session(t *testing.T, proof auth.Proof) auth.Principal {
	t.Helper()
	_, who, err := w.svc.StartSession(t.Context(), proof.User, auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	return who
}

func (w *world) signIn(t *testing.T, address, pw string) (password.SignedIn, error) {
	t.Helper()
	return w.pw.SignIn(t.Context(), address, pw, password.SignInOptions{})
}

// enrollTOTP enrolls and confirms TOTP for the user of a password
// proof, and returns the secret.
func (w *world) enrollTOTP(t *testing.T, address string) []byte {
	t.Helper()
	in, err := w.signIn(t, address, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	who := w.session(t, in.Proof)
	uri, err := w.tp.Enroll(t.Context(), who, "Tensile", address)
	if err != nil {
		t.Fatal(err)
	}
	secret := secretOf(t, uri)
	if _, err := w.tp.Confirm(t.Context(), who, code(secret, w.clock.Now())); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	return secret
}

// device is a simulated authenticator holding one passkey.
type device struct {
	a    virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func newDevice() *device {
	return &device{
		a: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
			BackupEligible: true, BackupState: true,
			ClientExtensionResults: map[string]any{"credProps": map[string]any{"rk": true}},
		}),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

func (w *world) registerPasskey(t *testing.T, u auth.UserID, d *device) auth.Proof {
	t.Helper()
	opts, err := w.pk.BeginFirstRegistration(t.Context(), u, passkey.User{Name: string(u), Label: "laptop"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	po, err := virtualwebauthn.ParseAttestationOptions(string(opts))
	if err != nil {
		t.Fatal(err)
	}
	d.a.Options.UserHandle = []byte(po.UserID)
	resp := virtualwebauthn.CreateAttestationResponse(rp, d.a, d.cred, *po)
	d.a.AddCredential(d.cred)
	_, proof, err := w.pk.FinishRegistration(t.Context(), "bind", []byte(resp))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return proof
}

func (w *world) passkeySignIn(t *testing.T, d *device, counter uint32) (auth.Proof, error) {
	t.Helper()
	opts, err := w.pk.BeginLogin(t.Context(), passkey.LoginOptions{Conditional: true})
	if err != nil {
		t.Fatal(err)
	}
	pa, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil {
		t.Fatal(err)
	}
	d.a.Credentials[0].Counter = counter
	d.a.Options.ClientExtensionResults = map[string]any{}
	return w.pk.FinishLogin(t.Context(), []byte(virtualwebauthn.CreateAssertionResponse(rp, d.a, d.a.Credentials[0], *pa)))
}

// seeded is what the source world holds, for the checks on the target.
type seeded struct {
	totpSecret, lockedSecret []byte
	device                   *device
	codes                    []string // codes[0] was used before the export
}

// seed creates every kind of person the round trip covers.
func seed(t *testing.T, w *world) seeded {
	t.Helper()
	ctx := t.Context()
	var s seeded
	// A password only, verified.
	w.signUp(t, "usr_password", "password@example.com")
	w.verify(t, "usr_password", "password@example.com")
	// A password and TOTP.
	w.signUp(t, "usr_totp", "totp@example.com")
	w.verify(t, "usr_totp", "totp@example.com")
	s.totpSecret = w.enrollTOTP(t, "totp@example.com")
	// A passkey with recovery codes, one of them used.
	s.device = newDevice()
	who := w.session(t, w.registerPasskey(t, "usr_passkey", s.device))
	codes, err := w.rc.Generate(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = w.rc.Redeem(ctx, codes[0]); err != nil {
		t.Fatal(err)
	}
	s.codes = codes
	// An identity only.
	if err = w.st.InsertIdentity(ctx, auth.IdentityRecord{
		Issuer: "https://accounts.google.com", Subject: "g-123", User: "usr_identity", CreatedAt: w.clock.Now(), LastUsedAt: w.clock.Now(),
	}, true, auth.Event{Kind: auth.EventIdentityLinked, At: w.clock.Now(), User: "usr_identity"}); err != nil {
		t.Fatal(err)
	}
	// An unverified address.
	w.signUp(t, "usr_unverified", "unverified@example.com")
	// An invalidated password, as an administrator's reset leaves it.
	w.signUp(t, "usr_invalid", "invalid@example.com")
	if err = w.st.SetPassword(ctx, auth.PasswordSet{User: "usr_invalid", Hash: auth.PasswordInvalid, Want: 1, At: w.clock.Now()},
		auth.Event{Kind: auth.EventPasswordInvalidated, At: w.clock.Now(), User: "usr_invalid"}); err != nil {
		t.Fatal(err)
	}
	// A locked TOTP factor.
	w.signUp(t, "usr_locked", "locked@example.com")
	w.verify(t, "usr_locked", "locked@example.com")
	s.lockedSecret = w.enrollTOTP(t, "locked@example.com")
	var locked bool
	if _, locked, err = w.st.FailTOTP(ctx, "usr_locked", 1, w.clock.Now(), auth.Event{Kind: auth.EventTOTPLocked, At: w.clock.Now()}); err != nil || !locked {
		t.Fatalf("FailTOTP: %v, %v", locked, err)
	}
	// A bcrypt hash imported from another product, not upgraded yet.
	h, err := bcrypt.GenerateFromPassword([]byte(goodPassword), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.st.ClaimEmail(ctx, auth.EmailClaim{
		Record: auth.EmailRecord{Key: "bcrypt@example.com", Address: "bcrypt@example.com", User: "usr_bcrypt", CreatedAt: w.clock.Now(), VerifiedAt: w.clock.Now()},
		Hash:   string(h), At: w.clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	// An agent.
	if err = w.st.InsertAgent(ctx, auth.Agent{
		ID: "agt_round", Owner: "usr_password", Name: "Claude Code", Scopes: []string{"repo:read"}, CreatedAt: w.clock.Now(),
	}, 0, auth.Event{Kind: auth.EventAgentCreated, At: w.clock.Now(), User: "usr_password"}); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestRoundTripSignsEveryoneIn exports from each store kind and imports
// into each, then signs every person in on the target as the same user.
func TestRoundTripSignsEveryoneIn(t *testing.T) {
	t.Parallel()
	for _, from := range storeKinds {
		for _, to := range storeKinds {
			t.Run(from.name+"_to_"+to.name, func(t *testing.T) {
				t.Parallel()
				roundTrip(t, from.open(t), to.open(t))
			})
		}
	}
}

func roundTrip(t *testing.T, src, dst Store) {
	ctx := t.Context()
	c := &clock{now: time.Now().UTC().Truncate(time.Second)}
	keysA, keysB := keyring(t, "a"), keyring(t, "b")
	source := newWorld(t, src, c, keysA)
	s := seed(t, source)

	// Export with key ring A, and open it with age.Decrypt directly.
	id, r := recipient(t)
	o := authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: keysA, RPID: rp.ID, Origins: []string{rp.Origin}, Store: "source"}
	cipher, first := export(t, src, o, id)

	// Import into an empty target with key ring B.
	c.Advance(time.Minute)
	rep, err := authexport.Import(ctx, dst, bytes.NewReader(cipher), authexport.ImportOptions{
		Identities: []age.Identity{id}, TOTPKeys: keysB, RPID: rp.ID, AcceptBcrypt: true, Source: "cli",
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if rep.Stored.Users != 8 || rep.Stored.Agents != 1 {
		t.Fatalf("Import stored %+v, want 8 users and 1 agent", rep.Stored)
	}

	// An export of the target equals the first, apart from created_at and
	// the store kind. It runs before the sign-ins, which change records.
	o.TOTPKeys = keysB
	_, second := export(t, dst, o, id)
	checkSameExport(t, first, second)

	target := newWorld(t, dst, c, keysB)
	checkSignIns(t, target, &s)
}

// checkSameExport compares two exports line by line, ignoring the
// header's created_at.
func checkSameExport(t *testing.T, a, b []byte) {
	t.Helper()
	al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	if len(al) != len(bl) {
		t.Fatalf("the exports have %d and %d lines", len(al), len(bl))
	}
	strip := func(h string) string {
		i := strings.Index(h, `"created_at":`)
		j := strings.Index(h, `"library_version"`)
		return h[:i] + h[j:]
	}
	if strip(al[0]) != strip(bl[0]) {
		t.Fatalf("headers differ:\n%s\n%s", al[0], bl[0])
	}
	for i := 1; i < len(al); i++ {
		if al[i] != bl[i] {
			t.Fatalf("line %d differs:\n%s\n%s", i, al[i], bl[i])
		}
	}
}

// checkSignIns signs every person in on the target, and checks that what
// failed on the source still fails.
func checkSignIns(t *testing.T, w *world, s *seeded) {
	t.Helper()
	ctx := t.Context()
	same := func(what string, got auth.UserID, err error, want auth.UserID) {
		t.Helper()
		if err != nil || got != want {
			t.Fatalf("%s: user %q, err %v (%s); want %s", what, got, err, auth.ReasonOf(err), want)
		}
	}
	rejected := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s succeeded on the target", what)
		}
	}

	in, err := w.signIn(t, "password@example.com", goodPassword)
	same("password", in.Proof.User, err, "usr_password")
	_, err = w.signIn(t, "password@example.com", wrongPassword)
	rejected("a wrong password", err)

	in, err = w.signIn(t, "totp@example.com", goodPassword)
	same("password before TOTP", in.Proof.User, err, "usr_totp")
	// The code used before the export is refused: last_step traveled.
	usedStep := (w.clock.Now().Unix() - 60) / 30
	_, err = w.tp.Verify(ctx, in.Proof, codeAt(s.totpSecret, usedStep))
	rejected("a TOTP code at or before last_step", err)
	w.clock.Advance(30 * time.Second)
	proof, err := w.tp.Verify(ctx, in.Proof, code(s.totpSecret, w.clock.Now()))
	same("TOTP", proof.User, err, "usr_totp")

	proof, err = w.passkeySignIn(t, s.device, 10)
	same("passkey", proof.User, err, "usr_passkey")
	proof, _, err = w.rc.Redeem(ctx, s.codes[1])
	same("recovery code", proof.User, err, "usr_passkey")
	_, _, err = w.rc.Redeem(ctx, s.codes[0])
	rejected("a recovery code used before the export", err)

	r, err := w.st.IdentityByKey(ctx, "https://accounts.google.com", "g-123")
	same("identity", r.User, err, "usr_identity")

	in, err = w.signIn(t, "unverified@example.com", goodPassword)
	same("unverified address", in.Proof.User, err, "usr_unverified")
	if in.Verified {
		t.Fatal("the unverified address arrived verified")
	}

	_, err = w.signIn(t, "invalid@example.com", goodPassword)
	rejected("an invalidated password", err)

	in, err = w.signIn(t, "locked@example.com", goodPassword)
	same("password before a locked factor", in.Proof.User, err, "usr_locked")
	_, err = w.tp.Verify(ctx, in.Proof, code(s.lockedSecret, w.clock.Now()))
	rejected("a locked TOTP factor", err)

	in, err = w.signIn(t, "bcrypt@example.com", goodPassword)
	same("bcrypt", in.Proof.User, err, "usr_bcrypt")
	if pw, perr := w.st.Password(ctx, "usr_bcrypt"); perr != nil || !strings.HasPrefix(pw.Hash, "$argon2id$") {
		t.Fatalf("the bcrypt hash wasn't upgraded: %v", perr)
	}

	a, err := w.st.Agent(ctx, "agt_round")
	same("agent", a.Owner, err, "usr_password")
}

// testAuditKey returns a random audit key for a test service. auth.New
// refuses a key whose bytes all have the same value, such as
// make([]byte, auth.MinAuditKeySize).
func testAuditKey() []byte {
	key := make([]byte, auth.MinAuditKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error.
	return key
}
