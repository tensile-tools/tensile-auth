package totp

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

// RFC 6238 appendix B, SHA-1 rows, truncated to 6 digits.
func TestRFC6238Vectors(t *testing.T) {
	t.Parallel()
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := hotp(secret, unix/30); got != want {
			t.Errorf("T=%d: code %s, want %s", unix, got, want)
		}
	}
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func keyring(primary string, ids ...string) Keyring {
	k := Keyring{Primary: primary, Keys: map[string][]byte{}}
	for i, id := range ids {
		k.Keys[id] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	return k
}

type harness struct {
	clock *clock
	store *memstore.Store
	svc   *auth.Service
	totp  *TOTP
}

func newHarness(tb testing.TB, keys Keyring, opts Options) *harness {
	tb.Helper()
	// Start mid-step so the previous and next steps are 15 seconds away.
	h := &harness{clock: &clock{now: time.Unix(1_800_000_015, 0).UTC()}, store: memstore.New()}
	svc, err := auth.New(h.store, auth.WithClock(h.clock.Now))
	if err != nil {
		tb.Fatal(err)
	}
	tt, err := New(svc, h.store, keys, opts)
	if err != nil {
		tb.Fatal(err)
	}
	h.svc, h.totp = svc, tt
	return h
}

func (h *harness) human(t *testing.T) auth.Principal {
	t.Helper()
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// enroll enrolls and confirms TOTP for alice and returns her secret.
func (h *harness) enroll(t *testing.T) []byte {
	t.Helper()
	p := h.human(t)
	uri, err := h.totp.Enroll(t.Context(), p, "Tensile", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.totp.Confirm(t.Context(), p, h.code(secret, 0)); err != nil {
		t.Fatalf("Confirm: %v (%s)", err, auth.ReasonOf(err))
	}
	// Move to the next step, so the confirmation code can't be reused.
	h.clock.Advance(Period)
	return secret
}

// code returns the code offset steps from now.
func (h *harness) code(secret []byte, offset int64) string {
	return hotp(secret, h.clock.Now().Unix()/30+offset)
}

func (h *harness) first() auth.Proof {
	return auth.Proof{User: "alice", Method: auth.MethodPasskey, At: h.clock.Now(), UserVerified: true}
}

func TestEnrollAndVerify(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	p := h.human(t)
	uri, err := h.totp.Enroll(t.Context(), p, "Tensile", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"otpauth://totp/Tensile:alice@example.com?", "algorithm=SHA1", "digits=6", "period=30", "issuer=Tensile"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("URI %q lacks %q", uri, want)
		}
	}
	if _, err = h.totp.Verify(t.Context(), h.first(), "000000"); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("an unconfirmed factor verified: %v", err)
	}
	secret := h.enroll(t)
	proof, err := h.totp.Verify(t.Context(), h.first(), h.code(secret, 0))
	if err != nil || proof.User != "alice" || proof.Method != auth.MethodTOTP {
		t.Fatalf("Verify = %+v, %v (%s)", proof, err, auth.ReasonOf(err))
	}
	_, s, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{h.first(), proof}})
	if err != nil || !s.MultiFactor() {
		t.Fatalf("session from passkey and TOTP: %+v, %v", s, err)
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventTOTPEnrolled}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("totp_enrolled events = %+v, %v", evs, err)
	}
}

func TestTOTPCodeWorksOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	code := h.code(secret, 0)
	if _, err := h.totp.Verify(t.Context(), h.first(), code); err != nil {
		t.Fatal(err)
	}
	if _, err := h.totp.Verify(t.Context(), h.first(), code); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("a used code verified again: %v", err)
	}
	// The previous step's code is older than the last used step, so it fails too.
	if _, err := h.totp.Verify(t.Context(), h.first(), h.code(secret, -1)); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("an older code verified after a newer one: %v", err)
	}
}

func TestClockSkew(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	// One more step, so the previous step is newer than the confirmation code.
	h.clock.Advance(Period)
	if _, err := h.totp.Verify(t.Context(), h.first(), h.code(secret, 1)); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("the next step's code verified: %v", err)
	}
	if _, err := h.totp.Verify(t.Context(), h.first(), h.code(secret, -1)); err != nil {
		t.Fatalf("the previous step's code was rejected: %v", err)
	}

	strict := newHarness(t, keyring("k1", "k1"), Options{Strict: true})
	s2 := strict.enroll(t)
	strict.clock.Advance(Period)
	if _, err := strict.totp.Verify(t.Context(), strict.first(), strict.code(s2, -1)); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("Strict accepted the previous step: %v", err)
	}
	if _, err := strict.totp.Verify(t.Context(), strict.first(), strict.code(s2, 0)); err != nil {
		t.Fatalf("Strict rejected the current step: %v", err)
	}
}

func TestTOTPLocksAfter100Failures(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	for i := range MaxFailures {
		_, err := h.totp.Verify(t.Context(), h.first(), "000000")
		want := auth.ReasonFactorInvalid
		if i == MaxFailures-1 {
			want = auth.ReasonFactorLocked
		}
		if auth.ReasonOf(err) != want {
			t.Fatalf("failure %d: reason %q, want %q", i+1, auth.ReasonOf(err), want)
		}
	}
	if _, err := h.totp.Verify(t.Context(), h.first(), h.code(secret, 0)); auth.ReasonOf(err) != auth.ReasonFactorLocked ||
		auth.Describe(err).Code != auth.CodeFactorLocked {
		t.Fatalf("a locked factor accepted the right code: %v (%s)", err, auth.ReasonOf(err))
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventTOTPLocked}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("totp_locked events = %d, %v; want 1", len(evs), err)
	}
	// Enrolling again from a fresh session clears the lock.
	if _, err := h.totp.Enroll(t.Context(), h.human(t), "Tensile", "alice"); err != nil {
		t.Fatalf("re-enrolling a locked factor: %v", err)
	}
}

func TestTOTPNeedsAFirstFactor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	stale := h.first()
	stale.At = h.clock.Now().Add(-auth.MaxProofAge - time.Second)
	for name, first := range map[string]auth.Proof{
		"no proof":    {},
		"TOTP itself": {User: "alice", Method: auth.MethodTOTP, At: h.clock.Now()},
		"stale":       stale,
	} {
		if _, err := h.totp.Verify(t.Context(), first, h.code(secret, 0)); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestTOTPSecretIsSealedAndBoundToItsRow(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	rec, err := h.store.TOTP(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rec.Sealed, secret) || bytes.Contains([]byte(fmt.Sprintf("%+v", h.store)), secret) {
		t.Fatal("the TOTP secret is stored in plain text")
	}
	// Copy Alice's sealed secret to Bob: it must not open for Bob.
	bob := rec
	bob.User = "bob"
	if err = h.store.PutTOTP(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	bobProof := auth.Proof{User: "bob", Method: auth.MethodPasskey, At: h.clock.Now()}
	proof, err := h.totp.Verify(t.Context(), bobProof, h.code(secret, 0))
	if err == nil || errors.Is(err, auth.ErrFactorRejected) || proof.User != "" {
		t.Fatalf("a moved secret verified or looked like a wrong code: %+v, %v", proof, err)
	}
}

func TestKeyRotationReseals(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	rotated, err := New(h.svc, h.store, keyring("k2", "k1", "k2"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rotated.Verify(t.Context(), h.first(), h.code(secret, 0)); err != nil {
		t.Fatalf("verifying after a rotation: %v", err)
	}
	h.clock.Advance(Period)
	onlyNew := keyring("k2", "k1", "k2")
	delete(onlyNew.Keys, "k1")
	retired, err := New(h.svc, h.store, onlyNew, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retired.Verify(t.Context(), h.first(), h.code(secret, 0)); err != nil {
		t.Fatalf("the secret wasn't resealed under the new key: %v", err)
	}
}

func TestFactorChangesNeedAFreshHumanSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	p := h.human(t)
	h.clock.Advance(FreshFor + time.Second)
	if _, err := h.totp.Enroll(t.Context(), p, "Tensile", "alice"); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("stale Enroll: err = %v", err)
	}
	if err := h.totp.Remove(t.Context(), p); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("stale Remove: err = %v", err)
	}
	if _, err := h.totp.VerifySession(t.Context(), auth.Principal{User: "alice", Agent: "agt_1"}, "000000"); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("agent VerifySession: err = %v", err)
	}
	h.enroll(t)
	if err := h.totp.Remove(t.Context(), h.human(t)); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := h.store.TOTP(t.Context(), "alice"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatal("factor survived Remove")
	}
}

func TestStepUpWithTOTP(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	tok, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{h.first()}})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.totp.VerifySession(t.Context(), p, h.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, stepped, err := h.svc.StepUp(t.Context(), tok.Reveal(), proof); err != nil || len(stepped.Methods) != 2 {
		t.Fatalf("StepUp with TOTP = %+v, %v", stepped, err)
	}
}

func TestNewValidatesKeys(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(svc, memstore.New(), Keyring{Primary: "k1", Keys: map[string][]byte{"k1": []byte("short")}}, Options{}); err == nil {
		t.Fatal("New accepted a 5-byte key")
	}
}

func FuzzVerify(f *testing.F) {
	h := newHarness(f, keyring("k1", "k1"), Options{})
	secret := make([]byte, SecretSize)
	sealed, err := h.totp.keys.Seal(secret, aad("alice"))
	if err != nil {
		f.Fatal(err)
	}
	if err = h.store.PutTOTP(f.Context(), auth.TOTPRecord{User: "alice", Sealed: sealed}); err != nil {
		f.Fatal(err)
	}
	if err = h.store.AdvanceTOTP(f.Context(), "alice", 1, h.clock.Now(), nil, nil); err != nil {
		f.Fatal(err)
	}
	valid := map[string]bool{h.code(secret, 0): true, h.code(secret, -1): true}
	f.Add("000000")
	f.Add("12345")
	f.Add("1234567")
	f.Fuzz(func(t *testing.T, code string) {
		proof, err := h.totp.Verify(t.Context(), h.first(), code)
		if err == nil && !valid[code] {
			t.Fatalf("Verify accepted %q", code)
		}
		if err == nil && proof.Method != auth.MethodTOTP {
			t.Fatalf("proof = %+v", proof)
		}
	})
}

func TestRecoveryCodeAloneCantChangeTOTP(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: h.clock.Now()}
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.totp.Enroll(t.Context(), p, "Tensile", "alice"); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("Enroll from a recovery code: err = %v, want ErrStrongerFactorRequired", err)
	}
	h.enroll(t)
	if err := h.totp.Remove(t.Context(), p); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("Remove from a recovery code: err = %v, want ErrStrongerFactorRequired", err)
	}
}

func TestReusedCodeHintsAndDoesntCountTowardLockout(t *testing.T) {
	t.Parallel()
	h := newHarness(t, keyring("k1", "k1"), Options{})
	secret := h.enroll(t)
	code := h.code(secret, 0)
	if _, err := h.totp.Verify(t.Context(), h.first(), code); err != nil {
		t.Fatal(err)
	}
	_, err := h.totp.Verify(t.Context(), h.first(), code)
	p := auth.Describe(err)
	if !errors.Is(err, auth.ErrFactorRejected) || p.Code != auth.CodeCodeReused || p.RetryAfter < 1 || p.RetryAfter > int(Period.Seconds()) {
		t.Fatalf("reused code: err = %v, problem %+v", err, p)
	}
	rec, err := h.store.TOTP(t.Context(), "alice")
	if err != nil || rec.Failures != 0 {
		t.Fatalf("failures after a reused code = %d, %v; want 0", rec.Failures, err)
	}
	st, err := h.totp.Status(t.Context(), "alice")
	if err != nil || !st.Enrolled || !st.Confirmed || st.Locked {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	if st, err := h.totp.Status(t.Context(), "nobody"); err != nil || st.Enrolled {
		t.Fatalf("Status of an account without TOTP = %+v, %v", st, err)
	}
}

func TestExportedSecretsAreBoundToTheirUser(t *testing.T) {
	t.Parallel()
	keys := keyring("k1", "k1")
	secret := bytes.Repeat([]byte{5}, SecretSize)
	sealed, err := SealSecret(keys, "alice", secret)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenSecret(keys, "alice", sealed); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("OpenSecret = %x, %v", got, err)
	}
	if _, err := OpenSecret(keys, "mallory", sealed); err == nil {
		t.Fatal("a secret opened for another user")
	}
	if _, err := SealSecret(keys, "alice", secret[:10]); err == nil {
		t.Fatal("SealSecret accepted a short secret")
	}
	if _, err := SealSecret(Keyring{}, "alice", secret); err == nil {
		t.Fatal("SealSecret accepted an empty key ring")
	}
}
