package passkey_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
)

var rp = virtualwebauthn.RelyingParty{ID: "tensile.test", Name: "Tensile", Origin: "https://tensile.test"}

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

// factorStore is a store with factors, as memstore and a cache over it are.
type factorStore interface {
	auth.Store
	auth.FactorStore
}

type harness struct {
	clock *clock
	store factorStore
	svc   *auth.Service
	pk    *passkey.Passkeys
}

func newHarness(tb testing.TB, cfg passkey.Config, opts ...auth.Option) *harness {
	tb.Helper()
	return newHarnessOn(tb, memstore.New(), cfg, opts...)
}

// newHarnessOn builds the harness on st.
func newHarnessOn(tb testing.TB, st factorStore, cfg passkey.Config, opts ...auth.Option) *harness {
	tb.Helper()
	h := &harness{clock: &clock{now: time.Now().UTC().Truncate(time.Second)}, store: st}
	svc, err := auth.New(h.store, append([]auth.Option{auth.WithClock(h.clock.Now)}, opts...)...)
	if err != nil {
		tb.Fatal(err)
	}
	if cfg.RPID == "" {
		cfg.RPID, cfg.Origins = rp.ID, []string{rp.Origin}
	}
	pk, err := passkey.New(svc, h.store, cfg)
	if err != nil {
		tb.Fatal(err)
	}
	h.svc, h.pk = svc, pk
	return h
}

// device is one simulated authenticator holding one passkey.
type device struct {
	a    virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func newDevice(synced bool) *device {
	return &device{
		a: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
			BackupEligible: synced, BackupState: synced,
			ClientExtensionResults: map[string]any{
				"credProps": map[string]any{"rk": true}, "prf": map[string]any{"enabled": true},
			},
		}),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

func (d *device) attest(t *testing.T, party virtualwebauthn.RelyingParty, options []byte) []byte {
	t.Helper()
	po, err := virtualwebauthn.ParseAttestationOptions(string(options))
	if err != nil {
		t.Fatalf("parsing attestation options: %v", err)
	}
	d.a.Options.UserHandle = []byte(po.UserID) // already decoded by virtualwebauthn
	resp := virtualwebauthn.CreateAttestationResponse(party, d.a, d.cred, *po)
	d.a.AddCredential(d.cred)
	return []byte(resp)
}

func (d *device) assert(t *testing.T, party virtualwebauthn.RelyingParty, options []byte, counter uint32) []byte {
	t.Helper()
	pa, err := virtualwebauthn.ParseAssertionOptions(string(options))
	if err != nil {
		t.Fatalf("parsing assertion options: %v", err)
	}
	d.a.Credentials[0].Counter = counter
	d.a.Options.ClientExtensionResults = map[string]any{}
	return []byte(virtualwebauthn.CreateAssertionResponse(party, d.a, d.a.Credentials[0], *pa))
}

func (h *harness) register(t *testing.T, user auth.UserID, d *device) passkey.Credential {
	t.Helper()
	opts, err := h.pk.BeginFirstRegistration(t.Context(), user, passkey.User{Name: string(user), Label: "laptop"}, "bind-"+string(user))
	if err != nil {
		t.Fatalf("BeginFirstRegistration: %v", err)
	}
	c, _, err := h.pk.FinishRegistration(t.Context(), "bind-"+string(user), d.attest(t, rp, opts))
	if err != nil {
		t.Fatalf("FinishRegistration: %v (%s)", err, auth.ReasonOf(err))
	}
	return c
}

func (h *harness) login(t *testing.T, d *device, counter uint32) (auth.Proof, error) {
	t.Helper()
	opts, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{Conditional: true})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	return h.pk.FinishLogin(t.Context(), d.assert(t, rp, opts, counter))
}

func rejected(t *testing.T, err error, want auth.Reason) {
	t.Helper()
	if !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("err = %v, want ErrFactorRejected", err)
	}
	if want != "" && auth.ReasonOf(err) != want {
		t.Fatalf("reason = %q, want %q", auth.ReasonOf(err), want)
	}
}

func TestRegisterAndSignIn(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	c := h.register(t, "alice", d)
	if c.Label != "laptop" || !c.PRF || !c.BackupEligible {
		t.Fatalf("registered credential = %+v", c)
	}
	proof, err := h.login(t, d, 0)
	if err != nil {
		t.Fatalf("FinishLogin: %v (%s)", err, auth.ReasonOf(err))
	}
	if proof.User != "alice" || proof.Method != auth.MethodPasskey || !proof.UserVerified {
		t.Fatalf("proof = %+v", proof)
	}
	_, p, err := h.svc.StartSession(t.Context(), proof.User, auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.MultiFactor() || !p.Fresh(h.clock.Now(), time.Minute) {
		t.Fatalf("session from a passkey: %+v", p)
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{User: "alice"})
	if err != nil || len(evs) != 2 || evs[0].Kind != auth.EventPasskeyAdded || evs[1].Factor != proof.Factor {
		t.Fatalf("audit trail = %+v, %v", evs, err)
	}
}

func TestRegistrationProofSignsTheNewAccountIn(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	opts, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	c, proof, err := h.pk.FinishRegistration(t.Context(), "bind", newDevice(true).attest(t, rp, opts))
	if err != nil {
		t.Fatalf("FinishRegistration: %v (%s)", err, auth.ReasonOf(err))
	}
	if proof.User != "alice" || proof.Method != auth.MethodPasskey || !proof.UserVerified ||
		!strings.HasSuffix(proof.Factor, hex.EncodeToString(c.ID)) {
		t.Fatalf("proof = %+v for credential %x", proof, c.ID)
	}
	_, p, err := h.svc.StartSession(t.Context(), proof.User, auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil || !p.MultiFactor() {
		t.Fatalf("session from a registration proof: %+v, %v", p, err)
	}
}

func TestCeremonyIsSingleUse(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	opts, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resp := d.assert(t, rp, opts, 0)
	if _, err = h.pk.FinishLogin(t.Context(), resp); err != nil {
		t.Fatalf("first finish: %v", err)
	}
	_, err = h.pk.FinishLogin(t.Context(), resp)
	rejected(t, err, auth.ReasonCeremonyInvalid)
}

func TestCeremonyExpires(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{CeremonyTTL: time.Minute})
	d := newDevice(true)
	h.register(t, "alice", d)
	opts, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Minute)
	_, err = h.pk.FinishLogin(t.Context(), d.assert(t, rp, opts, 0))
	rejected(t, err, auth.ReasonCeremonyInvalid)
}

func TestRejectsWrongOriginRPAndBinding(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	opts, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = h.pk.FinishRegistration(t.Context(), "other-browser", newDevice(true).attest(t, rp, opts))
	rejected(t, err, auth.ReasonCeremonyInvalid)

	evil := virtualwebauthn.RelyingParty{ID: rp.ID, Name: rp.Name, Origin: "https://evil.test"}
	opts, err = h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = h.pk.FinishRegistration(t.Context(), "bind", newDevice(true).attest(t, evil, opts))
	rejected(t, err, auth.ReasonFactorInvalid)

	d := newDevice(true)
	h.register(t, "alice", d)
	otherRP := virtualwebauthn.RelyingParty{ID: "evil.test", Name: "Evil", Origin: rp.Origin}
	login, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.pk.FinishLogin(t.Context(), d.assert(t, otherRP, login, 0))
	rejected(t, err, auth.ReasonFactorUnknown)
}

func TestUserVerificationIsRequired(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	opts, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	noUV := newDevice(true)
	noUV.a.Options.UserNotVerified = true
	_, _, err = h.pk.FinishRegistration(t.Context(), "bind", noUV.attest(t, rp, opts))
	rejected(t, err, passkey.ReasonNotVerified)

	d := newDevice(true)
	h.register(t, "alice", d)
	d.a.Options.UserNotVerified = true
	_, err = h.login(t, d, 0)
	rejected(t, err, auth.ReasonFactorUnknown)
}

func TestSignCountRegressionPolicy(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	bound := newDevice(false)
	c := h.register(t, "alice", bound)
	if _, err := h.login(t, bound, 5); err != nil {
		t.Fatal(err)
	}
	_, err := h.login(t, bound, 3)
	rejected(t, err, auth.ReasonCloneSuspected)
	list := aliceKeys(t, h)
	if len(list) != 1 || list[0].CloneWarnedAt.IsZero() || !bytes.Equal(list[0].ID, c.ID) {
		t.Fatalf("clone warning not recorded: %+v", list)
	}
	// The stored count stayed at 5: a count of 6 is accepted.
	if _, err = h.login(t, bound, 6); err != nil {
		t.Fatalf("login after a rejected clone: %v (%s)", err, auth.ReasonOf(err))
	}

	// Synced passkeys are flagged, not rejected.
	synced := newDevice(true)
	h.register(t, "bob", synced)
	if _, err = h.login(t, synced, 5); err != nil {
		t.Fatal(err)
	}
	if _, err = h.login(t, synced, 3); err != nil {
		t.Fatalf("synced passkey with a lower count was rejected: %v", err)
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventPasskeyCloneSuspected}})
	if err != nil || len(evs) != 2 || evs[0].User != "alice" || evs[1].User != "bob" {
		t.Fatalf("clone events = %+v, %v", evs, err)
	}

	// FlagClones accepts a device-bound regression too.
	lenient := newHarness(t, passkey.Config{Clone: passkey.FlagClones})
	d := newDevice(false)
	lenient.register(t, "carol", d)
	if _, err := lenient.login(t, d, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := lenient.login(t, d, 3); err != nil {
		t.Fatalf("FlagClones rejected a regression: %v", err)
	}
}

func TestPRFOutputsNeverReachTheServer(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{PRF: &passkey.PRF{First: bytes.Repeat([]byte{7}, 32)}})
	d := newDevice(true)
	h.register(t, "alice", d)
	opts, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(opts, []byte(`"prf"`)) {
		t.Fatal("PRF salts were not sent to the browser")
	}
	pa, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil {
		t.Fatal(err)
	}
	d.a.Options.ClientExtensionResults = map[string]any{
		"prf": map[string]any{"results": map[string]any{"first": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
	}
	resp := virtualwebauthn.CreateAssertionResponse(rp, d.a, d.a.Credentials[0], *pa)
	_, err = h.pk.FinishLogin(t.Context(), []byte(resp))
	rejected(t, err, auth.ReasonFactorInvalid)
}

func TestUserHandleIsRandomAndNotTheUserID(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	opts, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind")
	if err != nil {
		t.Fatal(err)
	}
	po, err := virtualwebauthn.ParseAttestationOptions(string(opts))
	if err != nil {
		t.Fatal(err)
	}
	handle := []byte(po.UserID)
	if len(handle) != 64 || bytes.Contains(handle, []byte("alice")) {
		t.Fatalf("user handle = %x; want 64 random bytes", handle)
	}
	if !strings.Contains(string(opts), `"residentKey":"required"`) || !strings.Contains(string(opts), `"userVerification":"required"`) {
		t.Fatalf("registration doesn't require a discoverable, verified passkey: %s", opts)
	}
}

func TestFirstRegistrationOnlyOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	// Two browsers start a first registration before either finishes.
	a, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{Name: "alice"}, "bind-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = h.pk.FinishRegistration(t.Context(), "bind-1", newDevice(true).attest(t, rp, a)); err != nil {
		t.Fatal(err)
	}
	_, _, err = h.pk.FinishRegistration(t.Context(), "bind-2", newDevice(true).attest(t, rp, b))
	rejected(t, err, "")
	if _, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{}, "bind-3"); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("BeginFirstRegistration with a passkey: err = %v, want ErrFactorExists", err)
	}
}

func TestFactorChangesNeedAFreshHumanSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	proof, err := h.login(t, d, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	second := newDevice(true)
	opts, err := h.pk.BeginRegistration(t.Context(), p, passkey.User{Name: "alice", Label: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = h.pk.FinishRegistration(t.Context(), string(p.Session), second.attest(t, rp, opts)); err != nil {
		t.Fatalf("adding a second passkey: %v (%s)", err, auth.ReasonOf(err))
	}

	h.clock.Advance(passkey.FreshFor + time.Second)
	if _, err = h.pk.BeginRegistration(t.Context(), p, passkey.User{}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("stale session adding a passkey: err = %v, want ErrStepUpRequired", err)
	}
	list := aliceKeys(t, h)
	if err = h.pk.Remove(t.Context(), p, list[0].ID); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("stale session removing a passkey: err = %v, want ErrStepUpRequired", err)
	}
	a, err := h.svc.CreateAgent(t.Context(), auth.Principal{User: "alice", Session: p.Session}, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := h.svc.Delegate(t.Context(), p, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.pk.BeginRegistration(t.Context(), agent, passkey.User{}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("agent adding a passkey: err = %v, want ErrStepUpRequired", err)
	}
}

func TestStepUpWithAPasskey(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	bob := newDevice(true)
	h.register(t, "bob", bob)
	tok, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Hour)

	// Bob's passkey can't step up Alice's session.
	opts, err := h.pk.BeginStepUp(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := virtualwebauthn.ParseAssertionOptions(string(opts))
	if err != nil || len(pa.AllowCredentials) != 1 {
		t.Fatalf("step-up options allow %d credentials (%v), want Alice's 1", len(pa.AllowCredentials), err)
	}
	bob.a.Options.ClientExtensionResults = map[string]any{}
	forged := virtualwebauthn.CreateAssertionResponse(rp, bob.a, bob.a.Credentials[0], *pa)
	_, err = h.pk.FinishStepUp(t.Context(), p, []byte(forged))
	rejected(t, err, "")

	opts, err = h.pk.BeginStepUp(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.pk.FinishStepUp(t.Context(), p, d.assert(t, rp, opts, 0))
	if err != nil {
		t.Fatalf("FinishStepUp: %v (%s)", err, auth.ReasonOf(err))
	}
	_, stepped, err := h.svc.StepUp(t.Context(), tok.Reveal(), proof)
	if err != nil || !stepped.Fresh(h.clock.Now(), time.Minute) || !stepped.MultiFactor() {
		t.Fatalf("StepUp = %+v, %v", stepped, err)
	}
}

// The server wraps its store in cachestore. The cache passes the factor
// store through, so the service and the passkey package behind it step a
// session up, and the next lookup of the new token sees the step-up.
func TestStepUpThroughTheCache(t *testing.T) {
	t.Parallel()
	cache, ok := cachestore.New(memstore.New(), cachestore.WithTTL(time.Minute)).(factorStore)
	if !ok {
		t.Fatal("a cache over memstore isn't an auth.FactorStore")
	}
	h := newHarnessOn(t, cache, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	tok, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Cache the session's lookup before the step-up.
	if _, err = h.svc.Authenticate(t.Context(), tok.Reveal()); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Hour)
	opts, err := h.pk.BeginStepUp(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.pk.FinishStepUp(t.Context(), p, d.assert(t, rp, opts, 0))
	if err != nil {
		t.Fatalf("FinishStepUp: %v (%s)", err, auth.ReasonOf(err))
	}
	next, stepped, err := h.svc.StepUp(t.Context(), tok.Reveal(), proof)
	if err != nil || !stepped.Fresh(h.clock.Now(), time.Minute) || !stepped.MultiFactor() {
		t.Fatalf("StepUp = %+v, %v", stepped, err)
	}
	got, err := h.svc.Authenticate(t.Context(), next.Reveal())
	if err != nil || !got.Fresh(h.clock.Now(), time.Minute) {
		t.Fatalf("Authenticate after the step-up = %+v, %v", got, err)
	}
}

func TestStepUpIsBoundToItsSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	_, laptop, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, phone, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// A step-up begun on the laptop can't be finished for the phone's
	// session, and the failed attempt consumes the ceremony.
	opts, err := h.pk.BeginStepUp(t.Context(), laptop)
	if err != nil {
		t.Fatal(err)
	}
	resp := d.assert(t, rp, opts, 0)
	_, err = h.pk.FinishStepUp(t.Context(), phone, resp)
	rejected(t, err, auth.ReasonCeremonyInvalid)
	_, err = h.pk.FinishStepUp(t.Context(), laptop, resp)
	rejected(t, err, auth.ReasonCeremonyInvalid)

	// FinishLogin doesn't finish step-ups, so the binding can't be skipped.
	opts, err = h.pk.BeginStepUp(t.Context(), laptop)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.pk.FinishLogin(t.Context(), d.assert(t, rp, opts, 0))
	rejected(t, err, auth.ReasonCeremonyInvalid)

	// And FinishStepUp doesn't finish sign-ins.
	opts, err = h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.pk.FinishStepUp(t.Context(), laptop, d.assert(t, rp, opts, 0))
	rejected(t, err, auth.ReasonCeremonyInvalid)
}

func TestUnknownPasskeysLookLikeAnyOtherFailure(t *testing.T) {
	t.Parallel()
	elsewhere := newHarness(t, passkey.Config{})
	stranger := newDevice(true)
	elsewhere.register(t, "mallory", stranger)
	h := newHarness(t, passkey.Config{})
	_, unknownErr := h.login(t, stranger, 0)
	rejected(t, unknownErr, auth.ReasonFactorUnknown)

	d := newDevice(true)
	h.register(t, "alice", d)
	opts, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resp := d.assert(t, rp, opts, 0)
	if _, err := h.pk.FinishLogin(t.Context(), resp); err != nil {
		t.Fatal(err)
	}
	_, replayErr := h.pk.FinishLogin(t.Context(), resp)
	_, garbageErr := h.pk.FinishLogin(t.Context(), []byte(`{"id":"x"}`))
	for _, err := range []error{replayErr, garbageErr} {
		if err == nil || err.Error() != unknownErr.Error() {
			t.Fatalf("failure messages differ: %v vs %v", err, unknownErr)
		}
	}
}

func TestBeginLoginDoesNotDependOnAccount(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	empty, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.register(t, "alice", newDevice(true))
	populated, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if shape(t, empty) != shape(t, populated) {
		t.Fatalf("sign-in options changed when an account was added:\n%s\n%s", empty, populated)
	}
	if bytes.Contains(populated, []byte("allowCredentials")) {
		t.Fatal("discoverable sign-in lists credentials")
	}
}

// shape returns the options with the challenge removed.
func shape(t *testing.T, options []byte) string {
	t.Helper()
	var v map[string]map[string]any
	if err := json.Unmarshal(options, &v); err != nil {
		t.Fatal(err)
	}
	delete(v["publicKey"], "challenge")
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRemoveKeepsTheLastPasskey(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	d := newDevice(true)
	h.register(t, "alice", d)
	proof, err := h.login(t, d, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	list := aliceKeys(t, h)
	if err = h.pk.Remove(t.Context(), p, list[0].ID); !errors.Is(err, passkey.ErrLastFactor) {
		t.Fatalf("removing the last passkey: err = %v, want ErrLastFactor", err)
	}
	// With recovery codes, the last passkey can go.
	other := newHarness(t, passkey.Config{})
	od := newDevice(true)
	other.register(t, "alice", od)
	oproof, err := other.login(t, od, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, op, err := other.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{oproof}})
	if err != nil {
		t.Fatal(err)
	}
	if err = other.store.ReplaceRecoveryCodes(t.Context(), "alice", [][32]byte{{1}},
		auth.Event{Kind: auth.EventRecoveryCodesCreated, At: other.clock.Now(), User: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err = other.pk.Remove(t.Context(), op, aliceKeys(t, other)[0].ID); err != nil {
		t.Fatalf("removing the last passkey with recovery codes left: %v", err)
	}

	opts, err := h.pk.BeginRegistration(t.Context(), p, passkey.User{Label: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.pk.FinishRegistration(t.Context(), string(p.Session), newDevice(true).attest(t, rp, opts)); err != nil {
		t.Fatal(err)
	}
	if err := h.pk.Remove(t.Context(), p, list[0].ID); err != nil {
		t.Fatalf("removing one of two passkeys: %v", err)
	}
	if list = aliceKeys(t, h); len(list) != 1 || list[0].Label != "phone" {
		t.Fatalf("after removal: %+v", list)
	}
}

type countingLimiter struct {
	mu    sync.Mutex
	calls []string
	wait  time.Duration
}

func (l *countingLimiter) Allow(_ context.Context, a auth.Attempt) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, a.Action)
	return l.wait, nil
}

func (*countingLimiter) Report(context.Context, auth.Attempt, bool) {}

func TestLimiterRunsBeforeAnyWork(t *testing.T) {
	t.Parallel()
	l := &countingLimiter{wait: time.Second}
	h := newHarness(t, passkey.Config{}, auth.WithLimiter(l))
	if _, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{}); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("throttled BeginLogin: err = %v", err)
	}
	if _, err := h.pk.FinishLogin(t.Context(), []byte(`{}`)); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("throttled FinishLogin: err = %v", err)
	}
	if _, err := h.pk.BeginFirstRegistration(t.Context(), "alice", passkey.User{}, "bind"); !errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("throttled BeginFirstRegistration: err = %v", err)
	}
	if n, err := h.svc.Prune(t.Context()); err != nil || n != 0 {
		t.Fatal(err)
	}
	// Nothing was stored: no ceremony exists to consume.
	if _, err := h.store.ConsumeCeremony(t.Context(), [32]byte{}, h.clock.Now(), "passkey.login"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatal("a throttled begin stored a ceremony")
	}
	want := []string{passkey.ActionBeginLogin, passkey.ActionFinishLogin, passkey.ActionBeginFirstRegistration}
	if strings.Join(l.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("limiter calls = %v, want %v", l.calls, want)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	// Each error names the field and how to fix it.
	for name, tc := range map[string]struct {
		cfg  passkey.Config
		want []string
	}{
		"no RPID":         {passkey.Config{Origins: []string{rp.Origin}}, []string{"RPID", "host name"}},
		"no origins":      {passkey.Config{RPID: rp.ID}, []string{"Origins", "https://"}},
		"negative TTL":    {passkey.Config{RPID: rp.ID, Origins: []string{rp.Origin}, CeremonyTTL: -time.Second}, []string{"CeremonyTTL"}},
		"RPID with port":  {passkey.Config{RPID: "localhost:8080", Origins: []string{"http://localhost:8080"}}, []string{"RPID", "without", "port", "Origins"}},
		"RPID as an URL":  {passkey.Config{RPID: "https://app.example.com", Origins: []string{"https://app.example.com"}}, []string{"RPID", "without", "scheme"}},
		"RPID with path":  {passkey.Config{RPID: "app.example.com/x", Origins: []string{"https://app.example.com"}}, []string{"RPID", "without", "path"}},
		"RPID with space": {passkey.Config{RPID: "app example", Origins: []string{"https://app.example.com"}}, []string{"RPID"}},
	} {
		_, err := passkey.New(svc, memstore.New(), tc.cfg)
		if !errors.Is(err, passkey.ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: err = %q, want it to mention %q", name, err, w)
			}
		}
	}
}

// aliceKeys lists the passkeys of the user most tests register.
func aliceKeys(t *testing.T, h *harness) []passkey.Credential {
	t.Helper()
	list, err := h.pk.List(t.Context(), "alice")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return list
}

// FuzzFinishLogin feeds arbitrary responses to FinishLogin, after a real
// ceremony has begun. It must never panic and never return a proof.
func FuzzFinishLogin(f *testing.F) {
	h := newHarness(f, passkey.Config{})
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"id":"AA","rawId":"AA","type":"public-key","response":{}}`))
	f.Fuzz(func(t *testing.T, response []byte) {
		if _, err := h.pk.BeginLogin(t.Context(), passkey.LoginOptions{}); err != nil {
			t.Fatal(err)
		}
		proof, err := h.pk.FinishLogin(t.Context(), response)
		if err == nil || proof.User != "" {
			t.Fatalf("FinishLogin accepted %q as %+v", response, proof)
		}
	})
}

// FuzzFinishRegistration does the same for FinishRegistration.
func FuzzFinishRegistration(f *testing.F) {
	h := newHarness(f, passkey.Config{})
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"id":"AA","rawId":"AA","type":"public-key","response":{"attestationObject":"","clientDataJSON":""}}`))
	f.Fuzz(func(t *testing.T, response []byte) {
		if _, err := h.pk.BeginFirstRegistration(t.Context(), "fuzz", passkey.User{}, "bind"); err != nil {
			t.Fatal(err)
		}
		if c, _, err := h.pk.FinishRegistration(t.Context(), "bind", response); err == nil {
			t.Fatalf("FinishRegistration accepted %q as %+v", response, c)
		}
	})
}

func TestFirstRegistrationNeedsNoOtherFactor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	ctx := t.Context()
	if err := h.store.ReplaceRecoveryCodes(ctx, "codes", [][32]byte{{1}}, auth.Event{Kind: auth.EventRecoveryCodesCreated, At: h.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.PutTOTP(ctx, auth.TOTPRecord{User: "totp", Sealed: []byte("sealed"), CreatedAt: h.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.UserID{"codes", "totp"} {
		if _, err := h.pk.BeginFirstRegistration(ctx, u, passkey.User{Name: string(u)}, "bind"); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("BeginFirstRegistration for %s, who has another factor: err = %v, want ErrFactorExists", u, err)
		}
	}
	// The factor can appear between begin and finish: the store refuses
	// the passkey then.
	opts, err := h.pk.BeginFirstRegistration(ctx, "late", passkey.User{Name: "late"}, "bind-late")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.PutTOTP(ctx, auth.TOTPRecord{User: "late", Sealed: []byte("sealed"), CreatedAt: h.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.pk.FinishRegistration(ctx, "bind-late", newDevice(true).attest(t, rp, opts)); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("FinishRegistration after a TOTP factor appeared: err = %v, want ErrFactorRejected", err)
	}
	if creds, err := h.store.ListCredentials(ctx, "late"); err != nil || len(creds) != 0 {
		t.Fatalf("credentials of late = %v, %v; want none", creds, err)
	}
}

func TestRecoveryCodeCanAddButNotRemoveAPasskey(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	h.register(t, "alice", newDevice(true))
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: h.clock.Now()}
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.pk.BeginRegistration(t.Context(), p, passkey.User{Name: "alice", Label: "new phone"}); err != nil {
		t.Fatalf("adding a passkey from a recovery code: %v", err)
	}
	list := aliceKeys(t, h)
	if err := h.pk.Remove(t.Context(), p, list[0].ID); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("removing a passkey from a recovery code: err = %v, want ErrStrongerFactorRequired", err)
	}
}

func TestStepUpWithAnotherAccountsPasskeyIsLoggedNotShown(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	h.register(t, "alice", newDevice(true))
	bobs := newDevice(true)
	h.register(t, "bob", bobs)
	_, alice, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opts, err := h.pk.BeginStepUp(t.Context(), alice)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.pk.FinishStepUp(t.Context(), alice, bobs.assert(t, rp, opts, 0))
	if p := auth.Describe(err); auth.ReasonOf(err) != auth.ReasonWrongAccount || p.Code != auth.CodeFactorRejected {
		t.Fatalf("step-up with bob's passkey: reason %q, problem %+v; want wrong_account in the log only", auth.ReasonOf(err), p)
	}
}

func TestRenameAndRegistrationState(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	ctx := t.Context()
	d := newDevice(true)
	opts, err := h.pk.BeginFirstRegistration(ctx, "alice", passkey.User{Name: "alice", Label: "phone", State: []byte(`{"display":"Alice"}`)}, "form-1")
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := h.pk.FinishRegistration(ctx, "form-1", d.attest(t, rp, opts))
	if err != nil || string(cred.State) != `{"display":"Alice"}` {
		t.Fatalf("FinishRegistration: state %q, %v", cred.State, err)
	}
	if _, err = h.pk.BeginFirstRegistration(ctx, "bob", passkey.User{Name: "bob", State: make([]byte, 5000)}, "form-2"); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("oversized state: err = %v", err)
	}
	_, p, err := h.svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.pk.Rename(ctx, p, cred.ID, "Work phone"); err != nil {
		t.Fatal(err)
	}
	if list := aliceKeys(t, h); list[0].Label != "Work phone" {
		t.Fatalf("label after rename = %q", list[0].Label)
	}
	_, bob, err := h.svc.StartSession(ctx, "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.pk.Rename(ctx, bob, cred.ID, "mine now"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("renaming another user's passkey: err = %v, want ErrNotFound", err)
	}
	if err = h.pk.Rename(ctx, p, cred.ID, ""); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("an empty label: err = %v", err)
	}
}

// Providers such as iCloud Keychain send PRF outputs at registration even
// though registration asks only whether PRF is available, and clients that
// serialize them with JSON.stringify send {} for each output. The sign-up
// still succeeds, and the outputs are dropped unread.
func TestRegistrationIgnoresPRFOutputs(t *testing.T) {
	t.Parallel()
	for name, prf := range map[string]map[string]any{
		"base64":  {"enabled": true, "results": map[string]any{"first": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
		"objects": {"enabled": true, "results": map[string]any{"first": map[string]any{}, "second": map[string]any{}}},
		"empty":   {"enabled": true, "results": map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, passkey.Config{})
			d := newDevice(true)
			d.a.Options.ClientExtensionResults = map[string]any{"credProps": map[string]any{"rk": true}, "prf": prf, "hmacGetSecret": map[string]any{"output1": "AA"}}
			c := h.register(t, "alice", d)
			if !c.PRF {
				t.Fatalf("registered credential = %+v, want PRF enabled", c)
			}
		})
	}
}

func TestUnreadableRegistrationResponse(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	_, _, err := h.pk.FinishRegistration(t.Context(), "bind", []byte(`{"id":"x","type":"public-key","response":{}}`))
	rejected(t, err, passkey.ReasonResponseUnreadable)
}
