package recovery_test

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/recovery"
)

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

type harness struct {
	clock *clock
	store *memstore.Store
	svc   *auth.Service
	codes *recovery.Codes
}

func newHarness(tb testing.TB) *harness {
	tb.Helper()
	h := &harness{clock: &clock{now: time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)}, store: memstore.New()}
	svc, err := auth.New(h.store, auth.WithClock(h.clock.Now))
	if err != nil {
		tb.Fatal(err)
	}
	codes, err := recovery.New(svc, h.store)
	if err != nil {
		tb.Fatal(err)
	}
	h.svc, h.codes = svc, codes
	return h
}

// alice starts a fresh session for the user every test uses.
func (h *harness) alice(t *testing.T) auth.Principal {
	t.Helper()
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var codeFormat = regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{4}-){5}[0-9A-HJKMNP-TV-Z]{4}$`)

func TestGenerateAndRedeem(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	codes, err := h.codes.Generate(t.Context(), h.alice(t))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if !codeFormat.MatchString(c) || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
	}
	if len(codes) != recovery.Count {
		t.Fatalf("Generate returned %d codes, want %d", len(codes), recovery.Count)
	}
	// Typing it in lower case, with spaces, and O for 0 still works.
	typed := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(codes[3], "-", " "), "0", "o"))
	proof, left, err := h.codes.Redeem(t.Context(), typed)
	if err != nil || proof.User != "alice" || proof.Method != auth.MethodRecovery || left != recovery.Count-1 {
		t.Fatalf("Redeem = %+v, %d, %v", proof, left, err)
	}
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	if p.MultiFactor() {
		t.Fatal("a recovery-code session counts as multi-factor")
	}
}

func TestRecoveryCodeIsConsumedOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	codes, err := h.codes.Generate(t.Context(), h.alice(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = h.codes.Redeem(t.Context(), codes[0]); err != nil {
		t.Fatal(err)
	}
	_, _, err = h.codes.Redeem(t.Context(), codes[0])
	if !errors.Is(err, auth.ErrFactorRejected) || auth.ReasonOf(err) != auth.ReasonFactorUnknown {
		t.Fatalf("reused code: err = %v (%s)", err, auth.ReasonOf(err))
	}
}

func TestNewRecoverySetReplacesOld(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := h.alice(t)
	old, err := h.codes.Generate(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := h.codes.Generate(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = h.codes.Redeem(t.Context(), old[0]); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("code from the replaced set: err = %v", err)
	}
	if _, _, err = h.codes.Redeem(t.Context(), fresh[0]); err != nil {
		t.Fatalf("code from the new set: %v", err)
	}
	if n, err := h.codes.Remaining(t.Context(), "alice"); err != nil || n != recovery.Count-1 {
		t.Fatalf("Remaining = %d, %v", n, err)
	}
}

func TestRecoveryCodesAreStoredHashed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	codes, err := h.codes.Generate(t.Context(), h.alice(t))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	dump := []byte(fmt.Sprintf("%+v %+v", h.store, evs))
	for _, c := range codes {
		if bytes.Contains(dump, []byte(strings.ReplaceAll(c, "-", ""))) || bytes.Contains(dump, []byte(c)) {
			t.Fatalf("code %s is stored in plain text", c)
		}
	}
}

func TestGenerateNeedsAFreshHumanSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := h.alice(t)
	h.clock.Advance(recovery.FreshFor + time.Second)
	if _, err := h.codes.Generate(t.Context(), p); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("stale session: err = %v, want ErrStepUpRequired", err)
	}
}

func TestMalformedCodesAreRejectedLikeUnknownOnes(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	_, _, unknown := h.codes.Redeem(t.Context(), strings.Repeat("A", 24))
	for _, code := range []string{"", "short", strings.Repeat("A", 25), strings.Repeat("U", 24), "ÄAAA-AAAA-AAAA-AAAA-AAAA-AAAA"} {
		_, _, err := h.codes.Redeem(t.Context(), code)
		if !errors.Is(err, auth.ErrFactorRejected) || err.Error() != unknown.Error() {
			t.Fatalf("Redeem(%q) = %v; want the same rejection as an unknown code", code, err)
		}
	}
}

func FuzzRedeem(f *testing.F) {
	h := newHarness(f)
	f.Add("7Q2M-9XKD-4HPR-T0VB-3JWN-8YCE")
	f.Add("")
	f.Add("oooo iiii llll 0000 1111 2222")
	f.Fuzz(func(t *testing.T, code string) {
		proof, _, err := h.codes.Redeem(t.Context(), code)
		if err == nil || proof.User != "" {
			t.Fatalf("Redeem accepted %q with no codes issued", code)
		}
	})
}

func TestFailedRedeemIsAudited(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := auth.WithClient(t.Context(), "203.0.113.9")
	if _, _, err := h.codes.Redeem(ctx, strings.Repeat("A", 24)); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatal(err)
	}
	evs, err := h.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventFactorRejected}, Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].Action != recovery.ActionRedeem || evs[0].Client != "203.0.113.9" ||
		evs[0].Reason != auth.ReasonFactorUnknown || evs[0].User != "" {
		t.Fatalf("factor_rejected events = %+v, %v", evs, err)
	}
}

func TestConfirmChecksWithoutSpending(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := t.Context()
	who := h.alice(t)
	codes, err := h.codes.Generate(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if setup, serr := h.svc.Setup(ctx, "alice"); serr != nil || setup.RecoveryConfirmed || setup.RecoveryCodes != recovery.Count {
		t.Fatalf("Setup before confirming = %+v, %v", setup, serr)
	}
	// Another account's code, and a wrong code, confirm nothing.
	_, bob, err := h.svc.StartSession(ctx, "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.codes.Confirm(ctx, bob, codes[0]); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("Confirm with another account's code: err = %v, want ErrFactorRejected", err)
	}
	if err = h.codes.Confirm(ctx, who, "0000-0000-0000-0000-0000-0000"); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("Confirm with a wrong code: err = %v, want ErrFactorRejected", err)
	}
	if err = h.codes.Confirm(ctx, who, strings.ToLower(codes[3])); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	setup, err := h.svc.Setup(ctx, "alice")
	if err != nil || !setup.RecoveryConfirmed || setup.RecoveryCodes != recovery.Count {
		t.Fatalf("Setup after confirming = %+v, %v; want confirmed and no code spent", setup, err)
	}
	// A new set voids the confirmation.
	if _, err = h.codes.Generate(ctx, who); err != nil {
		t.Fatal(err)
	}
	if setup, err = h.svc.Setup(ctx, "alice"); err != nil || setup.RecoveryConfirmed {
		t.Fatalf("Setup after a new set = %+v, %v; want unconfirmed", setup, err)
	}
}
