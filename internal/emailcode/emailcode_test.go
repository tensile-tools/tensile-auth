package emailcode_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/emailcode"
	"tensile.tools/auth/memstore"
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

type env struct {
	rt    auth.Runtime
	store *memstore.Store
	clock *clock
}

func newEnv(tb testing.TB) *env {
	tb.Helper()
	e := &env{store: memstore.New(), clock: &clock{now: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}}
	svc, err := auth.New(e.store, auth.WithClock(e.clock.Now))
	if err != nil {
		tb.Fatal(err)
	}
	e.rt = svc.Runtime()
	return e
}

func (e *env) issue(tb testing.TB, s emailcode.Spec) string {
	tb.Helper()
	out, err := emailcode.Issue(tb.Context(), e.rt, e.store, s)
	if err != nil {
		tb.Fatalf("Issue: %v", err)
	}
	return out.Token
}

// low are fast parameters for tests.
var low = emailcode.Params{Memory: 64, Time: 1}

var reset = emailcode.Spec{Kind: "password.reset", User: "alice", Binding: "b", Data: []byte(`{"v":1}`), TTL: 10 * time.Minute}

func TestCodesWorkOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	raw := e.issue(t, reset)
	if !strings.HasPrefix(raw, "tse_") {
		t.Fatalf("code %q, want the prefix tse_", raw)
	}
	// Peek spends nothing.
	for range 2 {
		c, err := emailcode.Peek(ctx, e.rt, e.store, raw, reset.Kind)
		if err != nil || c.User != "alice" || c.Binding != "b" || !bytes.Equal(c.Data, reset.Data) {
			t.Fatalf("Peek = %+v, %v", c, err)
		}
	}
	const n = 8
	var (
		wg   sync.WaitGroup
		wins atomic.Int32
	)
	for range n {
		wg.Go(func() {
			switch _, err := emailcode.Redeem(ctx, e.rt, e.store, raw, reset.Kind); {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, emailcode.ErrInvalid):
				t.Errorf("Redeem: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent redeems succeeded, want 1", wins.Load())
	}
	if _, err := emailcode.Peek(ctx, e.rt, e.store, raw, reset.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("Peek after redeeming: err = %v, want ErrInvalid", err)
	}
}

func TestCodesLiveWithinTheirCeiling(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	proof := reset
	proof.Proves = true
	confirm := emailcode.Spec{Kind: "password.verify", User: "alice", TTL: 24 * time.Hour}
	bad := map[*emailcode.Spec][]time.Duration{
		&proof:   {0, -time.Second, emailcode.MaxProofTTL + time.Nanosecond, time.Hour},
		&confirm: {0, -time.Second, emailcode.MaxTTL + time.Nanosecond},
	}
	for s, ttls := range bad {
		for _, ttl := range ttls {
			c := *s
			c.TTL = ttl
			if _, err := emailcode.Issue(ctx, e.rt, e.store, c); !errors.Is(err, auth.ErrInvalidInput) {
				t.Fatalf("Issue %s with TTL %v: err = %v, want ErrInvalidInput", c.Kind, ttl, err)
			}
		}
	}
	confirm.TTL = emailcode.MaxTTL
	for _, s := range []emailcode.Spec{proof, confirm} {
		out, err := emailcode.Issue(ctx, e.rt, e.store, s)
		if err != nil || !out.ExpiresAt.Equal(e.clock.Now().Add(s.TTL)) {
			t.Fatalf("Issue %s = %v, %v", s.Kind, out.ExpiresAt, err)
		}
		at := e.clock.Now()
		e.clock.Advance(s.TTL)
		if _, err := emailcode.Redeem(ctx, e.rt, e.store, out.Token, s.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Redeem %s at expiry: err = %v, want ErrInvalid", s.Kind, err)
		}
		e.clock.Advance(at.Sub(e.clock.Now()))
	}
}

func TestCodesAreBoundToTheirKind(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	raw := e.issue(t, reset)
	for _, kinds := range [][]string{{"password.verify"}, {}, {""}} {
		if _, err := emailcode.Peek(ctx, e.rt, e.store, raw, kinds...); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Peek as %q: err = %v, want ErrInvalid", kinds, err)
		}
		if _, err := emailcode.Redeem(ctx, e.rt, e.store, raw, kinds...); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Redeem as %q: err = %v, want ErrInvalid", kinds, err)
		}
	}
	// A wrong kind never spends the code.
	if _, err := emailcode.Redeem(ctx, e.rt, e.store, raw, "password.verify", reset.Kind); err != nil {
		t.Fatalf("Redeem as one of its kinds: %v", err)
	}
	// Malformed and mistyped codes fail before any read.
	other := e.issue(t, reset)
	typo := other[:len(other)-1] + string(other[len(other)-1]^1)
	for _, bad := range []string{"", "tse_", typo, strings.Replace(other, "tse_", "tss_", 1), other + "x"} {
		if _, err := emailcode.Redeem(ctx, e.rt, e.store, bad, reset.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Redeem(%q): err = %v, want ErrInvalid", bad, err)
		}
	}
	if _, err := emailcode.Issue(ctx, e.rt, e.store, emailcode.Spec{TTL: time.Minute}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("Issue without a kind: err = %v, want ErrInvalidInput", err)
	}
}

func TestCodesAreStoredHashed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	raw := e.issue(t, reset)
	c, err := e.store.CeremonyByID(ctx, sha256.Sum256([]byte(raw)), e.clock.Now())
	if err != nil {
		t.Fatalf("the ceremony isn't keyed by the code's SHA-256: %v", err)
	}
	body := raw[len("tse_"):]
	for _, field := range []string{c.Kind, string(c.User), c.Binding, string(c.Data)} {
		if strings.Contains(field, body) {
			t.Fatalf("the stored ceremony holds the code: %+v", c)
		}
	}
}

func FuzzRedeem(f *testing.F) {
	e := newEnv(f)
	valid := e.issue(f, reset)
	f.Add(valid)
	f.Add("")
	f.Add("tse_")
	f.Add(strings.ToUpper(valid))
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := emailcode.Peek(t.Context(), e.rt, e.store, raw, reset.Kind)
		if err == nil {
			if raw != valid || c.User != "alice" {
				t.Fatalf("Peek(%q) found %+v", raw, c)
			}
			return
		}
		if !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Peek(%q): err = %v, want ErrInvalid", raw, err)
		}
		if _, err := emailcode.Redeem(t.Context(), e.rt, e.store, raw, reset.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("Redeem(%q) of a code Peek refused: err = %v", raw, err)
		}
	})
}

// typedSpec is a reset code with a typed code for the device "dev".
var typedSpec = emailcode.Spec{Kind: "password.verify", User: "alice", Data: []byte(`{"v":1}`), TTL: time.Hour, Device: "dev", Params: low}

func (e *env) issueTyped(tb testing.TB, s emailcode.Spec) emailcode.Issued {
	tb.Helper()
	out, err := emailcode.Issue(tb.Context(), e.rt, e.store, s)
	if err != nil {
		tb.Fatalf("Issue: %v", err)
	}
	return out
}

func TestTypedCodesWorkOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	out := e.issueTyped(t, typedSpec)
	if len(out.Code) != 9 || out.Code[4] != '-' {
		t.Fatalf("typed code %q, want ABCD-EFGH", out.Code)
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); err != nil {
		t.Fatalf("RedeemTyped: %v", err)
	}
	// The typed code spent the link, and works once.
	if _, err := emailcode.Redeem(ctx, e.rt, e.store, out.Token, typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("Redeem after the typed code: err = %v, want ErrInvalid", err)
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("RedeemTyped twice: err = %v, want ErrInvalid", err)
	}
	// The link spends the typed code.
	out = e.issueTyped(t, typedSpec)
	if _, err := emailcode.Redeem(ctx, e.rt, e.store, out.Token, typedSpec.Kind); err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("RedeemTyped after the link: err = %v, want ErrInvalid", err)
	}
	// Concurrent guesses of the right code: one wins.
	out = e.issueTyped(t, typedSpec)
	var (
		wg   sync.WaitGroup
		wins atomic.Int32
	)
	for range 8 {
		wg.Go(func() {
			if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent typed redeems succeeded, want 1", wins.Load())
	}
	// Expiry ends the typed code.
	out = e.issueTyped(t, typedSpec)
	e.clock.Advance(typedSpec.TTL)
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("RedeemTyped at expiry: err = %v, want ErrInvalid", err)
	}
}

// wrong returns a well-formed typed code other than code.
func wrong(code string) string {
	if strings.HasPrefix(code, "0") {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

func TestTypedCodesDieAfterFiveWrongTries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	out := e.issueTyped(t, typedSpec)
	for i := range emailcode.MaxTries - 1 {
		if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, wrong(out.Code), "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("wrong guess %d: err = %v, want ErrInvalid", i+1, err)
		}
	}
	// A guess of another kind counts nothing.
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", "password.reset"); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("a guess of another kind: err = %v, want ErrInvalid", err)
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, wrong(out.Code), "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("wrong guess 5: err = %v, want ErrInvalid", err)
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("the right code after 5 wrong guesses: err = %v, want ErrInvalid", err)
	}
	// The link keeps working.
	if _, err := emailcode.Redeem(ctx, e.rt, e.store, out.Token, typedSpec.Kind); err != nil {
		t.Fatalf("the link after the typed code died: %v", err)
	}
	// Four wrong guesses leave the right code working.
	out = e.issueTyped(t, typedSpec)
	for range emailcode.MaxTries - 1 {
		if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, wrong(out.Code), "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatal(err)
		}
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); err != nil {
		t.Fatalf("the right code after 4 wrong guesses: %v", err)
	}
}

func TestTypedCodesAreBoundToTheirDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	out := e.issueTyped(t, typedSpec)
	for _, device := range []string{"", "other", "dev "} {
		if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, device, typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
			t.Fatalf("RedeemTyped on device %q: err = %v, want ErrInvalid", device, err)
		}
	}
	// A later code for the device replaces the typed code; both links work.
	if next := e.issueTyped(t, typedSpec); next.Code == out.Code {
		t.Skip("two random typed codes matched")
	}
	if _, err := emailcode.RedeemTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("a replaced typed code: err = %v, want ErrInvalid", err)
	}
	if _, err := emailcode.Redeem(ctx, e.rt, e.store, out.Token, typedSpec.Kind); err != nil {
		t.Fatalf("the earlier link: %v", err)
	}
	// Without a device, there is no typed code.
	s := typedSpec
	s.Device = ""
	if none := e.issueTyped(t, s); none.Code != "" {
		t.Fatalf("a code without a device has the typed code %q", none.Code)
	}
}

func TestTypedCodesAreStoredWithASaltedHash(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	s := typedSpec
	s.Params = emailcode.Params{}
	out := e.issueTyped(t, s)
	plain, _ := emailcode.ParseTyped(out.Code)
	c, err := e.store.CeremonyByID(ctx, sha256.Sum256([]byte("emailcode typed\x00dev")), e.clock.Now())
	if err != nil {
		t.Fatalf("no typed ceremony for the device: %v", err)
	}
	var stored struct {
		Salt   []byte           `json:"s"`
		Hash   []byte           `json:"h"`
		Params emailcode.Params `json:"p"`
	}
	if jerr := json.Unmarshal(c.Data, &stored); jerr != nil {
		t.Fatal(jerr)
	}
	if len(stored.Salt) != 16 || stored.Params != emailcode.DefaultParams {
		t.Fatalf("salt of %d bytes and params %+v, want 16 bytes and %+v", len(stored.Salt), stored.Params, emailcode.DefaultParams)
	}
	want := argon2.IDKey([]byte(plain), stored.Salt, emailcode.DefaultParams.Time, emailcode.DefaultParams.Memory, 1, 32)
	if !bytes.Equal(stored.Hash, want) {
		t.Fatal("the stored hash isn't Argon2id of the code with its salt")
	}
	for _, field := range []string{c.Kind, string(c.User), c.Binding, string(c.Data)} {
		if strings.Contains(field, plain) {
			t.Fatalf("the typed ceremony holds the code: %+v", c)
		}
	}
	// Two codes never share a salt.
	e.issueTyped(t, s)
	c2, err := e.store.CeremonyByID(ctx, sha256.Sum256([]byte("emailcode typed\x00dev")), e.clock.Now())
	if err != nil || bytes.Equal(c2.Data, c.Data) {
		t.Fatalf("a second typed code reused the stored form: %v", err)
	}
}

func TestTypedCodesParseLeniently(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"ABCD-EFGH": "ABCDEFGH", "abcd efgh": "ABCDEFGH", " abcdefgh ": "ABCDEFGH",
		"oil0-1234": "01101234", "OILO1234": "01101234", "a-b-c-d-e-f-g-h": "ABCDEFGH",
	} {
		got, ok := emailcode.ParseTyped(in)
		if !ok || got != want {
			t.Fatalf("ParseTyped(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "ABCDEFG", "ABCDEFGHJ", "ABCDEFGU", "ABCD_EFGH", "ÀBCDEFGH", "tse_abcdefgh"} {
		if got, ok := emailcode.ParseTyped(in); ok {
			t.Fatalf("ParseTyped(%q) = %q, want a refusal", in, got)
		}
	}
}

func FuzzParseTyped(f *testing.F) {
	for _, s := range []string{"ABCD-EFGH", "oil0 1234", "", "ABCDEFGU", "a-b-c-d-e-f-g-h", "ÀBCDEFGH"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		plain, ok := emailcode.ParseTyped(raw)
		if !ok {
			if plain != "" {
				t.Fatalf("ParseTyped(%q) refused but returned %q", raw, plain)
			}
			return
		}
		if len(plain) != emailcode.TypedLen {
			t.Fatalf("ParseTyped(%q) = %q, want %d characters", raw, plain, emailcode.TypedLen)
		}
		for _, r := range plain {
			if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", r) {
				t.Fatalf("ParseTyped(%q) = %q, outside Crockford base32", raw, plain)
			}
		}
		for _, again := range []string{plain, emailcode.FormatTyped(plain), strings.ToLower(emailcode.FormatTyped(plain))} {
			if p2, ok := emailcode.ParseTyped(again); !ok || p2 != plain {
				t.Fatalf("ParseTyped(%q) = %q, %v; want %q", again, p2, ok, plain)
			}
		}
	})
}

func TestPeekedCodesSpendOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	out := e.issueTyped(t, typedSpec)
	byLink, err := emailcode.Peek(ctx, e.rt, e.store, out.Token, typedSpec.Kind)
	if err != nil {
		t.Fatal(err)
	}
	byCode, err := emailcode.PeekTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind)
	if err != nil || byCode.User != "alice" {
		t.Fatalf("PeekTyped = %+v, %v", byCode, err)
	}
	// Peeking twice with the right code counts no try and spends nothing.
	if _, err = emailcode.PeekTyped(ctx, e.rt, e.store, out.Code, "dev", typedSpec.Kind); err != nil {
		t.Fatal(err)
	}
	if _, err = emailcode.Spend(ctx, e.rt, e.store, byCode, "password.reset"); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("Spend as another kind: err = %v, want ErrInvalid", err)
	}
	if _, err = emailcode.Spend(ctx, e.rt, e.store, byCode, typedSpec.Kind); err != nil {
		t.Fatalf("Spend: %v", err)
	}
	if _, err = emailcode.Spend(ctx, e.rt, e.store, byLink, typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("Spend of the same code by its link: err = %v, want ErrInvalid", err)
	}
	if _, err = emailcode.Spend(ctx, e.rt, e.store, emailcode.Code{}, typedSpec.Kind); !errors.Is(err, emailcode.ErrInvalid) {
		t.Fatalf("Spend of a zero code: err = %v, want ErrInvalid", err)
	}
}
