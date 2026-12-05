package token_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"regexp"
	"slices"
	"testing"

	"tensile.tools/auth/internal/token"
)

var scannerPattern = regexp.MustCompile(`^ts[a-z]_[0-9A-Za-z]{49}$`)

var allKinds = []token.Kind{
	token.KindHumanSession, token.KindAgentSession, token.KindClaimCode, token.KindPAT, token.KindOAuthAccess,
	token.KindOAuthRefresh, token.KindOAuthCode, token.KindDeviceCode, token.KindPendingSignIn,
	token.KindEmailCode, token.KindKnownDevice, token.KindAppKey,
}

func TestGenerateParseRoundTrip(t *testing.T) {
	t.Parallel()
	for _, kind := range allKinds {
		s, err := token.Generate(rand.Reader, "ts", kind)
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if len(s) != token.Len("ts") {
			t.Fatalf("len = %d, want %d", len(s), token.Len("ts"))
		}
		got, err := token.Parse(s, "ts")
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		if got != kind {
			t.Fatalf("kind = %c, want %c", got, kind)
		}
	}
}

func TestGeneratedTokensMatchScannerPatternAndAreUnique(t *testing.T) {
	t.Parallel()
	n := 200_000
	if testing.Short() {
		n = 10_000
	}
	seen := make(map[string]struct{}, n)
	for range n {
		s, err := token.Generate(rand.Reader, "ts", token.KindHumanSession)
		if err != nil {
			t.Fatal(err)
		}
		if !scannerPattern.MatchString(s) {
			t.Fatalf("token %q does not match scanner pattern", s)
		}
		if _, dup := seen[s]; dup {
			t.Fatalf("duplicate token %q", s)
		}
		seen[s] = struct{}{}
	}
}

func TestEveryAlphabetCharacterIsReachable(t *testing.T) {
	t.Parallel()
	counts := map[byte]int{}
	for range 2_000 {
		s, err := token.Generate(rand.Reader, "ts", token.KindHumanSession)
		if err != nil {
			t.Fatal(err)
		}
		for i := 4; i < 4+43; i++ {
			counts[s[i]]++
		}
	}
	if len(counts) != 62 {
		t.Fatalf("saw %d distinct characters, want 62", len(counts))
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	valid, err := token.Generate(rand.Reader, "ts", token.KindAgentSession)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":           "",
		"wrong brand":     "xx" + valid[2:],
		"unknown kind":    "tsz" + valid[3:],
		"missing _":       "tsa-" + valid[4:],
		"short":           valid[:len(valid)-1],
		"long":            valid + "0",
		"bad alphabet":    valid[:10] + "-" + valid[11:],
		"checksum flip":   valid[:len(valid)-1] + flip(valid[len(valid)-1]),
		"body flip":       valid[:5] + flip(valid[5]) + valid[6:],
		"non-ascii":       valid[:10] + "é" + valid[12:],
		"other brand len": "tsx" + valid,
	}
	for name, s := range cases {
		if _, err := token.Parse(s, "ts"); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: Parse(%q) err = %v, want ErrMalformed", name, s, err)
		}
	}
}

func TestEverySingleCharacterMutationFails(t *testing.T) {
	t.Parallel()
	s, err := token.Generate(rand.Reader, "ts", token.KindHumanSession)
	if err != nil {
		t.Fatal(err)
	}
	for i := 4; i < len(s); i++ {
		m := s[:i] + flip(s[i]) + s[i+1:]
		if _, err := token.Parse(m, "ts"); err == nil {
			t.Fatalf("mutation at %d accepted: %q", i, m)
		}
	}
}

func TestValidateBrand(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"ts", "tens", "abcdef"} {
		if err := token.ValidateBrand(ok); err != nil {
			t.Errorf("ValidateBrand(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "t", "abcdefg", "Ts", "t1", "t_", "té"} {
		if err := token.ValidateBrand(bad); !errors.Is(err, token.ErrBrand) {
			t.Errorf("ValidateBrand(%q) = %v, want ErrBrand", bad, err)
		}
	}
}

func TestGenerateRandomnessFailure(t *testing.T) {
	t.Parallel()
	if _, err := token.Generate(bytes.NewReader(nil), "ts", token.KindHumanSession); err == nil {
		t.Fatal("Generate with empty reader succeeded")
	}
}

func TestHashIsDeterministicAndDistinct(t *testing.T) {
	t.Parallel()
	a, b := token.Hash("tss_a"), token.Hash("tss_b")
	if a != token.Hash("tss_a") {
		t.Fatal("hash not deterministic")
	}
	if a == b {
		t.Fatal("distinct inputs hashed equal")
	}
}

func FuzzParse(f *testing.F) {
	s, err := token.Generate(rand.Reader, "ts", token.KindHumanSession)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(s)
	f.Add("")
	f.Add("tss_")
	f.Fuzz(func(t *testing.T, in string) {
		kind, err := token.Parse(in, "ts")
		if err != nil {
			return
		}
		if !slices.Contains(allKinds, kind) {
			t.Fatalf("Parse accepted unknown kind %q", kind)
		}
		if !scannerPattern.MatchString(in) {
			t.Fatalf("Parse accepted %q, which the scanner pattern rejects", in)
		}
	})
}

func flip(c byte) string {
	if c == 'a' {
		return "b"
	}
	return "a"
}
