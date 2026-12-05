package password

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	auth "tensile.tools/auth"
)

// lowParams keep hashing fast in tests. They are below the OWASP minimum,
// so only tests inside the package can use them.
var lowParams = Params{Memory: 64, Time: 1, Threads: 1}

func defaultPolicy() *policy { return &policy{min: DefaultMinLength, max: DefaultMaxLength} }

func TestHashIsArgon2idPHC(t *testing.T) {
	t.Parallel()
	h, err := hashPassword(DefaultParams(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash = %q, want an Argon2id PHC string with the default parameters", h)
	}
	parsed, err := parsePHC(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.salt) != 16 || len(parsed.key) != 32 || !parsed.current(DefaultParams()) {
		t.Fatalf("salt %d bytes, hash %d bytes; want 16 and 32", len(parsed.salt), len(parsed.key))
	}
	if !parsed.matches("correct horse battery staple") || parsed.matches("correct horse battery stapl") {
		t.Fatal("the hash doesn't match its password, or matches another")
	}
	// Each hash has its own salt.
	again, err := hashPassword(DefaultParams(), "correct horse battery staple")
	if err != nil || again == h {
		t.Fatalf("two hashes of one password are equal: %q", h)
	}
	if parsed.String() != h {
		t.Fatalf("the PHC string doesn't round-trip: %q, want %q", parsed.String(), h)
	}
}

func TestWeakParamsAreRefused(t *testing.T) {
	t.Parallel()
	ok := []Params{
		DefaultParams(),
		{Memory: 47_104, Time: 1, Threads: 1},
		{Memory: 12_288, Time: 3, Threads: 1},
		{Memory: 9_216, Time: 4, Threads: 1},
		{Memory: 7_168, Time: 5, Threads: 1},
		{Memory: 65_536, Time: 3, Threads: 4},
	}
	for _, p := range ok {
		if err := p.validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	weak := []Params{
		{},
		lowParams,
		{Memory: 47_103, Time: 1, Threads: 1},
		{Memory: 19_455, Time: 2, Threads: 1},
		{Memory: 7_167, Time: 5, Threads: 1},
		{Memory: 19_456, Time: 2},
		{Memory: maxMemory + 1, Time: 2, Threads: 1},
		{Memory: 19_456, Time: 17, Threads: 1},
		{Memory: 19_456, Time: 2, Threads: 17},
	}
	for _, p := range weak {
		if err := p.validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("%+v: err = %v, want ErrConfig", p, err)
		}
	}
}

func TestBadStoredHashesDontParse(t *testing.T) {
	t.Parallel()
	good, err := hashPassword(lowParams, "x")
	if err != nil {
		t.Fatal(err)
	}
	salt, key := strings.Split(good, "$")[4], strings.Split(good, "$")[5]
	bad := []string{
		"", "!", "$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=4194304,t=1,p=1$" + salt + "$" + key, // 4 GiB
		"$argon2id$v=19$m=64,t=100,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=255$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=064,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$t=1,m=64,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "=$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt,
		"$argon2id$v=19$m=64,t=1,p=1$" + strings.Repeat("A", 200) + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + key[:10],
	}
	for _, s := range bad {
		if _, err := parsePHC(s); err == nil {
			t.Errorf("parsePHC(%q) accepted it", s)
		}
	}
}

func TestLengthCountsCodePointsAfterNFC(t *testing.T) {
	t.Parallel()
	p := &policy{min: 8, max: 64}
	// Eight "é" written as "e" and a combining accent: 16 code points, but
	// 8 after NFC.
	decomposed := strings.Repeat("é", 8)
	n, err := p.check(decomposed)
	if err != nil || utf8.RuneCountInString(n) != 8 || n != strings.Repeat("é", 8) {
		t.Fatalf("check(decomposed) = %q, %v; want 8 composed characters", n, err)
	}
	if _, err := p.check(strings.Repeat("é", 7)); !errors.Is(err, ErrTooShort) {
		t.Fatalf("7 characters after NFC: err = %v, want ErrTooShort", err)
	}
	// Characters, not bytes: 8 four-byte emoji pass.
	if _, err := p.check(strings.Repeat("🔑", 8)); err != nil {
		t.Fatalf("8 emoji: %v", err)
	}
}

func TestLongPasswordsAreRefusedNotCut(t *testing.T) {
	t.Parallel()
	p := &policy{min: 15, max: 64}
	at := strings.Repeat("unicorn-", 8) // 64 characters
	if n, err := p.check(at); err != nil || n != at {
		t.Fatalf("64 characters: %q, %v", n, err)
	}
	var pe *PolicyError
	if _, err := p.check(at + "x"); !errors.As(err, &pe) || pe.Rule != RuleTooLong || pe.MaxLength != 64 {
		t.Fatalf("65 characters: err = %v, want too_long with the maximum", err)
	}
	// A huge input is refused on its byte length, before normalization.
	if _, err := p.check(strings.Repeat("\xff", 4*64+1)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("a huge invalid input: err = %v, want ErrTooLong", err)
	}
	if _, err := p.check("valid start \xff then not text"); !errors.Is(err, ErrNotText) {
		t.Fatalf("invalid UTF-8: err = %v, want ErrNotText", err)
	}
}

func TestAnyCompositionIsAccepted(t *testing.T) {
	t.Parallel()
	p := defaultPolicy()
	for _, pw := range []string{
		"all lower case words here",
		"ALL UPPER CASE WORDS HERE",
		"                    ", // spaces only
		"пароль из русских слов тут",
		"日本語のパスワードはこれです十五",
		"\U0001F511\U0001F512\U0001F513\U0001F510\U0001F511\U0001F512\U0001F513\U0001F510\U0001F511\U0001F512\U0001F513\U0001F510\U0001F511\U0001F512\U0001F513",
		"tab\tand\nnewline inside it",
	} {
		if _, err := p.check(pw); err != nil {
			t.Errorf("check(%q): %v", pw, err)
		}
	}
}

func TestPasswordIsNormalizedOnlyByNFC(t *testing.T) {
	t.Parallel()
	p := defaultPolicy()
	for _, pw := range []string{"  leading and trailing spaces  ", "MiXeD CaSe PaSsWoRd HeRe"} {
		if n, err := p.check(pw); err != nil || n != pw {
			t.Fatalf("check(%q) = %q, %v; want it unchanged", pw, n, err)
		}
	}
}

func TestCommonPasswordsAreRefused(t *testing.T) {
	t.Parallel()
	p := &policy{min: 8, max: 64}
	for _, pw := range []string{"password", "PASSWORD", "Password", "12345678", "baseball", "football"} {
		var pe *PolicyError
		if _, err := p.check(pw); !errors.As(err, &pe) || pe.Rule != RuleCommon || !errors.Is(err, ErrCommon) {
			t.Errorf("check(%q): err = %v, want common", pw, err)
		}
	}
	if _, err := p.check("a less common one"); err != nil {
		t.Fatalf("an uncommon password: %v", err)
	}
}

func TestEmbeddedListMeetsThePolicy(t *testing.T) {
	t.Parallel()
	set := common()
	if len(set) < 3000 || len(set) != 10_000 {
		t.Fatalf("the embedded list has %d entries, want 10,000 (at least 3,000)", len(set))
	}
	lines := strings.Split(strings.TrimSuffix(commonText, "\n"), "\n")
	if len(lines) != len(set) {
		t.Fatalf("the list has %d lines but %d distinct entries", len(lines), len(set))
	}
	for _, w := range lines {
		if utf8.RuneCountInString(w) < minMinLength || strings.ToLower(w) != w || !utf8.ValidString(w) {
			t.Fatalf("entry %q is shorter than %d characters, not lowercase, or not text", w, minMinLength)
		}
	}
}

func TestContextWordsDontCount(t *testing.T) {
	t.Parallel()
	p := &policy{min: 15, max: 256, words: []string{"acme", "acmecloud"}}
	words := addressWords("alice.smith@example.com")
	var pe *PolicyError
	for _, pw := range []string{
		"acmecloud-2026!", "acme-2026-acme-2026",
		"ALICE.SMITH@EXAMPLE.COM", "alice.smith-1234",
		"alice.smith alice.smith",
	} {
		if _, err := p.check(pw, words...); !errors.As(err, &pe) || pe.Rule != RuleContext || pe.MinLength != 15 {
			t.Errorf("check(%q): err = %v, want context", pw, err)
		}
	}
	// A long passphrase that mentions a word passes.
	if _, err := p.check("my acme laptop sits on a purple desk", words...); err != nil {
		t.Fatalf("a passphrase that mentions acme: %v", err)
	}
	// Words shorter than 3 characters are ignored.
	if _, err := p.check("ab-ab-ab-ab-ab-ab", "ab"); err != nil {
		t.Fatalf("a two-character context word counted: %v", err)
	}
}

func TestPolicyErrorsDescribeTheRule(t *testing.T) {
	t.Parallel()
	for rule, code := range map[string]auth.ProblemCode{
		RuleTooShort: CodeTooShort, RuleTooLong: CodeTooLong, RuleCommon: CodeCommon,
		RuleContext: CodeContext, RuleBreached: CodeBreached, RuleNotText: CodeInvalid,
	} {
		p := auth.Describe(fmt.Errorf("wrapped: %w", &PolicyError{Rule: rule, MinLength: 15, MaxLength: 256}))
		if p.Status != 400 || p.Code != code || p.Title != "Choose a different password" || p.Fix == "" {
			t.Errorf("%s: problem = %+v", rule, p)
		}
	}
	if p := auth.Describe(&PolicyError{Rule: RuleTooShort, MinLength: 15}); !strings.Contains(p.Fix, "15") {
		t.Fatalf("the fix doesn't name the minimum: %q", p.Fix)
	}
}

func TestSecretRedactsItself(t *testing.T) {
	t.Parallel()
	const code = "tse_secretcodevalue"
	s := Secret{s: code}
	m := struct {
		Code Secret `json:"code"`
	}{Code: s}
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("sent", slog.Any("code", s), slog.Any("message", m))
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("sent", slog.Any("code", s), slog.Any("message", m))
	js, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	text, err := s.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	out := []string{logged.String(), string(js), string(text)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v"} {
		out = append(out, fmt.Sprintf(verb, s), fmt.Sprintf(verb, m))
	}
	for _, o := range out {
		if strings.Contains(o, code) || strings.Contains(o, fmt.Sprintf("%x", code)) {
			t.Fatalf("the code leaked: %s", o)
		}
	}
	if s.Reveal() != code || s.IsZero() || !(Secret{}).IsZero() {
		t.Fatal("Reveal or IsZero is wrong")
	}
}

func TestAddressesCantInjectHeaders(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"alice@example.com":           "alice@example.com",
		"  Alice@Example.COM \t":      "alice@example.com",
		"alice+tag@mail.example.com":  "alice+tag@mail.example.com",
		"a.b.c@example.co.uk":         "a.b.c@example.co.uk",
		"ＡＬＩＣＥ@example.com":           "alice@example.com", // fullwidth folds by NFKC
		"pérez@example.com":           "pérez@example.com",
		"user@xn--bcher-kva.example":  "user@xn--bcher-kva.example",
		"o'brien@example.com":         "o'brien@example.com",
		"weird!#$%&*/=?^_`{|}~@ex.am": "weird!#$%&*/=?^_`{|}~@ex.am",
	}
	for in, want := range good {
		if got, err := NormalizeEmail(in); err != nil || got != want {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "alice", "alice@", "@example.com", "alice@example", "alice@example..com", "alice@.example.com",
		"alice@example.com.", "alice smith@example.com", "alice@example.com\r\nBcc: eve@example.com",
		"alice@example.com\nTo: eve@example.com", "Alice <alice@example.com>", `"alice"@example.com`,
		"alice(comment)@example.com", "alice@example.com, eve@example.com", "alice;eve@example.com",
		"alice@[127.0.0.1]", "alice\\@example.com", "al\x00ice@example.com", "al\u200bice@example.com",
		"al\u202eice@example.com", "alice:x@example.com", "\xff@example.com",
		strings.Repeat("a", 65) + "@example.com", "a@" + strings.Repeat("b", 250) + ".com",
	}
	for _, in := range bad {
		if got, err := NormalizeEmail(in); !errors.Is(err, ErrEmailInvalid) {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want ErrEmailInvalid", in, got, err)
		}
	}
	if p := auth.Describe(ErrEmailInvalid); p.Status != 400 || p.Code != "email_invalid" || p.Title != "Check the email address" {
		t.Fatalf("problem = %+v", p)
	}
}

func TestHashingIsBounded(t *testing.T) {
	t.Parallel()
	p := &Passwords{hashes: make(chan struct{}, 2), params: lowParams}
	ctx := t.Context()
	for range 2 {
		if err := p.acquire(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A third computation waits for a slot until its context ends.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.hash(canceled, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a third hash with two running: err = %v, want it to wait and give up", err)
	}
	if _, err := p.matches(canceled, phc{}, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a third verification with two running: err = %v", err)
	}
	p.release()
	if _, err := p.hash(ctx, "x"); err != nil {
		t.Fatalf("a hash with a free slot: %v", err)
	}
}
