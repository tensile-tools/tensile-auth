package password

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzParsePHC(f *testing.F) {
	good, err := hashPassword(lowParams, "x")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add("$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA")
	f.Add("!")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		h, err := parsePHC(s)
		if err != nil {
			return
		}
		// Anything that parses is within the limits, so computing it is
		// bounded, and it round-trips.
		if h.params.withinLimits() != nil || len(h.salt) > maxStoredSalt || len(h.key) > maxStoredKey {
			t.Fatalf("parsePHC(%q) accepted %+v", s, h.params)
		}
		if again, err := parsePHC(h.String()); err != nil || again.String() != h.String() {
			t.Fatalf("%q doesn't round-trip: %v", s, err)
		}
	})
}

func FuzzPolicy(f *testing.F) {
	for _, s := range []string{"correct horse battery staple", "password", "éé", "\xff\xfe", strings.Repeat("a", 300), "acme acme acme acme"} {
		f.Add(s, "acme")
	}
	p := &policy{min: 8, max: 64, words: []string{"tensile"}}
	f.Fuzz(func(t *testing.T, pw, word string) {
		n, err := p.check(pw, word)
		if err != nil {
			if _, ok := err.(*PolicyError); !ok { //nolint:errorlint // check returns a bare *PolicyError.
				t.Fatalf("check(%q) returned %T", pw, err)
			}
			return
		}
		// An accepted password is text, within the bounds after NFC, never
		// cut, and normalizes to itself.
		count := utf8.RuneCountInString(n)
		if !utf8.ValidString(n) || count < p.min || count > p.max || n != normalize(pw) || normalize(n) != n {
			t.Fatalf("check(%q) = %q (%d characters)", pw, n, count)
		}
		if _, common := common()[strings.ToLower(n)]; common {
			t.Fatalf("check(%q) accepted a common password", pw)
		}
	})
}

func FuzzNormalizeEmail(f *testing.F) {
	for _, s := range []string{"alice@example.com", " Alice@Example.COM ", "ＡＬＩＣＥ@example.com", "a@b@c.com", "ℌ@example.com", "İ@example.com", "a\r\n@b.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		key, err := NormalizeEmail(in)
		if err != nil {
			return
		}
		again, err := NormalizeEmail(key)
		if err != nil || again != key {
			t.Fatalf("NormalizeEmail(%q) = %q, but the key normalizes to %q, %v", in, key, again, err)
		}
		if strings.ContainsAny(key, "\r\n\x00,;<>\"") || len(key) > maxAddress || !strings.Contains(key, "@") {
			t.Fatalf("NormalizeEmail(%q) accepted %q", in, key)
		}
	})
}

func FuzzParseStored(f *testing.F) {
	good, err := hashPassword(lowParams, "x")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
	f.Add("$2b$31$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
	f.Add("$2y$09$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
	f.Add("$2x$10$")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := parseStored(s, true)
		if err != nil {
			if _, off := parseStored(s, false); off == nil {
				t.Fatalf("%q parses only with bcrypt off", s)
			}
			return
		}
		switch h := v.(type) {
		case phc:
			if h.params.withinLimits() != nil {
				t.Fatalf("parseStored(%q) accepted %+v", s, h.params)
			}
		case bcryptHash:
			// Anything that parses has a cost from 10 to 14, so computing
			// it is bounded, and it is never current.
			cost, _ := twoDigits(s[4:6])
			if len(s) != bcryptLen || cost < MinBcryptCost || cost > MaxBcryptCost || h.current(lowParams) {
				t.Fatalf("parseStored(%q) accepted cost %d", s, cost)
			}
			if _, off := parseStored(s, false); !errors.Is(off, errBcryptOff) {
				t.Fatalf("%q parses with bcrypt off: %v", s, off)
			}
		default:
			t.Fatalf("parseStored(%q) returned %T", s, v)
		}
	})
}
