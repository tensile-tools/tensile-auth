package auth_test

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

func newKeyed(t *testing.T, key []byte) *auth.Service {
	t.Helper()
	svc, err := auth.New(memstore.New(), auth.WithAuditKey(key))
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// patternedKey returns a MinAuditKeySize-byte audit key whose bytes count
// up from seed, so each seed gives a different key that auth.New accepts.
func patternedKey(seed byte) []byte {
	key := make([]byte, auth.MinAuditKeySize)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func TestAuditKeyMustBeLongEnough(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 16, auth.MinAuditKeySize - 1} {
		if _, err := auth.New(memstore.New(), auth.WithAuditKey(patternedKey(1)[:n])); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("a %d-byte audit key: err = %v, want ErrInvalidInput", n, err)
		}
	}
}

// A key whose bytes all have the same value, such as the all-zero key
// that make([]byte, auth.MinAuditKeySize) gives, is a placeholder that
// anyone can guess, so auth.New refuses it.
func TestAuditKeyMustNotBeConstant(t *testing.T) {
	t.Parallel()
	for name, key := range map[string][]byte{
		"all zero":        make([]byte, auth.MinAuditKeySize),
		"all 0xff":        bytes.Repeat([]byte{0xff}, auth.MinAuditKeySize),
		"64 bytes of 'a'": bytes.Repeat([]byte("a"), 2*auth.MinAuditKeySize),
	} {
		_, err := auth.New(memstore.New(), auth.WithAuditKey(key))
		if !errors.Is(err, auth.ErrInvalidInput) || !strings.Contains(err.Error(), "every byte of the audit key") {
			t.Errorf("%s: err = %v, want ErrInvalidInput that names the constant key", name, err)
		}
	}
	// One byte that differs is enough to pass the check.
	key := make([]byte, auth.MinAuditKeySize)
	key[len(key)-1] = 1
	if _, err := auth.New(memstore.New(), auth.WithAuditKey(key)); err != nil {
		t.Errorf("a key with two distinct byte values: %v", err)
	}
}

// The label is keyed, so without the key nobody can link it to an
// address, even by hashing a list of candidates.
func TestEmailLabelIsKeyed(t *testing.T) {
	t.Parallel()
	a := newKeyed(t, patternedKey(1))
	b := newKeyed(t, patternedKey(2))
	label := a.EmailLabel("ada@example.com")
	if !regexp.MustCompile(`^email:[0-9a-f]{32}$`).MatchString(label) {
		t.Fatalf("label %q isn't email: and 32 hexadecimal digits", label)
	}
	if a.EmailLabel("ada@example.com") != label {
		t.Error("the same address and key gave two labels")
	}
	if b.EmailLabel("ada@example.com") == label {
		t.Error("two keys gave the same label")
	}
	if a.EmailLabel("bob@example.com") == label {
		t.Error("two addresses gave the same label")
	}
	if strings.Contains(label, "ada") {
		t.Errorf("label %q reveals the address", label)
	}
}

func TestEmailLabelWithoutAKeyNamesNoAddress(t *testing.T) {
	t.Parallel()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	if svc.HasAuditKey() {
		t.Fatal("HasAuditKey is true without WithAuditKey")
	}
	if got := svc.EmailLabel("ada@example.com"); got != "email" {
		t.Errorf("EmailLabel without a key = %q, want email", got)
	}
	if got := svc.Pseudonym("x", []byte("ada@example.com")); got != "" {
		t.Errorf("Pseudonym without a key = %q, want empty", got)
	}
}

// Purposes and part boundaries are encoded, so no two inputs share a
// pseudonym by concatenation.
func TestPseudonymSeparatesPurposesAndParts(t *testing.T) {
	t.Parallel()
	svc := newKeyed(t, patternedKey(3))
	seen := map[string]string{}
	for name, got := range map[string]string{
		"purpose a, part bc":   svc.Pseudonym("a", []byte("bc")),
		"purpose ab, part c":   svc.Pseudonym("ab", []byte("c")),
		"purpose a, parts b c": svc.Pseudonym("a", []byte("b"), []byte("c")),
		"purpose a, no parts":  svc.Pseudonym("a"),
		"purpose a, empty":     svc.Pseudonym("a", nil),
	} {
		if other, dup := seen[got]; dup {
			t.Errorf("%s and %s share a pseudonym", name, other)
		}
		seen[got] = name
	}
}
