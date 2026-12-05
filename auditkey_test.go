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

func TestAuditKeyMustBeLongEnough(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 16, auth.MinAuditKeySize - 1} {
		if _, err := auth.New(memstore.New(), auth.WithAuditKey(make([]byte, n))); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("a %d-byte audit key: err = %v, want ErrInvalidInput", n, err)
		}
	}
}

// The label is keyed, so without the key nobody can link it to an
// address, even by hashing a list of candidates.
func TestEmailLabelIsKeyed(t *testing.T) {
	t.Parallel()
	a := newKeyed(t, bytes.Repeat([]byte{1}, auth.MinAuditKeySize))
	b := newKeyed(t, bytes.Repeat([]byte{2}, auth.MinAuditKeySize))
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
	svc := newKeyed(t, bytes.Repeat([]byte{3}, auth.MinAuditKeySize))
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
