package password_test

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// acceptBcrypt turns on bcrypt verification.
func acceptBcrypt(c *password.Config) { c.AcceptBcrypt = true }

// bcryptOf returns a bcrypt hash of pw at cost, as another product
// stores it.
func bcryptOf(t *testing.T, pw string, cost int) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), cost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

// withHash replaces alice's stored password hash with h.
func (f *fixture) withHash(t *testing.T, h string) {
	t.Helper()
	const u = auth.UserID("alice")
	old, err := f.store.Store.Password(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RehashPassword(t.Context(), u, old.Hash, h); err != nil {
		t.Fatal(err)
	}
}

// storedHash returns alice's stored password record.
func (f *fixture) storedHash(t *testing.T) auth.PasswordRecord {
	t.Helper()
	pw, err := f.store.Store.Password(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	return pw
}

func TestBcryptIsOffByDefault(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.account(t, "alice", "alice@example.com", true)
	f.withHash(t, bcryptOf(t, goodPassword, 10))
	before := password.Hashes(f.pw)
	_, err := f.pw.SignIn(t.Context(), r.Address, goodPassword, password.SignInOptions{})
	if err == nil || errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn against bcrypt with AcceptBcrypt off: err = %v, want a server error", err)
	}
	_, who := f.session(t, "alice", auth.MethodPassword)
	if _, err = f.pw.Verify(t.Context(), who, goodPassword); err == nil || errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("Verify against bcrypt with AcceptBcrypt off: err = %v, want a server error", err)
	}
	if password.Hashes(f.pw) != before {
		t.Fatal("a bcrypt hash was computed with AcceptBcrypt off")
	}
	if !strings.Contains(f.logged(), "AcceptBcrypt") {
		t.Fatalf("the refusal wasn't logged: %s", f.logged())
	}
	if err := password.CheckHash(bcryptOf(t, goodPassword, 10), false); err == nil {
		t.Fatal("CheckHash accepted bcrypt with AcceptBcrypt off")
	}
}

func TestBcryptCostIsBounded(t *testing.T) {
	t.Parallel()
	// Hashes at costs outside 10 to 14, built by hand: computing cost 15
	// or more is the cost the bound avoids.
	good := bcryptOf(t, goodPassword, 10)
	for _, cost := range []string{"04", "09", "15", "31"} {
		h := good[:4] + cost + good[6:]
		f := newFixture(t, acceptBcrypt)
		r := f.account(t, "alice", "alice@example.com", true)
		f.withHash(t, h)
		before := password.Hashes(f.pw)
		start := time.Now()
		_, err := f.pw.SignIn(t.Context(), r.Address, goodPassword, password.SignInOptions{})
		if err == nil || errors.Is(err, auth.ErrFactorRejected) {
			t.Errorf("cost %s: err = %v, want a server error", cost, err)
		}
		if password.Hashes(f.pw) != before || time.Since(start) > 5*time.Second {
			t.Errorf("cost %s: the hash was computed", cost)
		}
		if err := password.CheckHash(h, true); err == nil {
			t.Errorf("CheckHash accepted cost %s", cost)
		}
	}
	for _, cost := range []int{10, 14} {
		if cost == 14 && testing.Short() {
			continue
		}
		if err := password.CheckHash(bcryptOf(t, "x", cost), true); err != nil {
			t.Errorf("CheckHash refused cost %d: %v", cost, err)
		}
	}
	for _, bad := range []string{"$2x$10$" + good[7:], "$2a$10$" + good[7:59], "$2a$10$" + good[7:59] + "!", "$2a$1a$" + good[7:]} {
		if err := password.CheckHash(bad, true); err == nil {
			t.Errorf("CheckHash accepted %q", bad)
		}
	}
}

func TestBcryptSignsInAndRehashes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, prefix := range []string{"$2a$", "$2b$", "$2y$"} {
		f := newFixture(t, acceptBcrypt)
		r := f.account(t, "alice", "alice@example.com", true)
		h := bcryptOf(t, goodPassword, 10)
		f.withHash(t, prefix+h[4:])
		before := f.storedHash(t)
		if _, err := f.pw.SignIn(ctx, r.Address, otherPassword, password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("%s: a wrong password: err = %v", prefix, err)
		}
		if got := f.storedHash(t); got.Hash != before.Hash {
			t.Fatalf("%s: a wrong password rehashed", prefix)
		}
		if _, err := f.pw.SignIn(ctx, r.Address, goodPassword, password.SignInOptions{}); err != nil {
			t.Fatalf("%s: SignIn: %v", prefix, err)
		}
		after := f.storedHash(t)
		if !strings.HasPrefix(after.Hash, "$argon2id$") || after.Version != before.Version {
			t.Fatalf("%s: after sign-in: %+v; want Argon2id at version %d", prefix, after, before.Version)
		}
		if evs := f.events(t, auth.EventPasswordChanged); len(evs) != 0 {
			t.Fatalf("%s: the upgrade was audited as a change: %+v", prefix, evs)
		}
		if _, err := f.pw.SignIn(ctx, r.Address, goodPassword, password.SignInOptions{}); err != nil {
			t.Fatalf("%s: SignIn after the upgrade: %v", prefix, err)
		}
	}
	// Verify and Change take the same path.
	f := newFixture(t, acceptBcrypt)
	f.account(t, "alice", "alice@example.com", true)
	f.withHash(t, bcryptOf(t, goodPassword, 10))
	_, who := f.session(t, "alice", auth.MethodPassword)
	if _, err := f.pw.Verify(ctx, who, goodPassword); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := f.storedHash(t); !strings.HasPrefix(got.Hash, "$argon2id$") {
		t.Fatalf("Verify left %q", got.Hash)
	}
	f.withHash(t, bcryptOf(t, goodPassword, 10))
	if _, err := f.pw.Change(ctx, who, goodPassword, newPassword, password.ChangeOptions{}); err != nil {
		t.Fatalf("Change: %v", err)
	}
	if got := f.storedHash(t); !strings.HasPrefix(got.Hash, "$argon2id$") {
		t.Fatalf("Change left %q", got.Hash)
	}
	if _, err := f.pw.SignIn(ctx, "alice@example.com", newPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn after Change: %v", err)
	}
}

func TestBcryptTriesAtMostTwoForms(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// "é" as e and a combining accent: another product hashed these
	// bytes; the library checks the NFC form first.
	typed := "café horse battery staple"
	if norm.NFC.String(typed) == typed {
		t.Fatal("the test password is in NFC already")
	}
	f := newFixture(t, acceptBcrypt)
	r := f.account(t, "alice", "alice@example.com", true)
	f.withHash(t, bcryptOf(t, typed, 10))
	_, hashes, err := signInWork(t, f, r.Address, "wrong "+typed)
	if !errors.Is(err, auth.ErrFactorRejected) || hashes != 2 {
		t.Fatalf("a wrong password that isn't NFC: err = %v and %d hashes, want ErrFactorRejected and 2", err, hashes)
	}
	_, hashes, err = signInWork(t, f, r.Address, otherPassword)
	if !errors.Is(err, auth.ErrFactorRejected) || hashes != 1 {
		t.Fatalf("a wrong password in NFC: err = %v and %d hashes, want ErrFactorRejected and 1", err, hashes)
	}
	// The match computes both forms, then the Argon2id rehash.
	_, hashes, err = signInWork(t, f, r.Address, typed)
	if err != nil || hashes != 3 {
		t.Fatalf("SignIn with the bytes as typed: err = %v and %d hashes, want nil and 3", err, hashes)
	}
	// The rehash stores the NFC form, as every Argon2id hash is.
	if _, err := f.pw.SignIn(ctx, r.Address, norm.NFC.String(typed), password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with the NFC form after the upgrade: %v", err)
	}
}

func TestBcryptKeepsThe72ByteTruncation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	long := strings.Repeat("long horse battery staple ", 4) // 104 bytes
	f := newFixture(t, acceptBcrypt)
	r := f.account(t, "alice", "alice@example.com", true)
	// Other products hash only the first 72 bytes.
	f.withHash(t, bcryptOf(t, long[:72], 10))
	if _, err := f.pw.SignIn(ctx, r.Address, long, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with a password longer than 72 bytes: %v", err)
	}
	// Argon2id hashes the whole password, so the prefix stops working.
	if _, err := f.pw.SignIn(ctx, r.Address, long[:72], password.SignInOptions{}); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("SignIn with the 72-byte prefix after the upgrade: err = %v", err)
	}
	if _, err := f.pw.SignIn(ctx, r.Address, long, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn with the whole password after the upgrade: %v", err)
	}
}

func TestBcryptRunsUnderTheHashGate(t *testing.T) {
	t.Parallel()
	f := newFixture(t, acceptBcrypt, func(c *password.Config) { c.MaxHashes = 1 })
	r := f.account(t, "alice", "alice@example.com", true)
	f.withHash(t, bcryptOf(t, goodPassword, 10))
	release := password.HoldHashSlots(f.pw, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	before := password.Hashes(f.pw)
	_, err := f.pw.SignIn(ctx, r.Address, goodPassword, password.SignInOptions{})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SignIn with every slot taken: err = %v, want the deadline", err)
	}
	if password.Hashes(f.pw) != before {
		t.Fatal("bcrypt ran outside the gate")
	}
	release()
	if _, err := f.pw.SignIn(t.Context(), r.Address, goodPassword, password.SignInOptions{}); err != nil {
		t.Fatalf("SignIn after the slot is free: %v", err)
	}
}

// TestBcryptIsNeverCreated checks that no code outside tests can create
// a bcrypt hash, and that every flow stores Argon2id.
func TestBcryptIsNeverCreated(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (d.Name() == "node_modules" || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "GenerateFromPassword" {
				t.Errorf("%s calls GenerateFromPassword", fset.Position(sel.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Every flow that stores a password stores Argon2id, with bcrypt on.
	f := newFixture(t, acceptBcrypt)
	f.account(t, "alice", "alice@example.com", true)
	f.withHash(t, bcryptOf(t, goodPassword, 10))
	_, who := f.session(t, "alice", auth.MethodPassword)
	if _, err := f.pw.Change(t.Context(), who, goodPassword, newPassword, password.ChangeOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := f.storedHash(t); !strings.HasPrefix(got.Hash, "$argon2id$") {
		t.Fatalf("Change stored %q", got.Hash)
	}
}
