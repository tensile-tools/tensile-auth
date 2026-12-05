package password

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Bounds on a stored bcrypt hash. A cost outside them is never computed,
// so a tampered row can't hold a CPU for minutes.
const (
	MinBcryptCost = 10
	MaxBcryptCost = 14
	// bcryptKeyLen is how many bytes of a password bcrypt reads. Other
	// products hash only these, so the verifier keeps the truncation.
	bcryptKeyLen = 72
	bcryptLen    = 60
)

var (
	errBadBcrypt = fmt.Errorf("password: stored hash isn't a bcrypt hash with a cost from %d to %d", MinBcryptCost, MaxBcryptCost)
	errBcryptOff = errors.New("password: stored hash is bcrypt, and Config.AcceptBcrypt is off")
)

// verifier checks a typed password against a stored hash.
type verifier interface {
	// verify reports whether the password matches, given its NFC form
	// and the bytes as typed, and how many computations it ran.
	verify(normalized, typed string) (ok bool, computed int64)
	// current reports whether the hash needs no rehash with p.
	current(p Params) bool
}

func (h phc) verify(normalized, _ string) (ok bool, computed int64) { return h.matches(normalized), 1 }

// bcryptHash is a parsed bcrypt hash from another product. The library
// verifies it and never creates one.
type bcryptHash struct{ s []byte }

// isBcrypt reports whether s has a bcrypt prefix that the verifier reads.
func isBcrypt(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

// parseBcrypt parses "$2a$", "$2b$", or "$2y$", a two-digit cost from 10
// to 14, "$", and 53 characters of bcrypt's base64 alphabet.
func parseBcrypt(s string) (bcryptHash, error) {
	if len(s) != bcryptLen || !isBcrypt(s) || s[6] != '$' {
		return bcryptHash{}, errBadBcrypt
	}
	if cost, ok := twoDigits(s[4:6]); !ok || cost < MinBcryptCost || cost > MaxBcryptCost {
		return bcryptHash{}, errBadBcrypt
	}
	if strings.IndexFunc(s[7:], notBcrypt64) >= 0 {
		return bcryptHash{}, errBadBcrypt
	}
	return bcryptHash{s: []byte(s)}, nil
}

// twoDigits parses two decimal digits.
func twoDigits(s string) (int, bool) {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, false
	}
	return int(s[0]-'0')*10 + int(s[1]-'0'), true
}

// notBcrypt64 reports whether c is outside bcrypt's base64 alphabet.
func notBcrypt64(c rune) bool {
	return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '/'
}

// verify checks the NFC form, then the bytes as typed when they differ:
// other products hash the password as typed. It runs at most 2
// computations.
func (b bcryptHash) verify(normalized, typed string) (ok bool, computed int64) {
	if b.matches(normalized) {
		return true, 1
	}
	if typed == "" || truncate(typed) == truncate(normalized) {
		return false, 1
	}
	return b.matches(typed), 2
}

func (b bcryptHash) matches(password string) bool {
	return bcrypt.CompareHashAndPassword(b.s, []byte(truncate(password))) == nil
}

// current is always false: a bcrypt hash is replaced with Argon2id on
// the first correct password.
func (bcryptHash) current(Params) bool { return false }

// truncate returns the first 72 bytes of password, which is all bcrypt
// reads.
func truncate(password string) string {
	if len(password) > bcryptKeyLen {
		return password[:bcryptKeyLen]
	}
	return password
}

// parseStored parses a stored hash: Argon2id, or bcrypt when acceptBcrypt
// is set.
func parseStored(s string, acceptBcrypt bool) (verifier, error) {
	if !isBcrypt(s) {
		return parsePHC(s)
	}
	if !acceptBcrypt {
		return nil, errBcryptOff
	}
	return parseBcrypt(s)
}

// CheckHash reports whether hash is a password hash that [Passwords]
// verifies: an Argon2id PHC string within the limits, or, when
// acceptBcrypt is set, a bcrypt hash with a cost from 10 to 14. An import
// calls it before storing a hash. It computes nothing.
func CheckHash(hash string, acceptBcrypt bool) error {
	_, err := parseStored(hash, acceptBcrypt)
	return err
}

// IsBcrypt reports whether hash has a bcrypt prefix, so it is replaced
// with Argon2id on the first correct sign-in.
func IsBcrypt(hash string) bool { return isBcrypt(hash) }
