// Package token generates, parses and hashes opaque bearer tokens.
//
// A token looks like "tss_" followed by 49 base62 characters:
//
//	<brand><kind>_<43 random chars><6 checksum chars>
//
// The 43 random characters carry about 256 bits of entropy from crypto/rand.
// The checksum is CRC32-IEEE over everything before it, encoded as 6 base62
// characters. It lets Parse reject typos and garbage before any database
// lookup, and lets secret scanners match leaked tokens with almost no false
// positives. It is not a security control.
//
// Only the SHA-256 digest of a token is ever stored.
package token

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Kind identifies what a token authenticates. It is the single character
// between the brand and the underscore.
type Kind byte

// Token kinds. The library fixes the kind; only the brand is configurable.
const (
	KindHumanSession Kind = 's'
	KindAgentSession Kind = 'a'
	// KindClaimCode ('k', for claim key) is a single-use code that lets a
	// human claim an agent that signed itself up. It authenticates no
	// session.
	KindClaimCode    Kind = 'k'
	KindPAT          Kind = 'p' // personal access token
	KindOAuthAccess  Kind = 'o' // OAuth access token
	KindOAuthRefresh Kind = 'r' // OAuth refresh token
	KindOAuthCode    Kind = 'c' // OAuth authorization code
	KindDeviceCode   Kind = 'd' // OAuth device code
	// KindPendingSignIn ('i', for in progress) is a sign-in waiting for
	// another factor. It authenticates no session.
	KindPendingSignIn Kind = 'i'
	// KindEmailCode ('e') is a single-use code sent by email, to confirm
	// an address or reset a password. It authenticates no session.
	KindEmailCode Kind = 'e'
	// KindKnownDevice ('n', for known) marks a browser that signed in to
	// an account with its password, so its attempts get their own limit.
	// It authenticates no session.
	KindKnownDevice Kind = 'n'
	// KindAppKey ('x') is a tensile-auth server's app key: it lets an
	// app's backend call the server's /v1 API. It authenticates no
	// session. 'k' was taken by claim codes.
	KindAppKey Kind = 'x'
)

// known reports whether k is one of the kinds above.
func (k Kind) known() bool {
	switch k {
	case KindHumanSession, KindAgentSession, KindClaimCode, KindPAT, KindOAuthAccess, KindOAuthRefresh,
		KindOAuthCode, KindDeviceCode, KindPendingSignIn, KindEmailCode, KindKnownDevice, KindAppKey:
		return true
	}
	return false
}

const (
	bodyLen     = 43
	checksumLen = 6
	alphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base        = len(alphabet)
	// rejectAbove is the largest multiple of 62 that fits in a byte. Random
	// bytes at or above it are discarded so every character is equally likely.
	rejectAbove = 248

	minBrandLen = 2
	maxBrandLen = 6
)

// Errors returned by this package.
var (
	ErrMalformed = errors.New("token: malformed")
	ErrBrand     = errors.New("token: invalid brand")
)

// ValidateBrand reports whether brand is 2 to 6 lowercase ASCII letters.
func ValidateBrand(brand string) error {
	if len(brand) < minBrandLen || len(brand) > maxBrandLen {
		return fmt.Errorf("%w: length must be %d to %d", ErrBrand, minBrandLen, maxBrandLen)
	}
	for i := range len(brand) {
		if brand[i] < 'a' || brand[i] > 'z' {
			return fmt.Errorf("%w: only lowercase a-z allowed", ErrBrand)
		}
	}
	return nil
}

// Len returns the total length of tokens with the given brand.
func Len(brand string) int {
	return len(brand) + 2 + bodyLen + checksumLen
}

// Generate returns a new token of the given kind, reading randomness from r.
// The brand must already be valid (see ValidateBrand).
func Generate(r io.Reader, brand string, kind Kind) (string, error) {
	buf := make([]byte, 0, Len(brand))
	buf = append(buf, brand...)
	buf = append(buf, byte(kind), '_')

	var pool [64]byte
	for filled := 0; filled < bodyLen; {
		if _, err := io.ReadFull(r, pool[:]); err != nil {
			return "", fmt.Errorf("token: reading randomness: %w", err)
		}
		for _, b := range pool {
			if b >= rejectAbove {
				continue
			}
			buf = append(buf, alphabet[int(b)%base])
			filled++
			if filled == bodyLen {
				break
			}
		}
	}
	buf = appendChecksum(buf)
	return string(buf), nil
}

// Parse checks the prefix, length, alphabet and checksum of s and returns its
// kind. It does not tell whether the token exists.
func Parse(s, brand string) (Kind, error) {
	if len(s) != Len(brand) || s[:len(brand)] != brand || s[len(brand)+1] != '_' {
		return 0, ErrMalformed
	}
	kind := Kind(s[len(brand)])
	if !kind.known() {
		return 0, ErrMalformed
	}
	for i := len(brand) + 2; i < len(s); i++ {
		if indexOf(s[i]) < 0 {
			return 0, ErrMalformed
		}
	}
	split := len(s) - checksumLen
	want := appendChecksum([]byte(s[:split]))
	if string(want[split:]) != s[split:] {
		return 0, ErrMalformed
	}
	return kind, nil
}

// Hash returns the SHA-256 digest of the full token string. This digest is
// the only form of a token that may be stored.
func Hash(s string) [32]byte {
	return sha256.Sum256([]byte(s))
}

// appendChecksum appends the 6-character base62 CRC32 of prefix to prefix.
func appendChecksum(prefix []byte) []byte {
	sum := uint64(crc32.ChecksumIEEE(prefix))
	var out [checksumLen]byte
	for i := checksumLen - 1; i >= 0; i-- {
		out[i] = alphabet[sum%uint64(base)]
		sum /= uint64(base)
	}
	return append(prefix, out[:]...)
}

func indexOf(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 36
	default:
		return -1
	}
}
