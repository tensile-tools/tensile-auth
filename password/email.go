package password

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Limits on an address, in bytes, from RFC 5321.
const (
	maxAddress = 254
	maxLocal   = 64
	maxDomain  = 253
)

// NormalizeEmail returns the key that decides which addresses are the
// same account, or [ErrEmailInvalid]:
//
//  1. It trims leading and trailing white space.
//  2. It refuses an address that isn't valid UTF-8, is longer than 254
//     bytes, or contains white space, a control character, or any of
//     "(),:;<>[\]. It splits at the last "@": the local part must be 1
//     to 64 bytes, and the domain 1 to 253 bytes with at least one dot and
//     no empty label. Display names, quoted local parts, and comments are
//     refused, so an address can't inject a mail header or a second
//     recipient. Invisible format characters, such as zero-width spaces
//     and direction overrides, are refused too.
//  3. The key is the address in NFKC, lowercased, then in NFKC again. A
//     key that wouldn't normalize to itself is refused.
//
// It applies no provider rules, such as removing dots or "+" tags, and
// doesn't convert internationalized domains to ASCII: both would join
// addresses that some providers deliver to different people.
func NormalizeEmail(address string) (key string, err error) {
	a := strings.TrimSpace(address)
	if !validAddress(a) {
		return "", ErrEmailInvalid
	}
	key = canonical(a)
	if !validAddress(key) || canonical(key) != key {
		return "", ErrEmailInvalid
	}
	return key, nil
}

func canonical(a string) string {
	return norm.NFKC.String(strings.ToLower(norm.NFKC.String(a)))
}

func validAddress(a string) bool {
	if a == "" || len(a) > maxAddress || !utf8.ValidString(a) || strings.ContainsFunc(a, forbidden) {
		return false
	}
	at := strings.LastIndexByte(a, '@')
	if at < 0 {
		return false
	}
	local, domain := a[:at], a[at+1:]
	if local == "" || len(local) > maxLocal || domain == "" || len(domain) > maxDomain || !strings.Contains(domain, ".") {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

// forbidden reports whether an address may not contain r: white space,
// control and format characters, and the separators of mail headers.
func forbidden(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf) || strings.ContainsRune(`"(),:;<>[\]`, r)
}

// localPart returns the part of key before its last "@".
func localPart(key string) string {
	if at := strings.LastIndexByte(key, '@'); at >= 0 {
		return key[:at]
	}
	return key
}
