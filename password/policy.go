package password

import (
	_ "embed" // for the common-password list
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Bounds on the policy's lengths, in characters.
const (
	DefaultMinLength = 15
	DefaultMaxLength = 256
	minMinLength     = 8
	minMaxLength     = 64
	maxMaxLength     = 1024
	// minContextWord is the shortest context word that counts, in
	// characters.
	minContextWord = 3
)

//go:embed common.txt
var commonText string

// common returns the embedded list of common passwords as a set.
var common = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{}, 10_000)
	for line := range strings.Lines(commonText) {
		if w := strings.TrimRight(line, "\n"); w != "" {
			set[w] = struct{}{}
		}
	}
	return set
})

// policy checks a password when it is set: never at sign-in, so a
// password set under an earlier policy keeps working.
type policy struct {
	min, max int
	words    []string // context words, lowercased
}

// fits reports whether password is within the policy's byte bound and is
// valid UTF-8, the checks that a typed password needs before it is
// verified.
func (p *policy) fits(password string) bool {
	return len(password) <= 4*p.max && utf8.ValidString(password)
}

// normalize returns password in NFC, the one change the library makes to
// a password: the same password typed on two keyboards then matches.
func normalize(password string) string { return norm.NFC.String(password) }

// check applies every local rule to a new password, with extra context
// words for this person, and returns the NFC form to hash, or a
// [*PolicyError].
func (p *policy) check(password string, extra ...string) (string, error) {
	refuse := func(rule string) (string, error) {
		return "", &PolicyError{Rule: rule, MinLength: p.min, MaxLength: p.max}
	}
	if len(password) > 4*p.max {
		return refuse(RuleTooLong)
	}
	if !utf8.ValidString(password) {
		return refuse(RuleNotText)
	}
	n := normalize(password)
	switch count := utf8.RuneCountInString(n); {
	case count > p.max:
		return refuse(RuleTooLong)
	case count < p.min:
		return refuse(RuleTooShort)
	}
	lower := strings.ToLower(n)
	if _, ok := common()[lower]; ok {
		return refuse(RuleCommon)
	}
	if utf8.RuneCountInString(withoutWords(lower, p.contextWords(extra))) < p.min {
		return refuse(RuleContext)
	}
	return n, nil
}

// contextWords returns the policy's words and extra, lowercased in NFC,
// without words shorter than 3 characters, longest first, so a word that
// contains another is removed whole.
func (p *policy) contextWords(extra []string) []string {
	words := slices.Clone(p.words)
	for _, w := range extra {
		words = append(words, contextWord(w))
	}
	words = slices.DeleteFunc(words, func(w string) bool { return utf8.RuneCountInString(w) < minContextWord })
	slices.SortFunc(words, func(a, b string) int { return len(b) - len(a) })
	return slices.Compact(words)
}

func contextWord(w string) string { return strings.ToLower(normalize(strings.TrimSpace(w))) }

// withoutWords removes every occurrence of each word from s.
func withoutWords(s string, words []string) string {
	for _, w := range words {
		s = strings.ReplaceAll(s, w, "")
	}
	return s
}

// addressWords returns the context words an address adds: the address and
// its local part.
func addressWords(key string) []string { return []string{key, localPart(key)} }
