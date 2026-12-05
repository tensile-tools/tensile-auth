package authexport

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"strings"

	"filippo.io/age"
)

// passphraseBytes is the passphrase's entropy: 128 bits.
const passphraseBytes = 16

// crockford is Crockford's base32 alphabet, which leaves out I, L, O, and U.
var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewPassphrase returns a passphrase with 128 bits from crypto/rand, as
// 26 Crockford base32 characters in groups of 4 or fewer joined by
// dashes, and an age recipient that encrypts to it. Nobody chooses the
// passphrase, so none is weak. Show it once; `age -d` asks for it.
func NewPassphrase() (string, *age.ScryptRecipient, error) {
	raw := make([]byte, passphraseBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("authexport: reading randomness: %w", err)
	}
	plain := crockford.EncodeToString(raw)
	var groups []string
	for len(plain) > 4 {
		groups = append(groups, plain[:4])
		plain = plain[4:]
	}
	phrase := strings.Join(append(groups, plain), "-")
	r, err := age.NewScryptRecipient(phrase)
	if err != nil {
		return "", nil, fmt.Errorf("authexport: %w", err)
	}
	return phrase, r, nil
}
