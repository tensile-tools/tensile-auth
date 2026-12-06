package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// MinAuditKeySize is the smallest key, in bytes, that [WithAuditKey]
// accepts.
const MinAuditKeySize = 32

// WithAuditKey sets the secret key that turns personal data into
// pseudonyms: the address labels and the federated identity labels in the
// audit log, and the rate-limit keys for an address. Each pseudonym is an
// HMAC-SHA256 of the value under key, so anyone without key, including
// someone who holds a copy of the audit log and a list of candidate
// addresses or provider user IDs, can't tell which person a label names.
//
// key must be at least [MinAuditKeySize] bytes from a cryptographically
// secure source, kept secret, and kept for the life of the audit log: a
// new key gives every address and identity a new label, so events from
// before and after the change can't be linked. [New] refuses a key that
// is too short, or whose bytes all have the same value, such as an
// all-zero key. The password package requires it.
func WithAuditKey(key []byte) Option {
	return func(s *Service) { s.auditKey, s.auditKeySet = bytes.Clone(key), true }
}

func (s *Service) checkAuditKey() error {
	switch {
	case !s.auditKeySet:
		return nil
	case len(s.auditKey) < MinAuditKeySize:
		return fmt.Errorf("%w: the audit key is %d bytes; it must be at least %d", ErrInvalidInput, len(s.auditKey), MinAuditKeySize)
	case bytes.Count(s.auditKey, s.auditKey[:1]) == len(s.auditKey):
		// An all-zero key, or any other run of one byte, is a placeholder
		// that anyone can guess, not a secret.
		return fmt.Errorf("%w: every byte of the audit key is %#02x; generate it from a cryptographically secure source, for example with openssl rand -hex 32", ErrInvalidInput, s.auditKey[0])
	}
	return nil
}

// HasAuditKey reports whether the Service has a key from [WithAuditKey].
func (s *Service) HasAuditKey() bool { return s.auditKeySet }

// Pseudonym returns 32 hexadecimal digits, the first 16 bytes of an
// HMAC-SHA256 under the key from [WithAuditKey] of purpose and parts. The
// same purpose and parts always give the same pseudonym, and different
// purposes never collide. It returns "" when the Service has no audit
// key.
func (s *Service) Pseudonym(purpose string, parts ...[]byte) string {
	if !s.auditKeySet {
		return ""
	}
	mac := hmac.New(sha256.New, s.auditKey)
	write := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b))) //nolint:gosec // G115: purposes and parts are far below 4 GiB.
		mac.Write(n[:])
		mac.Write(b)
	}
	write([]byte("tensile-auth pseudonym v1"))
	write([]byte(purpose))
	for _, p := range parts {
		write(p)
	}
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// EmailLabel names an address in the audit log without revealing it:
// "email:" followed by its [Service.Pseudonym], keyed by [WithAuditKey].
// key is the normalized address. Without an audit key it returns
// "email", which names no address at all.
func (s *Service) EmailLabel(key string) string {
	if !s.auditKeySet {
		return "email"
	}
	return "email:" + s.Pseudonym("email-label", []byte(key))
}
