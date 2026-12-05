// Package seal encrypts small secrets at rest with AES-256-GCM, under a key
// ring that supports rotation.
//
// A sealed blob is:
//
//	version (1 byte) | key ID length (1 byte) | key ID | nonce | ciphertext | tag
//
// The version, the key ID, and the caller's associated data are all
// authenticated, so a blob can't be moved to another row or have its key ID
// swapped without failing to open.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

const version byte = 1

// KeySize is the required key length.
const KeySize = 32

// Errors returned by this package.
var (
	ErrKeyring = errors.New("seal: invalid key ring")
	ErrOpen    = errors.New("seal: can't open sealed data")
)

// Keyring holds the keys that can open sealed data and names the one new
// data is sealed with. To rotate, add a new key and make it primary; data
// sealed with older keys still opens, and callers reseal it with the new
// key when convenient.
type Keyring struct {
	Primary string
	Keys    map[string][]byte
}

// Validate checks that the primary key exists and every key is 32 bytes
// with a 1 to 255 byte ID.
func (k Keyring) Validate() error {
	if _, ok := k.Keys[k.Primary]; !ok {
		return fmt.Errorf("%w: primary key %q is missing", ErrKeyring, k.Primary)
	}
	for id, key := range k.Keys {
		if id == "" || len(id) > 255 || len(key) != KeySize {
			return fmt.Errorf("%w: key %q must have a 1 to 255 byte ID and %d bytes", ErrKeyring, id, KeySize)
		}
	}
	return nil
}

// Seal encrypts plaintext with the primary key, binding it to aad.
func (k Keyring) Seal(plaintext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(k.Keys[k.Primary])
	if err != nil {
		return nil, err
	}
	n := len(k.Primary)
	if n == 0 || n > 255 {
		return nil, fmt.Errorf("%w: primary key ID must be 1 to 255 bytes", ErrKeyring)
	}
	header := make([]byte, 0, 2+n)
	header = append(header, version, byte(n))
	header = append(header, k.Primary...)
	// The nil nonce is required by NewGCMWithRandomNonce, which generates a
	// fresh random nonce for every call and prepends it to the ciphertext.
	return aead.Seal(header, nil, plaintext, additional(header, aad)), nil //nolint:gosec // G407: the nonce is random, see above
}

// Open decrypts a blob made by Seal with the same aad, and returns the ID
// of the key that sealed it, so callers can reseal data that isn't under
// the primary key.
func (k Keyring) Open(blob, aad []byte) (plaintext []byte, keyID string, err error) {
	if len(blob) < 2 || blob[0] != version || len(blob) < 2+int(blob[1]) {
		return nil, "", ErrOpen
	}
	header := blob[:2+int(blob[1])]
	keyID = string(header[2:])
	key, ok := k.Keys[keyID]
	if !ok {
		return nil, "", ErrOpen
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, "", err
	}
	plaintext, err = aead.Open(nil, nil, blob[len(header):], additional(header, aad))
	if err != nil {
		return nil, "", ErrOpen
	}
	return plaintext, keyID, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrKeyring
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return aead, nil
}

// additional authenticates the header together with the caller's data.
func additional(header, aad []byte) []byte {
	out := make([]byte, 0, len(header)+len(aad))
	return append(append(out, header...), aad...)
}
