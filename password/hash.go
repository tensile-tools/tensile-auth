package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id parameters for new hashes. Every hash stores
// its parameters, so changing Params leaves existing hashes working, and
// a sign-in with other parameters rehashes the password.
type Params struct {
	// Memory is in KiB.
	Memory uint32
	// Time is the number of iterations.
	Time uint32
	// Threads is the degree of parallelism.
	Threads uint8
}

// DefaultParams returns 19,456 KiB of memory, 2 iterations, and 1 thread:
// the configuration that the OWASP Password Storage Cheat Sheet names as
// its minimum for Argon2id.
func DefaultParams() Params { return Params{Memory: 19_456, Time: 2, Threads: 1} }

// Limits on parameters, new or stored.
const (
	maxMemory  = 1 << 20 // KiB: 1 GiB
	maxTime    = 16
	maxThreads = 16
	saltLen    = 16
	keyLen     = 32
	// Bounds on a stored salt and hash, so a tampered row can't make the
	// server allocate without bound.
	minStoredSalt, maxStoredSalt = 8, 64
	minStoredKey, maxStoredKey   = 16, 64
)

// owaspMinimum lists the OWASP cheat sheet's equal settings: at least
// Memory KiB with Time iterations.
var owaspMinimum = []Params{
	{Memory: 47_104, Time: 1},
	{Memory: 19_456, Time: 2},
	{Memory: 12_288, Time: 3},
	{Memory: 9_216, Time: 4},
	{Memory: 7_168, Time: 5},
}

// validate refuses parameters below every row of the OWASP table, or
// above the limits.
func (p Params) validate() error {
	if err := p.withinLimits(); err != nil {
		return err
	}
	for _, m := range owaspMinimum {
		if p.Time >= m.Time && p.Memory >= m.Memory {
			return nil
		}
	}
	return fmt.Errorf("%w: Argon2id parameters %+v are below the OWASP minimum", ErrConfig, p)
}

func (p Params) withinLimits() error {
	if p.Memory == 0 || p.Time == 0 || p.Threads == 0 || p.Memory > maxMemory || p.Time > maxTime || p.Threads > maxThreads {
		return fmt.Errorf("%w: Argon2id parameters %+v must be positive and at most 1 GiB, 16 iterations, and 16 threads", ErrConfig, p)
	}
	return nil
}

// phc is a parsed Argon2id PHC string.
type phc struct {
	params Params
	salt   []byte
	key    []byte
}

var b64 = base64.RawStdEncoding.Strict()

// hashPassword hashes password with p and a fresh 16-byte salt, and
// returns the PHC string.
func hashPassword(p Params, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: reading randomness: %w", err)
	}
	h := phc{params: p, salt: salt, key: argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, keyLen)}
	return h.String(), nil
}

// String returns h as $argon2id$v=19$m=…,t=…,p=…$salt$hash.
func (h phc) String() string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		h.params.Memory, h.params.Time, h.params.Threads, b64.EncodeToString(h.salt), b64.EncodeToString(h.key))
}

var errBadPHC = errors.New("password: stored hash isn't a valid Argon2id PHC string")

// parsePHC parses an Argon2id PHC string, refusing parameters, salts, and
// hashes beyond the limits, so it never allocates without bound.
func parsePHC(s string) (phc, error) {
	parts := strings.Split(s, "$")
	if len(s) > 512 || len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return phc{}, errBadPHC
	}
	params, ok := parseParams(parts[3])
	if !ok {
		return phc{}, errBadPHC
	}
	h := phc{params: params}
	if h.params.withinLimits() != nil {
		return phc{}, errBadPHC
	}
	var err error
	if h.salt, err = b64.DecodeString(parts[4]); err != nil || len(h.salt) < minStoredSalt || len(h.salt) > maxStoredSalt {
		return phc{}, errBadPHC
	}
	if h.key, err = b64.DecodeString(parts[5]); err != nil || len(h.key) < minStoredKey || len(h.key) > maxStoredKey {
		return phc{}, errBadPHC
	}
	return h, nil
}

// parseParams parses "m=…,t=…,p=…" in that order, without leading zeros.
func parseParams(s string) (Params, bool) {
	fields := strings.Split(s, ",")
	if len(fields) != 3 {
		return Params{}, false
	}
	var v [3]uint32
	for i, name := range []string{"m=", "t=", "p="} {
		digits, ok := strings.CutPrefix(fields[i], name)
		if !ok || digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return Params{}, false
		}
		n, err := strconv.ParseUint(digits, 10, 32)
		if err != nil {
			return Params{}, false
		}
		v[i] = uint32(n)
	}
	if v[2] > maxThreads {
		return Params{}, false
	}
	return Params{Memory: v[0], Time: v[1], Threads: uint8(v[2])}, true //nolint:gosec // G115: v[2] is at most maxThreads.
}

// matches reports whether password hashes to h, in constant time.
func (h phc) matches(password string) bool {
	got := argon2.IDKey([]byte(password), h.salt, h.params.Time, h.params.Memory, h.params.Threads, uint32(len(h.key))) //nolint:gosec // G115: len(h.key) is at most maxStoredKey.
	return subtle.ConstantTimeCompare(got, h.key) == 1
}

// current reports whether h uses p, a 16-byte salt, and a 32-byte hash,
// so it needs no rehash.
func (h phc) current(p Params) bool {
	return h.params == p && len(h.salt) == saltLen && len(h.key) == keyLen
}
