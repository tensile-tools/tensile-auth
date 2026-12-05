// Package emailcode issues and redeems single-use codes that an
// application sends by email, for example to confirm an address or reset
// a password. It knows nothing about passwords.
//
// A code is a token of kind token.KindEmailCode in the library's token
// format: the brand, "e_", 43 base62 characters from crypto/rand (about
// 256 bits), and a 6-character checksum, so a mistyped code is refused
// before any store read and secret scanners recognize a leaked one. It is
// stored only as the SHA-256 of the token, as the ID of an
// [auth.Ceremony]: with 256 bits, a plain hash meets OWASP ASVS 5.0
// requirement 6.5.2. A code works once, only for its kind, and for at
// most [MaxTTL], or [MaxProofTTL] for a code that proves possession, such
// as a password reset.
//
// When the flow started on a device that can show it was the starter, for
// example with a cookie or a session, the same email also carries a typed
// code: 8 characters from Crockford base32 (40 bits), shown as ABCD-EFGH.
// A typed code works only on that device, only once, and dies after
// [MaxTries] wrong guesses. With fewer than 112 bits, it is stored as an
// Argon2id hash with a 16-byte random salt (ASVS 6.5.2). Redeeming it
// spends the link too, so the email works once either way.
//
// A code is never a factor: nothing here returns an [auth.Proof].
package emailcode

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/token"
)

// MaxTTL is the longest a code lives: 72 hours, for a code that confirms
// an address and proves nothing else.
const MaxTTL = 72 * time.Hour

// MaxProofTTL is the longest a code lives when it proves possession, such
// as a password reset code: ASVS 6.5.5 caps out-of-band codes at 10
// minutes.
const MaxProofTTL = 10 * time.Minute

// MaxTries is how many wrong guesses a typed code survives: the fifth
// wrong guess deletes it (ASVS 6.6.3). The link in the same email keeps
// working.
const MaxTries = 5

// TypedLen is the length of a typed code without its dash.
const TypedLen = 8

// kindTyped is the kind of the ceremony that holds a typed code.
const kindTyped = "emailcode.typed"

// crockford is the Crockford base32 alphabet: no I, L, O, or U.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Params are the Argon2id parameters of a typed code's hash.
type Params struct {
	Memory uint32 `json:"m"` // KiB
	Time   uint32 `json:"t"`
}

// DefaultParams are the lightest row of the OWASP Password Storage Cheat
// Sheet's table of equal Argon2id settings: 7,168 KiB and 5 iterations,
// with 1 thread. A typed code lives at most a day or two and dies after
// MaxTries guesses, so the hash only has to outlast an offline search of
// 2^40 codes for the code's lifetime, and the low memory keeps many
// concurrent sign-ups cheap.
var DefaultParams = Params{Memory: 7168, Time: 5}

// Limits on stored parameters, so a tampered row can't make the server
// allocate without bound.
const (
	maxMemory = 64 * 1024
	maxTime   = 16
)

// Spec describes a code to issue.
type Spec struct {
	// Kind binds the code to its purpose, for example "password.reset".
	Kind string
	// User binds the code to its user, or is empty.
	User auth.UserID
	// Binding ties the code to the browser that asked for it, or is empty.
	Binding string
	// Data binds the code to the rest of what it confirms.
	Data []byte
	// TTL is how long the code lives: more than 0 and at most MaxTTL, or
	// MaxProofTTL when Proves is set.
	TTL time.Duration
	// Proves is true for a code that proves possession of the mailbox to
	// change a credential, such as a password reset code.
	Proves bool
	// Device, when not empty, adds a typed code that works only when the
	// same Device is presented: a secret that only the device that started
	// the flow holds, such as a cookie value or a session ID. A later
	// typed code for the same Device replaces an earlier one; the earlier
	// link keeps working.
	Device string
	// Params hash the typed code; zero means DefaultParams.
	Params Params
}

// Issued is a code that Issue stored.
type Issued struct {
	// Token is the link code: put it in the URL fragment of a link.
	Token string
	// Code is the typed code, formatted as ABCD-EFGH, or empty when
	// Spec.Device was empty.
	Code string
	// ExpiresAt is when both stop working.
	ExpiresAt time.Time
}

// Code is a code that Peek or Redeem found.
type Code struct {
	Kind      string
	User      auth.UserID
	Binding   string
	Data      []byte
	ExpiresAt time.Time
	// link is the ID of the link code's ceremony, for Spend.
	link [32]byte
}

// ErrInvalid means the code is malformed, unknown, used, expired, or of
// another kind. Every cause returns this error.
var ErrInvalid = errors.New("emailcode: invalid code")

// Issue stores a new code for s and returns it and when it expires. Send
// the code to the person; it is never stored. With s.Device set, Issue
// also stores a typed code, which costs one Argon2id computation.
func Issue(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, s Spec) (Issued, error) {
	ceiling := MaxTTL
	if s.Proves {
		ceiling = MaxProofTTL
	}
	if s.Kind == "" || s.Kind == kindTyped {
		return Issued{}, fmt.Errorf("%w: an email code needs a kind", auth.ErrInvalidInput)
	}
	if s.TTL <= 0 || s.TTL > ceiling {
		return Issued{}, fmt.Errorf("%w: this email code lives more than 0 and at most %v", auth.ErrInvalidInput, ceiling)
	}
	params := s.Params
	if params == (Params{}) {
		params = DefaultParams
	}
	if !params.valid() {
		return Issued{}, fmt.Errorf("%w: typed code parameters out of range", auth.ErrInvalidInput)
	}
	raw, err := token.Generate(rand.Reader, rt.Brand(), token.KindEmailCode)
	if err != nil {
		return Issued{}, err
	}
	out := Issued{Token: raw, ExpiresAt: rt.Now().Add(s.TTL)}
	link := token.Hash(raw)
	c := auth.Ceremony{ID: link, Kind: s.Kind, User: s.User, Binding: s.Binding, Data: s.Data, ExpiresAt: out.ExpiresAt}
	if err = fs.PutCeremony(ctx, c); err != nil {
		return Issued{}, fmt.Errorf("emailcode: storing a code: %w", err)
	}
	if s.Device == "" {
		return out, nil
	}
	plain, typed, err := newTyped(s.Kind, link, params)
	if err != nil {
		return Issued{}, err
	}
	if perr := putTyped(ctx, rt, fs, s, typed, out.ExpiresAt); perr != nil {
		return Issued{}, perr
	}
	out.Code = FormatTyped(plain)
	return out, nil
}

// putTyped stores a typed code's ceremony for s.Device, replacing an
// earlier one.
func putTyped(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, s Spec, t typedData, expiresAt time.Time) error {
	data, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("emailcode: encoding a typed code: %w", err)
	}
	c := auth.Ceremony{ID: typedID(s.Device), Kind: kindTyped, User: s.User, Data: data, ExpiresAt: expiresAt}
	for range 2 {
		if _, cerr := fs.ConsumeCeremony(ctx, c.ID, rt.Now(), kindTyped); cerr != nil && !errors.Is(cerr, auth.ErrNotFound) {
			return fmt.Errorf("emailcode: replacing a typed code: %w", cerr)
		}
		err = fs.PutCeremony(ctx, c)
		if !errors.Is(err, auth.ErrConflict) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("emailcode: storing a typed code: %w", err)
	}
	return nil
}

// Peek returns the code raw names, without spending it, when it is one of
// kinds and hasn't expired. It returns ErrInvalid otherwise, and a store
// error as it is.
func Peek(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, raw string, kinds ...string) (Code, error) {
	id, ok := parse(rt, raw, kinds)
	if !ok {
		return Code{}, ErrInvalid
	}
	c, err := fs.CeremonyByID(ctx, id, rt.Now())
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return Code{}, ErrInvalid
	case err != nil:
		return Code{}, fmt.Errorf("emailcode: reading a code: %w", err)
	case !slices.Contains(kinds, c.Kind):
		return Code{}, ErrInvalid
	}
	return codeOf(id, &c), nil
}

// Redeem spends the code raw names and returns it, in one store operation,
// when it is one of kinds and hasn't expired, so a code works at most
// once, even under concurrency. It returns ErrInvalid otherwise, and a
// store error as it is.
func Redeem(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, raw string, kinds ...string) (Code, error) {
	id, ok := parse(rt, raw, kinds)
	if !ok {
		return Code{}, ErrInvalid
	}
	c, err := fs.ConsumeCeremony(ctx, id, rt.Now(), kinds...)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return Code{}, ErrInvalid
	case err != nil:
		return Code{}, fmt.Errorf("emailcode: redeeming a code: %w", err)
	}
	return codeOf(id, &c), nil
}

// PeekTyped returns the code that device's typed code came with, without
// spending it, when typed matches, the code is one of kinds, and it hasn't
// expired. Pass the result to Spend. A wrong guess counts toward
// MaxTries, and the last one deletes the typed code. A typed code of
// another kind counts nothing. Every failure is ErrInvalid; a store error
// returns as it is. It costs at most one Argon2id computation.
//
// Each guess takes the typed code out of the store and puts it back, so
// concurrent guesses can't exceed MaxTries: a guess that finds nothing
// fails.
func PeekTyped(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, typed, device string, kinds ...string) (Code, error) {
	plain, ok := ParseTyped(typed)
	if !ok || device == "" || len(kinds) == 0 || slices.Contains(kinds, "") {
		return Code{}, ErrInvalid
	}
	now := rt.Now()
	c, t, err := takeTyped(ctx, fs, device, now)
	if err != nil {
		return Code{}, err
	}
	if !slices.Contains(kinds, t.Kind) {
		putBack(ctx, fs, &c, &t)
		return Code{}, ErrInvalid
	}
	if subtle.ConstantTimeCompare(t.Params.key(plain, t.Salt), t.Hash) != 1 {
		t.Tries++
		if t.Tries < MaxTries {
			putBack(ctx, fs, &c, &t)
		}
		return Code{}, ErrInvalid
	}
	putBack(ctx, fs, &c, &t)
	link, err := hex.DecodeString(t.Link)
	if err != nil || len(link) != sha256.Size {
		return Code{}, errUndecodable
	}
	id := [32]byte(link)
	lc, err := fs.CeremonyByID(ctx, id, now)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return Code{}, ErrInvalid
	case err != nil:
		return Code{}, fmt.Errorf("emailcode: reading a code: %w", err)
	case !slices.Contains(kinds, lc.Kind):
		return Code{}, ErrInvalid
	}
	return codeOf(id, &lc), nil
}

// RedeemTyped is PeekTyped followed by Spend.
func RedeemTyped(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, typed, device string, kinds ...string) (Code, error) {
	c, err := PeekTyped(ctx, rt, fs, typed, device, kinds...)
	if err != nil {
		return Code{}, err
	}
	return Spend(ctx, rt, fs, c, kinds...)
}

// Spend spends a code that Peek or PeekTyped returned, in one store
// operation, so it works at most once, even under concurrency. It
// returns the code as stored, ErrInvalid when it was spent or expired in
// the meantime or isn't one of kinds, and a store error as it is.
func Spend(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, c Code, kinds ...string) (Code, error) {
	if c.link == ([32]byte{}) || len(kinds) == 0 || slices.Contains(kinds, "") {
		return Code{}, ErrInvalid
	}
	lc, err := fs.ConsumeCeremony(ctx, c.link, rt.Now(), kinds...)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return Code{}, ErrInvalid
	case err != nil:
		return Code{}, fmt.Errorf("emailcode: redeeming a code: %w", err)
	}
	return codeOf(c.link, &lc), nil
}

var errUndecodable = errors.New("emailcode: a stored typed code doesn't decode")

// takeTyped removes the typed code that device holds from the store and
// decodes it.
func takeTyped(ctx context.Context, fs auth.FactorStore, device string, now time.Time) (auth.Ceremony, typedData, error) {
	c, err := fs.ConsumeCeremony(ctx, typedID(device), now, kindTyped)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return c, typedData{}, ErrInvalid
	case err != nil:
		return c, typedData{}, fmt.Errorf("emailcode: reading a typed code: %w", err)
	}
	var t typedData
	if err = json.Unmarshal(c.Data, &t); err != nil || !t.Params.valid() || len(t.Salt) != saltLen || len(t.Hash) != keyLen {
		return c, t, errUndecodable
	}
	return c, t, nil
}

// putBack stores a typed code again after a guess. A conflict means a
// newer code for the device replaced it, which is fine.
func putBack(ctx context.Context, fs auth.FactorStore, c *auth.Ceremony, t *typedData) {
	data, err := json.Marshal(t)
	if err != nil {
		return
	}
	c.Data = data
	_ = fs.PutCeremony(ctx, *c) //nolint:errcheck // a failure only ends the typed code early, which fails closed.
}

// IsTyped reports whether raw has the form of a typed code rather than a
// link code.
func IsTyped(raw string) bool {
	_, ok := ParseTyped(raw)
	return ok
}

// ParseTyped returns the canonical form of a typed code: 8 characters of
// Crockford base32 in upper case. It ignores case, spaces, and dashes,
// and reads O as 0 and I and L as 1. It returns false for anything else.
func ParseTyped(raw string) (string, bool) {
	if len(raw) > 4*TypedLen {
		return "", false
	}
	var b strings.Builder
	for _, r := range raw {
		switch r {
		case ' ', '-':
			continue
		case 'o', 'O':
			r = '0'
		case 'i', 'I', 'l', 'L':
			r = '1'
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if r > 0x7f || !strings.ContainsRune(crockford, r) || b.Len() == TypedLen {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != TypedLen {
		return "", false
	}
	return b.String(), true
}

// FormatTyped shows a canonical typed code as ABCD-EFGH.
func FormatTyped(plain string) string {
	if len(plain) != TypedLen {
		return plain
	}
	return plain[:TypedLen/2] + "-" + plain[TypedLen/2:]
}

const (
	saltLen = 16
	keyLen  = 32
)

// typedData is what a typed code's ceremony holds.
type typedData struct {
	Kind   string `json:"k"`
	Link   string `json:"l"` // the hex ID of the link code's ceremony
	Salt   []byte `json:"s"`
	Hash   []byte `json:"h"`
	Params Params `json:"p"`
	Tries  int    `json:"n,omitempty"`
}

// newTyped makes a random typed code and its stored form.
func newTyped(kind string, link [32]byte, params Params) (string, typedData, error) {
	var random [5]byte // 40 bits: 8 characters of 5 bits
	salt := make([]byte, saltLen)
	if _, err := rand.Read(random[:]); err != nil {
		return "", typedData{}, fmt.Errorf("emailcode: reading randomness: %w", err)
	}
	if _, err := rand.Read(salt); err != nil {
		return "", typedData{}, fmt.Errorf("emailcode: reading randomness: %w", err)
	}
	bits := uint64(random[0])<<32 | uint64(random[1])<<24 | uint64(random[2])<<16 | uint64(random[3])<<8 | uint64(random[4])
	var b [TypedLen]byte
	for i := TypedLen - 1; i >= 0; i-- {
		b[i] = crockford[bits&31]
		bits >>= 5
	}
	plain := string(b[:])
	return plain, typedData{Kind: kind, Link: hex.EncodeToString(link[:]), Salt: salt, Hash: params.key(plain, salt), Params: params}, nil
}

func (p Params) valid() bool {
	return p.Memory >= 8 && p.Memory <= maxMemory && p.Time >= 1 && p.Time <= maxTime
}

func (p Params) key(plain string, salt []byte) []byte {
	return argon2.IDKey([]byte(plain), salt, p.Time, p.Memory, 1, keyLen)
}

// typedID is the ceremony ID of the typed code that device holds.
func typedID(device string) [32]byte {
	return sha256.Sum256([]byte("emailcode typed\x00" + device))
}

// parse checks raw's format and returns its ceremony ID.
func parse(rt auth.Runtime, raw string, kinds []string) ([32]byte, bool) {
	if len(kinds) == 0 || slices.Contains(kinds, "") {
		return [32]byte{}, false
	}
	if kind, err := token.Parse(raw, rt.Brand()); err != nil || kind != token.KindEmailCode {
		return [32]byte{}, false
	}
	return token.Hash(raw), true
}

func codeOf(id [32]byte, c *auth.Ceremony) Code {
	return Code{Kind: c.Kind, User: c.User, Binding: c.Binding, Data: c.Data, ExpiresAt: c.ExpiresAt, link: id}
}
