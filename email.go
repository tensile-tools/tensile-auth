package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// EmailStore persists the email address each user signs in with, and the
// user's password hash. The password package uses it. The library still
// owns no users: it stores only which address signs in as which user. An
// address belongs to at most one user, a user has at most one address,
// and a password exists only for a user with an address.
//
// Implementations must make each method one atomic statement or
// transaction, append its events in the same transaction, append nothing
// when it fails, and pass storetest.RunEmails.
type EmailStore interface {
	// ClaimEmail gives c.Record.Key to c.Record.User. The checks run in
	// this order.
	//
	//  1. First: when c.First is set, it fails with ErrFactorExists if the
	//     user has an address, a password, an identity, a passkey
	//     credential, a recovery code, or a TOTP factor.
	//  2. Holder: when another user holds the key verified, it fails with
	//     ErrFactorExists. When another user holds it unverified, it fails
	//     with ErrFactorExists if c.Record.VerifiedAt is zero; otherwise it
	//     deletes that user's address and password and appends c.Released
	//     with User set to that user. When c.Record.User holds the key
	//     already, it updates Address, and sets VerifiedAt if
	//     c.Record.VerifiedAt is set and the stored one is zero.
	//  3. Own address: when c.Record.User holds another address, it
	//     deletes it if c.Replace is set, and fails with ErrFactorExists
	//     otherwise. The password stays.
	//  4. Write: it inserts the row; when c.Hash isn't empty, it sets the
	//     password to c.Hash with Version one more than before, or 1, and
	//     ChangedAt set to c.At; then it appends c.Events.
	ClaimEmail(ctx context.Context, c EmailClaim) error

	// EmailByUser returns u's address, or ErrNotFound.
	EmailByUser(ctx context.Context, u UserID) (EmailRecord, error)

	// PasswordByEmail returns the address with the given key and its
	// user's password, in one statement. It returns ErrNotFound when no
	// user holds the key, and a zero PasswordRecord when the user has no
	// password.
	PasswordByEmail(ctx context.Context, key string) (EmailRecord, PasswordRecord, error)

	// Password returns u's password record, or ErrNotFound.
	Password(ctx context.Context, u UserID) (PasswordRecord, error)

	// VerifyEmail sets VerifiedAt to at and appends ev, only when u holds
	// key unverified. It returns nil without an event when the address is
	// verified already, and ErrNotFound when u doesn't hold key. No method
	// clears VerifiedAt.
	VerifyEmail(ctx context.Context, u UserID, key string, at time.Time, ev Event) error

	// SetPassword sets set.User's password by compare-and-set on Version.
	// When set.Want is 0, the user must have no password, and the password
	// gets Version 1. Otherwise the stored Version must equal set.Want,
	// and becomes set.Want+1. A mismatch returns ErrConflict. When the user
	// has no address, or set.Key is set and the user doesn't hold it with
	// VerifiedAt set, it returns ErrNotFound.
	SetPassword(ctx context.Context, set PasswordSet, ev Event) error

	// RehashPassword replaces u's hash only when the stored hash equals
	// old; otherwise it returns ErrConflict, or ErrNotFound when u has no
	// password. Version and ChangedAt don't change. It isn't audited: the
	// password didn't change.
	RehashPassword(ctx context.Context, u UserID, old, hash string) error

	// DeletePassword deletes u's password and keeps the address. It
	// returns ErrNotFound when there is none.
	DeletePassword(ctx context.Context, u UserID, ev Event) error

	// DeleteEmail deletes u's address and password. It returns
	// ErrNotFound when u has no address.
	DeleteEmail(ctx context.Context, u UserID, ev Event) error
}

// EmailRecord is the stored form of a user's email address.
type EmailRecord struct {
	// Key is the normalized address, unique across users.
	Key string
	// Address is the address as the person entered it, for delivery.
	Address string
	// User holds the address. A user has at most one address.
	User      UserID
	CreatedAt time.Time
	// VerifiedAt is when the holder proved control of the mailbox, or zero.
	VerifiedAt time.Time
}

// Verified reports whether the address is confirmed.
func (r EmailRecord) Verified() bool { return !r.VerifiedAt.IsZero() }

// PasswordRecord is the stored form of a user's password.
type PasswordRecord struct {
	User UserID
	// Hash is a PHC string, opaque to the store. The library never stores
	// a password.
	Hash string
	// Version is 1 for the first password; each SetPassword adds 1.
	Version   int64
	ChangedAt time.Time
}

// EmailClaim is the input to [EmailStore.ClaimEmail].
type EmailClaim struct {
	Record EmailRecord
	// Hash, when not empty, becomes Record.User's password.
	Hash string
	// At is the ChangedAt of that password.
	At time.Time
	// First makes the claim fail when the user has any sign-in method.
	First bool
	// Replace lets the claim replace the user's other address.
	Replace bool
	// Events are appended when the claim succeeds.
	Events []Event
	// Released is appended, with User set to the evicted user, when the
	// claim evicts an unverified holder.
	Released Event
}

// PasswordSet is the input to [EmailStore.SetPassword].
type PasswordSet struct {
	User UserID
	Hash string
	// Want is the Version the stored password must have; 0 means none.
	Want int64
	// Key, when set, must be User's address, verified.
	Key string
	At  time.Time
}

// EmailLabel names an address in the audit log without revealing it:
// "email:" followed by 16 hexadecimal digits, the first 8 bytes of the
// SHA-256 of the normalized address.
func EmailLabel(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "email:" + hex.EncodeToString(sum[:8])
}

// PasswordInvalid is the hash that marks a password an administrator
// invalidated. It matches no password.
const PasswordInvalid = "!"

// Audit event kinds for addresses and passwords. Stores append them in the
// same transaction as the change. Factor holds an address label from
// [EmailLabel], or "password"; no event holds an address, a password, a
// hash, or a code.
const (
	// EventEmailAdded is an address a user didn't have before.
	EventEmailAdded EventKind = "email_added"
	// EventEmailVerified is an address confirmed by its mailbox.
	EventEmailVerified EventKind = "email_verified"
	// EventEmailChanged is an address that replaced the user's old one.
	EventEmailChanged EventKind = "email_changed"
	// EventEmailReleased is an unverified address taken from its holder by
	// a verified claim. User is the evicted user.
	EventEmailReleased EventKind = "email_released"
	// EventEmailRemoved is an address deleted with its password.
	EventEmailRemoved EventKind = "email_removed"
	// EventPasswordSet is a user's first password.
	EventPasswordSet EventKind = "password_set"
	// EventPasswordChanged is a password changed by its user.
	EventPasswordChanged EventKind = "password_changed"
	// EventPasswordReset is a password set with a reset code.
	EventPasswordReset EventKind = "password_reset"
	// EventPasswordInvalidated is a password an administrator invalidated.
	EventPasswordInvalidated EventKind = "password_invalidated"
	// EventPasswordRemoved is a password deleted, by its user or by
	// [Service.UndoRecovery].
	EventPasswordRemoved EventKind = "password_removed"
	// EventPasswordResetRequested is a reset code sent to a known account.
	// It describes no change, so it is recorded with [Store.RecordEvent].
	EventPasswordResetRequested EventKind = "password_reset_requested"
	// EventEmailChangeRequested is a confirmation code sent to a new
	// address. It describes no change.
	EventEmailChangeRequested EventKind = "email_change_requested"
)
