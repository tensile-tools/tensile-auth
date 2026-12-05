package auth

import (
	"context"
	"errors"
	"time"
)

// FactorStore persists sign-in factors: ceremony state, passkey user
// handles and credentials, recovery codes, and TOTP factors. Factor packages use it; services that
// only check tokens don't need it. Implementations must make each method
// atomic, and must pass storetest.RunFactors.
//
// Methods that take an Event append it to the audit log in the same
// transaction, as [Store] methods do.
type FactorStore interface {
	// PutCeremony stores the state of a ceremony that has begun. It returns
	// ErrConflict, and changes nothing, when a ceremony with c.ID exists,
	// even an expired one that hasn't been deleted yet: callers rely on it
	// as an atomic insert-if-absent.
	PutCeremony(ctx context.Context, c Ceremony) error

	// ConsumeCeremony deletes the ceremony with the given ID and one of
	// kinds, and returns it, in one operation, so a ceremony can be
	// finished at most once. It returns ErrNotFound when the ceremony is
	// missing, of another kind, or expired at now; an expired ceremony of
	// the right kind is deleted too, and a ceremony of another kind is
	// never touched, so a lookup in one flow can't destroy another's state.
	// kinds must not be empty.
	ConsumeCeremony(ctx context.Context, id [32]byte, now time.Time, kinds ...string) (Ceremony, error)

	// CeremonyByID returns the ceremony with id without consuming it, or
	// [ErrNotFound] when there is none or it expired at or before now.
	CeremonyByID(ctx context.Context, id [32]byte, now time.Time) (Ceremony, error)

	// UserHandle returns u's passkey user handle, storing fresh as the
	// handle when u has none yet. When fresh is nil, it only reads: it
	// returns ErrNotFound when u has no handle and stores nothing.
	UserHandle(ctx context.Context, u UserID, fresh []byte) ([]byte, error)

	// UserByHandle returns the user with handle h, or ErrNotFound.
	UserByHandle(ctx context.Context, h []byte) (UserID, error)

	// InsertCredential stores a new passkey credential. It fails with
	// ErrFactorExists when the credential ID is already registered, or,
	// when first is true, when the user already has a passkey, recovery
	// codes, or a TOTP factor; that check is atomic with the insert. A
	// linked external identity, an address, and a password don't count, so
	// an account that signs in only through a provider or with a password
	// can add its first passkey.
	InsertCredential(ctx context.Context, c CredentialRecord, first bool, ev Event) error

	// CredentialByID returns the credential with the given ID, or
	// ErrNotFound.
	CredentialByID(ctx context.Context, id []byte) (CredentialRecord, error)

	// ListCredentials returns u's credentials, oldest first.
	ListCredentials(ctx context.Context, u UserID) ([]CredentialRecord, error)

	// UpdateCredentialUse replaces the credential's sign count, backup
	// state, last use, clone warning, and data with those of c, but only
	// if its sign count still equals prevCount (compare-and-swap);
	// otherwise it returns ErrConflict. It records ev when ev is non-nil.
	UpdateCredentialUse(ctx context.Context, id []byte, prevCount uint32, c CredentialRecord, ev *Event) error

	// DeleteCredential deletes u's credential with the given ID, or
	// returns ErrNotFound.
	DeleteCredential(ctx context.Context, u UserID, id []byte, ev Event) error

	// RenameCredential sets the name of u's credential id and appends ev
	// in the same transaction, or returns ErrNotFound when u has no such
	// credential.
	RenameCredential(ctx context.Context, u UserID, id []byte, name string, ev Event) error

	// ReplaceRecoveryCodes replaces u's recovery codes with the given
	// hashes, deleting the old set in the same transaction.
	ReplaceRecoveryCodes(ctx context.Context, u UserID, hashes [][32]byte, ev Event) error

	// ConsumeRecoveryCode deletes the recovery code with hash h in one
	// operation, so a code works at most once, and returns its user and how
	// many codes the user has left. It returns ErrNotFound for an unknown
	// or used code. The stored event gets User set to the code's user.
	ConsumeRecoveryCode(ctx context.Context, h [32]byte, ev Event) (UserID, int, error)

	// RecoveryCodeOwner returns the user whose unused recovery code has
	// hash h, without spending it, or [ErrNotFound].
	RecoveryCodeOwner(ctx context.Context, h [32]byte) (UserID, error)

	// CountRecoveryCodes returns how many unused recovery codes u has.
	CountRecoveryCodes(ctx context.Context, u UserID) (int, error)

	// PutTOTP stores u's TOTP factor, replacing an existing one only if it
	// is unconfirmed or locked; otherwise it returns ErrFactorExists.
	PutTOTP(ctx context.Context, f TOTPRecord) error

	// TOTP returns u's TOTP factor, or ErrNotFound.
	TOTP(ctx context.Context, u UserID) (TOTPRecord, error)

	// AdvanceTOTP records that a code for step was accepted: it sets
	// LastStep to step, resets Failures, sets ConfirmedAt to at if unset,
	// and replaces Sealed when sealed is non-nil. It does so only if step is
	// greater than LastStep and the factor isn't locked (compare-and-set);
	// otherwise it returns ErrConflict, or ErrNotFound when there is no
	// factor. It records ev when ev is non-nil.
	AdvanceTOTP(ctx context.Context, u UserID, step int64, at time.Time, sealed []byte, ev *Event) error

	// FailTOTP counts a failed code and locks the factor at the given time
	// once Failures reaches limit, in one operation. It records lockEv only
	// when this call locks the factor, and returns the new failure count
	// and whether the factor is locked.
	FailTOTP(ctx context.Context, u UserID, limit int, at time.Time, lockEv Event) (failures int, locked bool, err error)

	// DeleteTOTP deletes u's TOTP factor, or returns ErrNotFound.
	DeleteTOTP(ctx context.Context, u UserID, ev Event) error

	// DeleteUserFactors deletes every factor of u and its user handle, for
	// account erasure, u's external identities when the store is also an
	// [IdentityStore], and u's address and password when the store is also
	// an [EmailStore]. Audit events are kept.
	DeleteUserFactors(ctx context.Context, u UserID, ev Event) error

	// DeleteExpiredCeremonies deletes ceremonies that expired before the
	// given time and returns how many were deleted.
	DeleteExpiredCeremonies(ctx context.Context, before time.Time) (int, error)
}

// Errors returned by factor stores and factor packages.
var (
	// ErrFactorExists means the credential is already registered, or the
	// user already has a factor where only a first one is allowed.
	ErrFactorExists = errors.New("auth: factor already exists")
	// ErrConflict means a compare-and-swap lost to a concurrent update.
	ErrConflict = errors.New("auth: concurrent update")
	// ErrStepUpRequired means the operation needs a human session that
	// authenticated recently. Send the user through step-up and retry.
	ErrStepUpRequired = errors.New("auth: a recently authenticated human session is required")
	// ErrStrongerFactorRequired means the session is recent, but a
	// recovery code is its only factor: see [Principal.RecoveryOnly].
	// Stepping up with another recovery code doesn't help. Send the user
	// to add a passkey, or to step up with a passkey or TOTP, and retry. It
	// also matches [ErrStepUpRequired], so callers that only check that
	// error keep working.
	ErrStrongerFactorRequired error = strongerFactorError{}
)

type strongerFactorError struct{}

func (strongerFactorError) Error() string {
	return "auth: a factor stronger than a recovery code is required"
}

func (strongerFactorError) Is(target error) bool { return target == ErrStepUpRequired }

// Ceremony is the server-side state of a sign-in or enrolment ceremony
// between its begin and finish steps.
type Ceremony struct {
	// ID is the SHA-256 of the ceremony's challenge, so the finish step can
	// find it from the client's response alone.
	ID   [32]byte
	Kind string
	// User is set for ceremonies that start from a known user, such as a
	// registration or a step-up.
	User UserID
	// Binding ties a ceremony to the browser that began it, for example a
	// session ID or an application nonce.
	Binding   string
	Data      []byte
	ExpiresAt time.Time
}

// CredentialRecord is the stored form of a passkey credential. Only the
// fields the library queries are columns; Data holds the rest as the
// passkey package encodes it.
type CredentialRecord struct {
	ID             []byte
	User           UserID
	Name           string
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
	PRF            bool
	CreatedAt      time.Time
	LastUsedAt     time.Time
	CloneWarnedAt  time.Time // zero unless a sign-count regression was seen
	Data           []byte
}

// TOTPRecord is the stored form of a TOTP factor. Sealed is the encrypted
// secret; the library never stores it in plain text.
type TOTPRecord struct {
	User        UserID
	Sealed      []byte
	LastStep    int64
	Failures    int
	CreatedAt   time.Time
	ConfirmedAt time.Time // zero until the first correct code
	DisabledAt  time.Time // zero unless locked after too many failures
}

// Audit event kinds for factors.
const (
	EventPasskeyAdded          EventKind = "passkey_added"
	EventPasskeyRenamed        EventKind = "passkey_renamed"
	EventPasskeyRemoved        EventKind = "passkey_removed"
	EventPasskeyCloneSuspected EventKind = "passkey_clone_suspected" //nolint:gosec // G101: an event name, not a credential
	EventPasskeyBackupChanged  EventKind = "passkey_backup_changed"
	EventFactorsDeleted        EventKind = "factors_deleted"
	EventRecoveryCodesCreated  EventKind = "recovery_codes_generated"
	EventRecoveryCodeUsed      EventKind = "recovery_code_used"
	EventTOTPEnrolled          EventKind = "totp_enrolled"
	EventTOTPRemoved           EventKind = "totp_removed"
	EventTOTPLocked            EventKind = "totp_locked"
)
