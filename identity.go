package auth

import (
	"context"
	"time"
)

// IdentityStore persists external identities: accounts at identity
// providers, such as Google or GitHub, linked to users. The federation
// package uses it. Implementations must make each method atomic, record
// events in the same transaction as the change, and pass
// storetest.RunIdentities.
//
// An identity is keyed by its issuer and subject, never by an email
// address, and belongs to at most one user.
type IdentityStore interface {
	// InsertIdentity links the identity r to r.User and appends ev in the
	// same transaction. It fails with ErrFactorExists when an identity with
	// the same issuer and subject is linked to any user, or, when first is
	// true, when r.User already has an identity, a passkey credential, a
	// recovery code, a TOTP factor, or an email address; that check is
	// atomic with the insert. So a sign-up hook can never attach an
	// identity to an account found by its email address.
	InsertIdentity(ctx context.Context, r IdentityRecord, first bool, ev Event) error

	// IdentityByKey returns the identity with the given issuer and subject,
	// or ErrNotFound.
	IdentityByKey(ctx context.Context, issuer, subject string) (IdentityRecord, error)

	// ListIdentities returns u's identities, oldest first.
	ListIdentities(ctx context.Context, u UserID) ([]IdentityRecord, error)

	// TouchIdentity records that the identity was used to sign in at at. It
	// never moves LastUsedAt backwards, and returns ErrNotFound for an
	// unknown identity. It is not audited: the session it starts is.
	TouchIdentity(ctx context.Context, issuer, subject string, at time.Time) error

	// DeleteIdentity unlinks u's identity with the given issuer and subject
	// and appends ev in the same transaction. It returns ErrNotFound when
	// the identity doesn't exist or belongs to another user.
	DeleteIdentity(ctx context.Context, u UserID, issuer, subject string, ev Event) error
}

// IdentityRecord is the stored form of an external identity linked to a
// user. It holds no email address, name, or token from the provider.
type IdentityRecord struct {
	// Issuer identifies the identity provider, for example
	// "https://accounts.google.com" or "https://github.com".
	Issuer string
	// Subject is the provider's stable identifier for the account, unique
	// within the issuer.
	Subject    string
	User       UserID
	CreatedAt  time.Time
	LastUsedAt time.Time
}

// Audit event kinds for external identities. Factor names the identity
// without its subject; see the federation package.
const (
	// EventIdentityLinked is an external identity linked to a user, by a
	// signed-in user or by an application's sign-up hook.
	EventIdentityLinked EventKind = "identity_linked"
	// EventIdentityUnlinked is an external identity removed from a user.
	EventIdentityUnlinked EventKind = "identity_unlinked"
)
