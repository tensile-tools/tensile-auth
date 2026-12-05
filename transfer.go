package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// TransferStore reads and writes every sign-in record, for export and
// import. See the export design in docs/design/export.md.
// Implementations must pass storetest.RunTransfer.
//
// The records hold credentials: password hashes, sealed TOTP secrets,
// and recovery code hashes. Only code that writes an encrypted export, or
// reads one, should call these methods; no HTTP route should.
type TransferStore interface {
	// ExportUsers calls fn once for each user who has an address, a
	// password, a passkey user handle or credential, a TOTP factor, a
	// recovery code, or an identity, in ascending byte order of the user
	// ID, inside one read-only snapshot, so records written while it runs
	// are either all seen or not seen. It stops at the first error from
	// fn and returns it.
	ExportUsers(ctx context.Context, fn func(UserExport) error) error
	// ExportAgents calls fn for each claimed agent, that is, each agent
	// with an owner, in ascending byte order of the agent ID, inside the
	// same kind of snapshot. Unclaimed agents are left out: they expire on
	// their own.
	ExportAgents(ctx context.Context, fn func(Agent) error) error
	// ImportUsers stores the users and agents of the import in one
	// transaction, and appends ev with Count set to the users stored.
	//
	// Without in.Merge, it returns [ErrTargetNotEmpty] and stores nothing
	// when the store has any address, password, passkey user handle or
	// credential, TOTP factor, recovery code, or identity, and returns
	// [ErrImportConflict] with the conflicts and stores nothing when any
	// record conflicts, for example two users of the import with the
	// same address.
	//
	// An agent is stored only when its owner is a user that this import
	// stores; any other agent is a conflict, [ConflictOwner].
	//
	// With in.Merge, it skips each user with a record that conflicts, and
	// each agent whose ID exists or whose owner it didn't store, and
	// reports them in
	// ImportResult.Skipped. A skipped user's records are all skipped: a
	// record is never overwritten or attached to another user.
	ImportUsers(ctx context.Context, in Import, ev Event) (ImportResult, error)
}

// UserExport is every sign-in record of one user, for [TransferStore].
// Slices are empty, and pointers nil, for records the user doesn't have.
type UserExport struct {
	User     UserID
	Email    *EmailRecord
	Password *PasswordRecord
	// Handle is the passkey user handle, or nil.
	Handle []byte
	// Credentials are ordered by ID, in ascending byte order.
	Credentials []CredentialRecord
	// TOTP holds the sealed secret, as the store holds it.
	TOTP *TOTPRecord
	// RecoveryCodes are the hashes of the unused codes, in ascending byte
	// order.
	RecoveryCodes [][32]byte
	// Identities are ordered by issuer, then subject, in ascending byte
	// order.
	Identities []IdentityRecord
}

// Import is what [TransferStore.ImportUsers] stores. Every record's User
// must equal its UserExport's User, and every agent's Owner must be set.
type Import struct {
	Users  []UserExport
	Agents []Agent
	// Merge skips conflicting records instead of refusing the import, and
	// allows a store that isn't empty.
	Merge bool
}

// ImportResult says what [TransferStore.ImportUsers] stored and skipped.
type ImportResult struct {
	// Users and Agents count what was stored.
	Users, Agents int
	// Skipped lists each conflict, in the order of the import: with Merge,
	// the records skipped; without it, the conflicts that refused the
	// import.
	Skipped []ImportConflict
}

// ImportConflict is a record that [TransferStore.ImportUsers] didn't
// store because one with the same key exists.
type ImportConflict struct {
	// User is the user skipped, or empty for an agent.
	User UserID
	// Agent is the agent skipped, or empty for a user.
	Agent AgentID
	// Record names what exists already: one of the Conflict constants.
	Record string
}

// What an [ImportConflict] collided with.
const (
	// ConflictUser means the user ID has a sign-in record already.
	ConflictUser = "user"
	// ConflictEmail means another user holds the address.
	ConflictEmail = "email"
	// ConflictHandle means another user holds the passkey user handle.
	ConflictHandle = "handle"
	// ConflictCredential means the passkey credential ID is registered.
	ConflictCredential = "credential"
	// ConflictRecoveryCode means another user holds a code with the same
	// hash.
	ConflictRecoveryCode = "recovery_code"
	// ConflictIdentity means the issuer and subject are linked already.
	ConflictIdentity = "identity"
	// ConflictAgent means the agent ID exists.
	ConflictAgent = "agent"
	// ConflictOwner means the agent's owner isn't a user that this import
	// stores: the owner is missing from the import, existed before it, or
	// was skipped. An import never attaches an agent to a user that existed
	// before it.
	ConflictOwner = "owner"
)

// Errors of [TransferStore.ImportUsers].
var (
	// ErrTargetNotEmpty means the store has sign-in records and the
	// import didn't set Merge.
	ErrTargetNotEmpty = errors.New("auth: the store has sign-in records; import into an empty store, or merge")
	// ErrImportConflict means a record in the import conflicts with a
	// stored one or with another in the import, and the import didn't
	// set Merge.
	ErrImportConflict = errors.New("auth: the import conflicts with stored records")
)

// Audit event kinds for export and import. An export records
// EventExportStarted before it writes the first byte and
// EventUsersExported after the last; an import records EventUsersImported
// in the same transaction as the rows. Count is the number of users.
const (
	EventExportStarted EventKind = "export_started"
	EventUsersExported EventKind = "users_exported"
	EventUsersImported EventKind = "users_imported"
)

// HasSignInRecord reports whether u has any record that
// [TransferStore.ExportUsers] exports.
func (u *UserExport) HasSignInRecord() bool {
	return u.Email != nil || u.Password != nil || len(u.Handle) > 0 || len(u.Credentials) > 0 ||
		u.TOTP != nil || len(u.RecoveryCodes) > 0 || len(u.Identities) > 0
}

// CheckImportedAgent applies the rules that [Service.CreateAgent] applies
// to an agent's name and scopes: a name of 1 to 100 printable bytes, and
// valid scopes, sorted and without duplicates, as the service stores
// them. An import calls it before storing an agent.
//
// It doesn't cap the scopes by the owner's: the library stores no scopes
// for a user, only for the sessions that [Service.CreateAgent] checks
// against. An imported agent gains nothing from wide scopes, because
// [Service.Delegate] grants a session only scopes that both the owner's
// session and the agent hold.
func CheckImportedAgent(a *Agent) error {
	if err := validateName(a.Name); err != nil {
		return err
	}
	scopes, err := normalizeScopes(a.Scopes)
	if err != nil {
		return err
	}
	if !slices.Equal(scopes, a.Scopes) && (len(scopes) > 0 || len(a.Scopes) > 0) {
		return fmt.Errorf("%w: agent scopes must be sorted and without duplicates", ErrInvalidInput)
	}
	return nil
}
