package authexport

import (
	"errors"
	"fmt"
)

// Errors of [Export]. Each is a refusal: the export writes nothing after
// it, and the caller deletes the incomplete output.
var (
	// ErrNoRecipient means Options.Recipients is empty. An export is
	// always encrypted.
	ErrNoRecipient = errors.New("authexport: an export needs at least one age recipient; there is no plaintext export")
	// ErrClassicRecipient means a recipient isn't post-quantum: a classic
	// X25519, SSH, or plugin key, or any recipient that age doesn't label
	// "postquantum". An export holds password hashes and secrets that
	// must stay confidential for years, so it accepts only hybrid
	// post-quantum recipients (age1pq1…) and passphrases.
	ErrClassicRecipient = errors.New("authexport: a recipient isn't post-quantum; use a hybrid key (age1pq1…) from age-keygen 1.4 or later, or a passphrase")
	// ErrFileExists means the output file exists. An export never
	// overwrites a file.
	ErrFileExists = errors.New("authexport: the output file exists; an export never overwrites a file")
	// ErrTOTPKeys means the TOTP key ring is missing or invalid, or a
	// stored TOTP secret doesn't open with it. Set Options.SkipTOTP to
	// leave TOTP factors out; those people enroll again.
	ErrTOTPKeys = errors.New("authexport: TOTP secrets don't open with the key ring")
)

// Errors of [Import]. Each refuses the whole file: nothing is stored.
var (
	// ErrFormat means the file isn't a valid export: an unknown major
	// version or line type, a line over 1 MiB, a missing header or end
	// line, counts that differ from the lines read, or a field that
	// doesn't parse.
	ErrFormat = errors.New("authexport: the file isn't a valid export")
	// ErrRPID means the export's relying party ID differs from the
	// target's, so its passkeys can't work there. Set
	// ImportOptions.DropPasskeys to import without them.
	ErrRPID = errors.New("authexport: the export's relying party ID differs from the target's")
	// ErrPasswordHash means a password hash doesn't parse, exceeds the
	// limits of the password package, or is bcrypt while
	// ImportOptions.AcceptBcrypt is off.
	ErrPasswordHash = errors.New("authexport: a password hash isn't one the password package verifies")
	// ErrAgentOwner means an agent's owner isn't a user in the same file.
	// An import never attaches an agent to a user who existed before it.
	ErrAgentOwner = errors.New("authexport: an agent's owner isn't a user in the file")
	// ErrSharedAddress means two users in the file have the same
	// normalized address. The import never picks one.
	ErrSharedAddress = errors.New("authexport: two users in the file share an address")
)

func formatErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, args...)...)
}

// Errors of [ReadAuth0], [ReadClerk], and [ReadSupabase]. Each refuses
// the whole source: nothing is stored.
var (
	// ErrSourceFormat means a source file doesn't parse: a row or line
	// that isn't CSV or JSON, a required column or field that is missing,
	// a value of the wrong kind, or a user ID that appears twice.
	ErrSourceFormat = errors.New("authexport: the source file doesn't parse")
	// ErrUnknownField means a source file has a column or field that the
	// reader doesn't know. The reader stops instead of guessing what it
	// holds; see the leaving guide in docs/export.md.
	ErrUnknownField = errors.New("authexport: the source file has a column or field that this reader doesn't know")
)

func sourceErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrSourceFormat}, args...)...)
}
