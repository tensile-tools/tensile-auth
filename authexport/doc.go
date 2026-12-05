// Package authexport writes and reads the export format: every sign-in
// record of an install in one age-encrypted JSON Lines file, so people
// can leave for another install or another product, or move between
// store kinds, and sign in there as the same user.
//
// [Export] reads a store through auth.TransferStore and writes the file.
// It is always encrypted with age (filippo.io/age): to recipients' public
// keys, or to a passphrase from [NewPassphrase], so `age -d` opens it.
// TOTP secrets leave in the clear inside the encrypted file, because a
// sealed secret is useless without the key ring. Sessions, tokens, the
// audit log, unconfirmed TOTP factors, and unclaimed agents stay behind.
//
// [Import] checks every line, seals TOTP secrets under the target's key
// ring, and stores every record in one transaction, or nothing. It
// refuses a target that has sign-in records unless it merges, a file for
// another passkey relying party unless it drops passkeys, an unknown
// major version or line type, a file without its end line or with counts
// that differ, a password hash that the password package doesn't verify,
// and two users with one address.
//
// [ReadAuth0], [ReadClerk], and [ReadSupabase] read other products'
// export files into a [Plan], which [Plan.Import] stores the same way.
// They keep each source's user ID unless SourceOptions.MintIDs is set,
// carry addresses, bcrypt password hashes, and Google and GitHub
// identities, skip blocked users and users who share an address, and
// stop at a column or field they don't know instead of guessing.
//
// No HTTP route calls this package: run it from the command line, where
// the operator can read every row already. See docs/design/export.md.
package authexport
