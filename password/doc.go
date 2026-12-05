// Package password signs humans in with an email address and a password,
// held to OWASP ASVS 5.0.0: Level 2 in full, and Level 3 where the library
// can own the requirement.
//
// A password is the weakest factor. Alone it is single-factor, and it
// counts as a fresh factor only while it is the strongest factor the
// account has: see [auth.MethodPassword]. A code sent by email confirms an
// address or resets a password; it is never a factor and never starts a
// session.
//
// Passwords are hashed with Argon2id, at or above the OWASP Password
// Storage Cheat Sheet's minimum, and stored as PHC strings that carry
// their parameters. With Config.AcceptBcrypt, the package also verifies
// bcrypt hashes imported from another product, and replaces each with
// Argon2id on the first correct password; it never creates one.
//
// The policy follows NIST SP 800-63B-4: a minimum of 15 characters by
// default, a maximum of 256, no composition rules, no expiry, a list of 10,000 common passwords, context words that don't
// count, and an optional breached-password check in the pwned
// subpackage. Nothing locks an account: failed attempts only slow later
// attempts down.
//
// The library still owns no users. The application creates an account in
// a hook, as it does for a federated sign-up, and sends the mail that the
// library asks for.
package password
