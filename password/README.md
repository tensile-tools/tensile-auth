# password

Package `password` signs humans in with an email address and a password, held to OWASP ASVS 5.0.0 Level 2 in full: sign-up, confirmation by email, sign-in, step-up, change, reset, and address change, with Argon2id hashes.

The package documentation is in [`doc.go`](doc.go). To read it with the API, run `go doc ./password`.

## Contents

| Name | What it holds |
|---|---|
| [`doc.go`](doc.go) | The package documentation |
| [`password.go`](password.go) | `Passwords`, `Config`, `New`, and the store interface |
| [`signup.go`](signup.go) | `SignUp` and `ResendVerification` |
| [`confirm.go`](confirm.go) | `Confirm`, which redeems a code sent by email |
| [`signin.go`](signin.go) | `SignIn` and `Verify` |
| [`change.go`](change.go) | `Change`, `Forgot`, `Reset`, `StartReset`, `ChangeEmail`, and `Add` |
| [`policy.go`](policy.go) | The password policy, applied when a password is set |
| [`hash.go`](hash.go) | `Params`, the Argon2id parameters |
| [`bcrypt.go`](bcrypt.go) | The bcrypt verifier for imported hashes, and `CheckHash` |
| [`email.go`](email.go) | `NormalizeEmail` |
| [`mailer.go`](mailer.go) | `Mailer`, `Message`, and `DevMailer` |
| [`secret.go`](secret.go) | `Secret`, a code that redacts itself in logs |
| [`errors.go`](errors.go) | `PolicyError` and the errors of each flow, with their problems |
| [`common.txt`](common.txt) | The list of 10,000 common passwords that the policy refuses |
| [`common.LICENSE`](common.LICENSE) | The licence of `common.txt` |
| [`pwned/`](pwned) | An opt-in breached-password check against the Have I Been Pwned range API |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: email and password sign-in](../docs/design/passwords.md)
- [Design: export and import](../docs/design/export.md), which covers bcrypt
- [Integration guide](../docs/guide.md)
- [Error catalog](../docs/errors.md)
