# totp

Package `totp` adds time-based one-time passwords (RFC 6238) as a second factor only: a code never signs anyone in alone. Each code works once, and secrets are sealed at rest.

The package documentation is in [`totp.go`](totp.go). To read it with the API, run `go doc ./totp`.

## Contents

| Name | What it holds |
|---|---|
| [`totp.go`](totp.go) | `TOTP`, `New`, `Keyring`, `Enroll`, `Confirm`, `Verify`, `VerifySession`, and `Remove`; the package documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: human login](../docs/design/human-login.md)
- [Integration guide](../docs/guide.md)
