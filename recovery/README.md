# recovery

Package `recovery` issues and redeems recovery codes: 10 one-time codes a human keeps offline to sign in after losing their passkeys. Only their hashes are stored, and a session started from one is single-factor.

The package documentation is in [`recovery.go`](recovery.go). To read it with the API, run `go doc ./recovery`.

## Contents

| Name | What it holds |
|---|---|
| [`recovery.go`](recovery.go) | `Codes`, `New`, `Generate`, `Redeem`, `Confirm`, and `Remaining`; the package documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: human login](../docs/design/human-login.md)
- [Integration guide](../docs/guide.md)
