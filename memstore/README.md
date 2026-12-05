# memstore

Package `memstore` is an in-memory `auth.Store` for tests, examples, and single-process tools. Its data is lost when the process exits.

The package documentation is in [`memstore.go`](memstore.go). To read it with the API, run `go doc ./memstore`.

## Contents

| Name | What it holds |
|---|---|
| [`memstore.go`](memstore.go) | `Store`, `New`, sessions, agents, and events; the package documentation |
| [`factors.go`](factors.go) | Passkey credentials, ceremonies, recovery codes, and TOTP factors |
| [`emails.go`](emails.go) | Email addresses and passwords |
| [`identities.go`](identities.go) | Federated identities |
| [`transfer.go`](transfer.go) | Export and import of every sign-in record (`auth.TransferStore`) |
| [`devices.go`](devices.go) | Device authorization codes for the OAuth device flow |
| [`signup.go`](signup.go) | Agent signups and claims |
| [`signup_settings.go`](signup_settings.go) | Signup settings |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package storetest, which every store passes](../storetest/README.md)
