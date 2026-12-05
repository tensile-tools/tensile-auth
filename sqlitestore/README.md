# sqlitestore

Package `sqlitestore` is an `auth.Store` backed by SQLite, for local and small installs. It uses the cgo-free `ncruces/go-sqlite3` driver through `database/sql`.

The package documentation is in [`sqlitestore.go`](sqlitestore.go). To read it with the API, run `go doc ./sqlitestore`.

## Contents

| Name | What it holds |
|---|---|
| [`sqlitestore.go`](sqlitestore.go) | `Store`, `Open`, `New`, `DSN`, `Migrate`, `Migrations`, sessions, and agents; the package documentation |
| [`factors.go`](factors.go) | Passkey credentials, ceremonies, recovery codes, and TOTP factors |
| [`emails.go`](emails.go) | Email addresses and passwords |
| [`identities.go`](identities.go) | Federated identities |
| [`transfer.go`](transfer.go) | Export and import of every sign-in record (`auth.TransferStore`) |
| [`devices.go`](devices.go) | Device authorization codes |
| [`signup.go`](signup.go) | Agent signups and claims |
| [`signup_settings.go`](signup_settings.go) | Signup settings |
| [`migrations/`](migrations) | The SQL migrations |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package storetest](../storetest/README.md)
