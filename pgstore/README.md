# pgstore

Package `pgstore` is an `auth.Store` backed by PostgreSQL, using pgx v5. It also has rate-limit counters, DPoP replay records, and `Watch`, which keeps caches fresh across servers.

The package documentation is in [`pgstore.go`](pgstore.go). To read it with the API, run `go doc ./pgstore`.

To run its tests against a throwaway Postgres container, run `just test-pg`.

## Contents

| Name | What it holds |
|---|---|
| [`pgstore.go`](pgstore.go) | `Store`, `New`, `Migrate`, `Migrations`, sessions, and agents; the package documentation, with its concurrency rules |
| [`factors.go`](factors.go) | Passkey credentials, ceremonies, recovery codes, and TOTP factors |
| [`emails.go`](emails.go) | Email addresses and passwords |
| [`identities.go`](identities.go) | Federated identities |
| [`transfer.go`](transfer.go) | Export and import of every sign-in record (`auth.TransferStore`), in `REPEATABLE READ, READ ONLY` snapshots |
| [`devices.go`](devices.go) | Device authorization codes |
| [`signup.go`](signup.go) | Agent signups and claims |
| [`signup_settings.go`](signup_settings.go) | Signup settings |
| [`ratelimit.go`](ratelimit.go) | `NewRateLimits`, a `ratelimit.Backend` in PostgreSQL |
| [`replays.go`](replays.go) | `NewProofReplays`, a `dpop.ReplayCache` in PostgreSQL |
| [`watch.go`](watch.go) | `Watch`, which invalidates a cache whenever any server commits a change |
| [`migrations/`](migrations) | The SQL migrations |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package storetest](../storetest/README.md)
