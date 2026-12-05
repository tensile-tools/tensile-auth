# ratelimit

Package `ratelimit` is a ready-made `auth.Limiter`. It applies `Rules` to every sign-in and enrollment attempt, with the GCRA algorithm, and keeps its counters in a `Backend`.

The package documentation is in [`ratelimit.go`](ratelimit.go). To read it with the API, run `go doc ./ratelimit`.

## Contents

| Name | What it holds |
|---|---|
| [`ratelimit.go`](ratelimit.go) | `Limiter`, `New`, `Rule`, `Limit`, `DefaultRules`, and `Backend`; the package documentation |
| [`memory.go`](memory.go) | `Memory`, the in-process backend for one server |
| [`redislimit/`](redislimit) | A backend in Redis or Valkey |
| [`limittest/`](limittest) | The conformance suite for backends |

The tests are in the `*_test.go` files next to the code.

## See also

- [Integration guide](../docs/guide.md)
- [Package pgstore, whose NewRateLimits is a backend in PostgreSQL](../pgstore/README.md)
