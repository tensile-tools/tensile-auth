# authtest

Package `authtest` checks in tests that an application's routes refuse the principals their needs exclude: `Routes` calls every route of an `authhttp.Mux` as an anonymous caller, a session in recovery mode, a stale session, and an agent with no scopes. `PublicRoutes` lists the `Public` routes to review.

The package documentation is in [`authtest.go`](authtest.go). To read it with the API, run `go doc ./authtest`.

## Contents

| Name | What it holds |
|---|---|
| [`authtest.go`](authtest.go) | `Routes`, `PublicRoutes`, and `User`; the package documentation, with what `Routes` can't catch |

## See also

- [Integration guide](../docs/guide.md)
- [An application that uses it](../examples/agents/routes_test.go)
