# Contributing

tensile-auth is archived: it takes no issues or pull requests. To change it, fork it under the terms of the [Apache-2.0 licence](LICENSE). The rest of this page helps you build and test a fork.

## Build and test

To run every check that CI runs, run `just ci`. It needs Go, `just`, and `golangci-lint`. The Postgres and Redis integration tests run with `just test-pg` and `just test-redis`, which start containers.

## Tests

Every change that adds or changes behaviour adds or updates tests in the same pull request. A bug fix adds a test that fails without the fix. Every security rule has a named test, listed in the invariants table in `docs/ARCHITECTURE.md`. CI runs the full suite with the race detector on every pull request, and a change merges only when it passes.

## Conduct

Everyone in this project follows the [code of conduct](CODE_OF_CONDUCT.md).
