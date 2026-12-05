# Contributing

Thank you for your interest in tensile-auth.

## Pull requests aren't open yet

The library is young, and its API and security model are still settling. Until it has steady users, one maintainer writes every change, so each one gets the same review against the security rules in `docs/ARCHITECTURE.md`.

Only collaborators can open pull requests, through the repository's pull request setting. This file will say when pull requests open.

## What helps

- **Bug reports.** Open an issue with the version, what you ran, what you expected, and what happened.
- **Questions and feature requests.** Open an issue. Say what you're building, so the answer fits your case.
- **Docs gaps.** If you had to read the source to understand something, that's a docs bug: open an issue and name the page.
- **Security problems.** Don't open an issue. Follow [SECURITY.md](SECURITY.md).

## Build and test

To run every check that CI runs, run `just ci`. It needs Go, `just`, and `golangci-lint`. The Postgres and Redis integration tests run with `just test-pg` and `just test-redis`, which start containers.

## Tests

Every change that adds or changes behaviour adds or updates tests in the same pull request. A bug fix adds a test that fails without the fix. Every security rule has a named test, listed in the invariants table in `docs/ARCHITECTURE.md`. CI runs the full suite with the race detector on every pull request, and a change merges only when it passes.

## Conduct

Everyone in this project follows the [code of conduct](CODE_OF_CONDUCT.md).
