# workflows

The GitHub Actions workflows.

## Contents

| Name | What it holds |
|---|---|
| [`ci.yml`](ci.yml) | On every push to `main` and every pull request: lint, the tidy check, the race tests in three parallel shards on Go 1.26 and 1.27, the Postgres and Redis tests, fuzzing of the targets a pull request can affect, the API compatibility check, `govulncheck`, `just client`, and the SDK's `just sdk`, `just sdk-example`, and `just sdk-e2e` on Node 22 and 24, and a dry run of the npm publish. A first job, `changes`, runs only the jobs a change needs: a docs-only change runs none |
| [`sdk-frameworks.yml`](sdk-frameworks.yml) | Runs the SDK's tests against Next.js `canary` and `rc` every day, and opens an issue, or comments on the open one, when they fail |
| [`actions.yml`](actions.yml) | Audits the workflows with zizmor when a workflow changes; `just actions-check` runs the same check |
| [`fuzz.yml`](fuzz.yml) | Runs every fuzz target in 6 parallel shards every Monday, on demand, and on every version tag when `release.yml` calls it, then checks that the shards ran every target |
| [`release.yml`](release.yml) | On every version tag: runs `conformance.yml` and `fuzz.yml` as jobs, smoke-tests the server image, then, once all three pass and a reviewer approves, builds it for `linux/amd64` and `linux/arm64` with an SBOM and provenance, signs it keylessly with cosign, and pushes it to the public `ghcr.io/tensile-tools/tensile-auth-server` package; also packs `@tensile-tools/auth-client` and `@tensile-tools/auth` with `scripts/npm-pack.sh` in a job without credentials, and publishes the tarballs to npm with `scripts/npm-publish.sh` from a second job that runs no package code |
| [`conformance.yml`](conformance.yml) | Runs the OpenID conformance suite against `examples/ghserver` on demand and on every version tag when `release.yml` calls it |
| [`codeql.yml`](codeql.yml) | Runs CodeQL static analysis on the Go code and on the TypeScript client and SDK, on every push to `main`, every pull request, and every Monday; a change to docs only skips it |
| [`scorecard.yml`](scorecard.yml) | Runs OpenSSF Scorecard every Monday and on every push to `main`, and uploads the results to code scanning; it publishes them only when the repository is public |

## Scripts

- [`../scripts/changes.sh`](../scripts/changes.sh) decides which `ci.yml` jobs a change needs, from the files it touches.

## See also

- [Releasing](../../docs/RELEASING.md)
