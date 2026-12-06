# Releasing

This page describes the gate that every release passes and the steps to cut one. Releases are annotated tags named `vX.Y.Z` on `main`. A release is the Go module `tensile.tools/auth` at that tag, the npm packages `@tensile-tools/auth-client` and `@tensile-tools/auth`, and the image `ghcr.io/tensile-tools/tensile-auth-server`.

## Versions

- **v0.1.0 freezes the API.** From that tag on, CI's `api` job runs `just api-check`, which uses [`gorelease`](https://pkg.go.dev/golang.org/x/exp/cmd/gorelease) to compare the branch with the latest release tag and report every incompatible change. Before you tag a release that contains an incompatible change, record the change and the reason for it in `CHANGELOG.md`.
- **Semantic versioning applies from v1.0.** Before v1.0, a minor version may contain an incompatible change, and `CHANGELOG.md` records it.

## Release gate

Don't tag a release until every item holds for the commit that you tag:

- [ ] **Every invariant is green in CI.** Every job in `.github/workflows/ci.yml` passes on the commit: `lint`, `test` (Go 1.26 and 1.27, with the race detector), `test-pg`, `test-redis`, `gh-e2e`, `api`, and `vuln`. Every invariant in [`ARCHITECTURE.md`](ARCHITECTURE.md#security-invariants-each-one-is-a-test) names tests that exist and run in one of those jobs.
- [ ] **The OpenID conformance suite passes.** The `conformance` workflow in `.github/workflows/conformance.yml` passes on the commit. It doesn't run on pull requests, so start it by hand on `main` before you tag (see [Prepare a release](#prepare-a-release)); the `release` workflow runs it again and publishes nothing unless it passes.
- [ ] **Every fuzz target is green.** A `fuzz` run with 5 minutes per target passed on the commit, which you start by hand on `main` before you tag (see [Prepare a release](#prepare-a-release)). `just release-check` also runs every target for 30 seconds on your machine. The `release` workflow runs every target for 5 minutes again and publishes nothing unless they pass.
- [ ] **`govulncheck` is clean.** The `vuln` job scans with the newest Go release.
- [ ] **The ASVS self-assessment is up to date.** [`security/asvs-5.0.md`](security/asvs-5.0.md) covers every change since the previous release, its totals table matches its rows, and every "Not met" row says why.
- [ ] **Every package had an adversarial security review, with its findings closed.** Each pull request that adds or changes a package gets a review that tries to break it, and its findings are closed before the pull request merges. A security fix gets its own `fix:` pull request that describes the vulnerability. Check that every pull request merged since the previous tag had one.
- [ ] **`CHANGELOG.md` has a section for the release**, with an empty `Unreleased` heading above it.
- [ ] **For v1.0 only: a maintainer has run the FIDO conformance tool by hand.** See [`cmd/fidoconformance`](../cmd/fidoconformance/README.md). The results are committed as `cmd/fidoconformance/results/vX.Y.Z.md`.

The project has no external audit and no paid OpenID certification. The `conformance` workflow runs the OpenID conformance suite on every version tag instead; [`security/oidc-conformance.md`](security/oidc-conformance.md) records its results.

## Prepare a release

1. Open a pull request titled `docs: prepare vX.Y.Z` that updates the ASVS self-assessment, turns the `Unreleased` section of `CHANGELOG.md` into `## X.Y.Z - YYYY-MM-DD` with an empty `Unreleased` heading above it, and sets the npm packages to `X.Y.Z` as [The npm packages](#the-npm-packages) describes. The `release` workflow refuses a tag whose version differs from either `package.json`. Squash-merge it after CI passes.

1. Update your local `main` to the merged commit:

   ```bash
   git switch main
   git pull --ff-only
   ```

1. Run the OpenID conformance suite and every fuzz target for 5 minutes on this commit, and wait for both to pass. The conformance suite takes about 3 minutes, and the fuzz run about 25.

   ```bash
   gh workflow run conformance.yml --ref main
   gh workflow run fuzz.yml --ref main -f fuzztime=5m
   gh run watch "$(gh run list --workflow conformance.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
   gh run watch "$(gh run list --workflow fuzz.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
   ```

## Cut a release

1. On the commit you will tag, run the release preflight. It needs Docker and about 2 GB of free disk, and takes about 25 minutes:

   ```bash
   just release-check vX.Y.Z
   ```

   It stops at the first problem. In order, it checks that:

   - The tag doesn't exist yet, the worktree is clean, and the commit is on `origin/main`.
   - Both `package.json` files, both lockfiles, the SDK's peer dependency on the client, and `sdkVersion` hold `X.Y.Z`, and `CHANGELOG.md` has a section for it.
   - `just ci` passes (actionlint, zizmor, the format check, lint, the tidy check, the race tests, and `govulncheck`), and so does `just api-check`.
   - `scripts/npm-pack.sh` packs both packages, and `scripts/npm-publish.sh --dry-run`, the script the `release` workflow runs, accepts them.
   - The server image builds for your machine's platform and passes `scripts/smoke-server.sh`, as the `smoke` job does.
   - Every fuzz target passes for 30 seconds, with the same retry rule as CI. Set `RELEASE_CHECK_FUZZTIME` to change the time.
   - The OpenID conformance suite passes. To run it on your machine, set `SUITE_DIR` as [OpenID conformance](security/oidc-conformance.md) describes; its images need several more gigabytes of disk. Without `SUITE_DIR`, the check requires a successful `conformance` run on the commit instead, and says so.

   It ends with a summary and the commands that tag the release. It deletes the image and the temporary files it makes, and leaves the base images it pulls and Docker's build cache.

1. Run the store tests on your machine. Both need Docker.

   ```bash
   just test-pg    # Postgres store, rate-limit, and replay cache tests
   just test-redis # Valkey rate-limit and replay cache tests
   ```

   To check that the version number fits the API changes, pass it to `gorelease`. For example, for v0.3.1 after v0.3.0, run:

   ```bash
   go tool -modfile=tools/go.mod gorelease -base=v0.3.0 -version=v0.3.1
   ```

1. Confirm every item in the [release gate](#release-gate), including a green CI run on this commit of `main`.

1. Tag the commit with an annotated tag:

   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   ```

1. Push the tag:

   ```bash
   git push origin vX.Y.Z
   ```

1. Watch the `release` workflow, which the tag starts. It runs the OpenID conformance suite, every fuzz target for 5 minutes, the image smoke test, and the npm packing as jobs, which takes about 25 minutes. Only when they pass do the `publish` job (environment `release`) and the `npm-publish` job (environment `npm-release`) wait for a reviewer, so approve each one when it asks; a failed gate job means nothing asks and nothing is published. After the image is pushed, the `sign` job asks for the `release` environment again. The workflow then builds `ghcr.io/tensile-tools/tensile-auth-server` for `linux/amd64` and `linux/arm64`, signs it, and pushes it with the tags `vX.Y.Z` and `X.Y`, and publishes `@tensile-tools/auth-client` and then `@tensile-tools/auth` at version `X.Y.Z`, and creates the signed GitHub Release. See [The server image](#the-server-image), [The npm packages](#the-npm-packages), and [The GitHub Release](#the-github-release).

1. Check that `just api-check` compares against the tag. On your machine, `git describe --tags --abbrev=0 --match 'v*'` prints `vX.Y.Z`, and the `api` job of the next pull request reports changes relative to it.

## The server image

The `release` workflow (`.github/workflows/release.yml`) publishes the server image on every version tag:

1. The `smoke` job builds the image for `linux/amd64` and runs `scripts/smoke-server.sh` against `examples/server`.
1. The `publish` job runs in the `release` environment once `smoke`, `conformance`, and `fuzz` pass. It refuses a tag that isn't on `main`, builds both architectures with an SPDX SBOM and SLSA provenance (`mode=max`) from BuildKit, and pushes them. It holds no OIDC token.
1. The `sign` job signs the index digest with cosign and verifies the signature. It is the only job with an OIDC token for the image, and it runs nothing but cosign: no checkout and no build.

The image is a public package. The workflow signs it keylessly with its GitHub OIDC identity, so the signature names `.github/workflows/release.yml` at the tag and is recorded in Sigstore's public Rekor log. No signing key or secret exists. The workflow verifies the signature against that identity before it finishes, and [`server.md`](server.md#check-the-image-signature) gives users the same command.

### Set up the release environment

Do this once, before the first release. You need admin rights on the repository.

1. Create the `release` and `npm-release` environments under **Settings > Environments**, each with yourself as a required reviewer and `v*` tags as its only deployment refs.
1. Add a tag ruleset under **Settings > Rules > Rulesets** that targets `v*` and restricts creation, update, and deletion to repository admins, so only a maintainer can start a release.
1. Check that the `release` environment has no `COSIGN_PRIVATE_KEY` or `COSIGN_PASSWORD` secret. Keyless signing needs neither; delete any that exist:

   ```bash
   gh secret delete COSIGN_PRIVATE_KEY --env release --repo tensile-tools/tensile-auth
   gh secret delete COSIGN_PASSWORD --env release --repo tensile-tools/tensile-auth
   ```

## The npm packages

`@tensile-tools/auth-client` (`client/`) and `@tensile-tools/auth` (`sdk/`) have the same version as the Go module, without the `v`. `sdkVersion` in `sdk/src/core.ts` holds it too, and a test checks that it matches both `package.json` files. Before you tag `vX.Y.Z`, set `"version": "X.Y.Z"` in both `package.json` files and in `sdkVersion`, then run `npm install --package-lock-only` in `client/` and `sdk/`.

The `release` workflow publishes them in two jobs:

1. `npm-pack` runs `scripts/npm-pack.sh`, which checks each version against the tag, installs from the lockfile, runs the tests, builds, and packs. It holds no credentials.
1. `npm-publish` runs in its own `npm-release` environment once `npm-pack`, `conformance`, and `fuzz` pass, so an OIDC token from the image job can't be exchanged for npm credentials. It downloads the two tarballs, checks out `scripts/npm-publish.sh` alone, and runs it. The script publishes the client first, because the SDK names it as a peer dependency, with `--provenance` and `--ignore-scripts`, and gives a pre-release the dist-tag `next`. The job installs nothing, so no dependency's code runs next to the tokens. The script skips a version that is already on npm.

The `release-dry-run` job in `ci.yml` runs both scripts on every change to `client/`, `sdk/`, `scripts/npm-*`, or the workflows: it packs the packages, then runs `scripts/npm-publish.sh` with `--dry-run`, which publishes nothing and needs no credentials.

`npm-publish` signs in with npm trusted publishing. Until that is set up, it uses the `NPM_TOKEN` secret of the `npm-release` environment.

### Set up trusted publishing

npm adds a trusted publisher only to a package that exists, so do this after the first version is on npm.

1. For each of `@tensile-tools/auth-client` and `@tensile-tools/auth`, open the package on npmjs.com, go to **Settings > Trusted publishing**, and choose **GitHub Actions** with these values:

   | Field | Value |
   |---|---|
   | Organization or user | `tensile-tools` |
   | Repository | `tensile-auth` |
   | Workflow filename | `release.yml` |
   | Environment name | `npm-release` |

1. In the same settings page, under **Publishing access**, choose to require two-factor authentication and disallow tokens, so only the workflow can publish.
1. Delete the `NPM_TOKEN` secret, if you created one, and revoke the token on npmjs.com:

   ```bash
   gh secret delete NPM_TOKEN --env npm-release --repo tensile-tools/tensile-auth
   ```

### Publish to npm by hand

Use this for the first version, and whenever the workflow can't run. You need Node 22.18 or later, npm 11.5.1 or later, and about 500 MB of free disk.

1. Sign in to npm. With two-factor authentication on, npm asks for a code or opens a browser at each publish:

   ```bash
   npm login
   npm whoami
   ```

1. Confirm that your account can publish to the `@tensile-tools` scope. If the scope doesn't exist yet, create a free organization named `tensile-tools` at [npmjs.com/org/create](https://www.npmjs.com/org/create). The first command lists the organization's members and their roles; you need `owner` or `admin`, or a team with write access. The second prints `E404` while the package isn't published:

   ```bash
   npm org ls tensile-tools
   npm view @tensile-tools/auth-client version
   ```

1. On an up-to-date `main` at the tag, pack both packages. This checks the versions, runs the tests, and builds:

   ```bash
   git switch --detach v0.3.0
   scripts/npm-pack.sh v0.3.0 /tmp/tensile-npm
   ```

1. Publish the client, then the SDK, with `scripts/npm-publish.sh`. It passes `--ignore-scripts`, so package scripts don't run while you're signed in, and gives a pre-release the dist-tag `next`. `NPM_PROVENANCE=false` is required outside CI, because both packages ask for provenance in `publishConfig` and npm can make it only in a supported CI system. To see what it would publish first, add `--dry-run`.

   ```bash
   NPM_PROVENANCE=false scripts/npm-publish.sh /tmp/tensile-npm v0.3.0
   ```

1. Check that both versions are on the registry, then delete the tarballs and return to `main`:

   ```bash
   npm view @tensile-tools/auth-client@0.3.0 version
   npm view @tensile-tools/auth@0.3.0 version peerDependencies
   rm -rf /tmp/tensile-npm
   git switch main
   ```

1. [Set up trusted publishing](#set-up-trusted-publishing), so later versions come from the workflow with provenance.

## The GitHub Release

The `github-release` workflow creates the GitHub Release for a tag. The `release` workflow calls it after the image is signed and the npm packages are published. The release notes are the tag's section of `CHANGELOG.md`, and the release has these files:

- `tensile-tools-auth-client-X.Y.Z.tgz` and `tensile-tools-auth-X.Y.Z.tgz`, built by the same `release` run. Each is attached only when it matches the bytes on npm, so a version published by hand never gets a CI signature.
- `tensile-auth-server-vX.Y.Z-linux-amd64.spdx.json` and `tensile-auth-server-vX.Y.Z-linux-arm64.spdx.json`, the image SBOMs.
- `SHA256SUMS`, the SHA-256 hashes of those files.
- A Sigstore bundle, `<file>.sigstore.json`, for each file. The workflow signs each file keylessly with its GitHub OIDC identity and records the signature in the public Rekor log.

To create the release for a tag that already shipped, run the workflow by hand: open **Actions > github-release > Run workflow**, and enter the tag, for example `v0.3.0`. It rebuilds nothing and attaches no tarballs, because no CI run built them.

To verify a file, run `cosign verify-blob` with its bundle and the workflow identity:

```sh
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/tensile-tools/tensile-auth/.github/workflows/github-release.yml@refs/(tags/v|heads/main$)'
```

## Tag the Go module

The module path is `tensile.tools/auth`. The `go-import` meta tag at `https://tensile.tools/auth?go-get=1` points the Go command at `https://github.com/tensile-tools/tensile-auth`. v0.3.0 is the first version of `tensile.tools/auth`.

1. Tag and push, as in [Cut a release](#cut-a-release):

   ```bash
   git tag -a v0.3.0 -m "v0.3.0"
   git push origin v0.3.0
   ```

1. Check that the public module proxy serves the version:

   ```bash
   GOPROXY=https://proxy.golang.org GOFLAGS=-mod=mod go list -m tensile.tools/auth@v0.3.0
   curl -fsS https://proxy.golang.org/tensile.tools/auth/@v/v0.3.0.info
   ```

1. Ask pkg.go.dev to show the version. Open `https://pkg.go.dev/tensile.tools/auth@v0.3.0` and select **Request "tensile.tools/auth@v0.3.0"**. The page appears within 10 minutes; it shows the documentation because `LICENSE` is the Apache License 2.0.

## Build and push the image by hand

Use this only while the `release` workflow can't run. The image built here has the same contents, SBOM, and provenance as the workflow's, but the workflow's smoke test, tag check, and signature are yours to do. You need Docker with Buildx and a GitHub token with the `write:packages` scope.

1. Sign in to GHCR:

   ```bash
   echo "$GITHUB_TOKEN" | docker login ghcr.io -u YOUR_GITHUB_USER --password-stdin
   ```

1. On the tagged commit, run the smoke test. It needs Docker and port 8080 free:

   ```bash
   git switch --detach v0.3.0
   just smoke-server
   ```

1. Build both architectures and push them with the tags `v0.3.0` and `0.3`. The Dockerfile cross-compiles, so arm64 needs no emulator. The build needs a few GB of free disk:

   ```bash
   docker buildx create --use --name tensile-release
   docker buildx build --platform linux/amd64,linux/arm64 \
     --build-arg VERSION=v0.3.0 --sbom=true --provenance=mode=max --no-cache \
     -t ghcr.io/tensile-tools/tensile-auth-server:v0.3.0 \
     -t ghcr.io/tensile-tools/tensile-auth-server:0.3 \
     --push .
   docker buildx imagetools inspect ghcr.io/tensile-tools/tensile-auth-server:v0.3.0
   ```

1. Sign the index digest that `imagetools inspect` prints, as [Sign an image by hand](#sign-an-image-by-hand) describes.
1. Remove the builder and return to `main`:

   ```bash
   docker buildx rm tensile-release
   git switch main
   ```

### Sign an image by hand

Sign by hand only when the workflow can't sign. A keyless signature made by hand names you, not the workflow: Sigstore's public Rekor log records the email address of the account you sign in with, and the `cosign verify` command in [`server.md`](server.md#check-the-image-signature), which expects the workflow's identity, fails for it.

1. Sign the index digest. cosign opens a browser; sign in with GitHub:

   ```bash
   cosign sign ghcr.io/tensile-tools/tensile-auth-server@sha256:DIGEST
   ```

1. Check the signature with your own identity:

   ```bash
   cosign verify ghcr.io/tensile-tools/tensile-auth-server@sha256:DIGEST \
     --certificate-oidc-issuer https://github.com/login/oauth \
     --certificate-identity YOUR_EMAIL
   ```

1. Once the workflow runs again, cut the next patch release from it, so the newest image carries the workflow's signature. Note in its `CHANGELOG.md` section that the previous image was built and signed by hand.

### Make the image public

GHCR creates the package as private, and the API can't change its visibility.

1. Check that the organization allows public packages: open `https://github.com/organizations/tensile-tools/settings/packages` and, under **Package creation**, allow **Public**.
1. Open `https://github.com/orgs/tensile-tools/packages/container/tensile-auth-server/settings`.
1. Under **Danger Zone**, select **Change visibility**, choose **Public**, and type the package name to confirm.
1. Under **Manage Actions access**, check that `tensile-auth` has the **Write** role, so the workflow can push later versions.
1. Check the image from a machine that is signed out of GHCR:

   ```bash
   docker logout ghcr.io
   docker buildx imagetools inspect ghcr.io/tensile-tools/tensile-auth-server:v0.3.0
   ```

## Check the release from a clean directory

Run this on a machine, or in a container, with no GitHub or npm credentials and no private-module settings for Go:

```bash
dir=$(mktemp -d) && cd "$dir"

# Go: resolve the module through the public proxy and checksum database.
go mod init example.com/check
go get tensile.tools/auth@v0.3.0
cat > main.go <<'EOF'
package main

import (
	"fmt"

	auth "tensile.tools/auth"
)

func main() { fmt.Println(auth.ErrStepUpRequired != nil) }
EOF
go build ./... && go run .

# npm: install both packages and check their registry signatures and,
# for versions the workflow published, their provenance.
npm init -y >/dev/null
npm install @tensile-tools/auth@0.3.0 @tensile-tools/auth-client@0.3.0
node --input-type=module -e "import('@tensile-tools/auth').then(m => console.log(m.sdkVersion))"
npm audit signatures

cd - && rm -rf "$dir"
```

`go run .` prints `true`, and `node` prints `0.3.0`. `npm audit signatures` reports verified registry signatures for both packages, and verified attestations only for versions that the workflow published.

## Fix a bad tag

Don't move or delete a tag after you push it: every clone and module cache that fetched it may already hold it, and Go's `go.sum` checks fail when a version's content changes. Cut the next patch release instead, and note in `CHANGELOG.md` what was wrong with the bad one.
