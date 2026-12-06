# scripts

Scripts that `just` recipes and the workflows run.

## Contents

| Name | What it holds |
|---|---|
| [`smoke-server.sh`](smoke-server.sh) | Starts `examples/server` with Docker Compose and checks `/livez`, `/readyz`, the passkey sign-in route, and an app key; `just smoke-server` and the `release` workflow run it |
| [`npm-pack.sh`](npm-pack.sh) | Checks, tests, builds, and packs `@tensile-tools/auth-client` and `@tensile-tools/auth` at one version into tarballs, without credentials; the `release` workflow runs it, and you run it before you publish by hand |
| [`npm-publish.sh`](npm-publish.sh) | Publishes the tarballs from `npm-pack.sh`, the client first, with `--ignore-scripts` and provenance, the dist-tag `next` for a pre-release, and skips a version already on npm; the `release` workflow runs it, and the `release-dry-run` job in `ci.yml` runs it with `--dry-run` |
| [`fuzz.sh`](fuzz.sh) | Runs every fuzz target, or one shard of them, and prints how many ran; `just fuzz`, `just fuzz-shard`, and `fuzz.yml` run it |
| [`fuzz-target.sh`](fuzz-target.sh) | Fuzzes one target, and runs it once more when Go's fuzz coordinator fails it with "context deadline exceeded" without a failing input; `fuzz.sh` and `just fuzz-changed` run it |
| [`release-check.sh`](release-check.sh) | Checks a release on your machine before you tag it, and prints the tag commands; `just release-check vX.Y.Z` runs it |
