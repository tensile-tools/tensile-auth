# scripts

Scripts that `just` recipes and the workflows run.

## Contents

| Name | What it holds |
|---|---|
| [`smoke-server.sh`](smoke-server.sh) | Starts `examples/server` with Docker Compose and checks `/livez`, `/readyz`, the passkey sign-in route, and an app key; `just smoke-server` and the `release` workflow run it |
| [`npm-pack.sh`](npm-pack.sh) | Checks, tests, builds, and packs `@tensile-tools/auth-client` and `@tensile-tools/auth` at one version into tarballs, without credentials; the `release` workflow runs it, and you run it before you publish by hand |
| [`npm-publish.sh`](npm-publish.sh) | Publishes the tarballs from `npm-pack.sh`, the client first, with `--ignore-scripts` and provenance, the dist-tag `next` for a pre-release, and skips a version already on npm; the `release` workflow runs it, and the `release-dry-run` job in `ci.yml` runs it with `--dry-run` |
