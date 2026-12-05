# scripts

Scripts that `just` recipes and the workflows run.

## Contents

| Name | What it holds |
|---|---|
| [`smoke-server.sh`](smoke-server.sh) | Starts `examples/server` with Docker Compose and checks `/livez`, `/readyz`, the passkey sign-in route, and an app key; `just smoke-server` and the `release` workflow run it |
| [`npm-pack.sh`](npm-pack.sh) | Checks, tests, builds, and packs `@tensile-tools/auth-client` and `@tensile-tools/auth` at one version into tarballs, without credentials; the `release` workflow runs it, and you run it before you publish by hand |
