# server

The tensile-auth server: the library packaged as one binary, so apps in any language can use it over HTTP. The app proxies `/auth/` to the server, so sessions stay in `__Host-` cookies on the app's own origin. The design is in [`docs/design/server.md`](../docs/design/server.md). To install, configure, back up, upgrade, and monitor it, read the [operator guide](../docs/server.md).

## Run it

To try it on your computer with nothing to set up, run:

```sh
go run ./cmd/tensile-auth-server dev
```

`dev` keeps everything in memory, serves the API on `localhost:8080` and the health checks `/livez` and `/readyz` on `localhost:9090` (see [Monitor](../docs/server.md#monitor)), writes email to standard error, and serves the browser client's developer panel under `/auth/dev/`. It refuses any origin other than localhost.

To run it on one node with SQLite, set `TENSILE_AUTH_DATABASE_URL=sqlite:///var/lib/tensile-auth/auth.db`. For several replicas, use a `postgres://` URL.

To check a configuration without serving, run `tensile-auth-server check`. It runs every startup check and exits with 0 or 1. To apply migrations as a job before a rollout, run `tensile-auth-server migrate` and set `migrate` to `check` on the servers.

## Configure it

Settings come from, in order of precedence: flags, then `TENSILE_AUTH_` environment variables, then a TOML file, then defaults. Each key maps to one variable and one flag:

| Key | Variable | Flag |
|---|---|---|
| `origins` | `TENSILE_AUTH_ORIGINS` | `--origins` |
| `passwords.mailer_url` | `TENSILE_AUTH_PASSWORDS__MAILER_URL` or `TENSILE_AUTH_PASSWORDS__MAILER_URL_FILE` | `--passwords.mailer-url-file` |

A secret, such as `master_key`, `database_url`, or `passwords.mailer_url`, can be read from a file with the `_FILE` suffix, and has only a `-file` flag, so it never appears in a process list. An unknown key in the file, or a `TENSILE_AUTH_` variable that matches no key, stops the server.

## Contents

| Name | What it holds |
|---|---|
| `server.go` | `Main`, the commands, and the serve loop with its shutdown order |
| `config.go` | The configuration and how it loads |
| `checks.go` | The startup refusals |
| `app.go` | Builds the service and mounts the routes |
| `ops.go` | `/livez` and `/readyz` on the ops listener |
| `db.go` | Postgres and SQLite connections, and both sets of migrations |
| `deps.go` | Opens the stores, the cache and its watcher, and the rate-limit backend |
| `keys.go` | Keys sealed under the master key: the key-check value, rotation, and rewrapping |
| `keyscmd.go` | `keys status`, `keys rotate`, and `keys rewrap` |
| `appkeys.go` | App keys, `app-key create`, `revoke`, and `list`, and the `leakscan` revoker for leaked keys |
| `export.go` | `export` and `import`, including `import --from auth0`, `clerk`, and `supabase`, and the count of bcrypt hashes that `check` reports |
| `v1.go` | The app API: `/v1/check`, `/v1/meta`, and the document |
| `v1.openapi.json`, `auth.openapi.json`, `openapi.json` | The `/v1` OpenAPI document, the server's own `/auth/` routes, and the merged document for the SDK |
| `openapi.go` | Merges the documents; `go generate` rewrites `openapi.json` |
| `oauthroutes.go` | The JSON behind the app's OAuth consent and device pages, under `/auth/oauth/` and `/auth/device/` |
| `events.go` | `/v1/events/stream`, which tells the SDK when to clear its cache |
| `hooks.go` | The sign-up and session scopes hooks, signed both ways, which fail closed |
| `webhooks.go` | Delivers events from the sealed audit log to `webhooks.url`, at least once |
| `admin.go` | The admin API under `/admin/`, the administrators table, invitations, and `admin grant`, `revoke`, `list`, and `invite` |
| `oauthprovider.go` | Builds the OAuth provider from `[oauth]` and mounts its endpoints |
| `mailer.go` | Sends the password package's mail over SMTP or a signed webhook |
| `totpkeys.go` | Counts and reseals TOTP secrets after a rotation |
| [`migrations/`](migrations) | The server's own tables |
