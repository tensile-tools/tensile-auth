# Operate the tensile-auth server

This guide is for the person who runs `tensile-auth-server` for an app: install it, configure it, keep its keys, back it up, upgrade it, put it behind the app's proxy, and watch it. The design behind each choice is in [`design/server.md`](design/server.md).

The server is the library packaged as one binary. The app forwards `/auth/` to it, so sessions stay in `__Host-` cookies on the app's own origin, and the app's backend checks each request with `POST /v1/check`. One server serves one app: one relying party ID and one set of origins.

## Install

The server needs one of these databases:

- **Postgres** for any install with more than one replica. CI tests Postgres 18.
- **SQLite** for a single node, with `database_url` set to `sqlite:///absolute/path`.

It listens on two ports:

- `8080`, the API, which the app's proxy forwards to.
- `9090`, the ops port, which serves the health checks [`/livez` and `/readyz`](#monitor) to your orchestrator alone. Never publish or proxy it.

### Run the image

The image is `ghcr.io/tensile-tools/tensile-auth-server`, a public package that needs no sign-in to pull. Its tags are `vX.Y.Z` and `X.Y`; there's no `latest` tag. It runs as UID and GID 65532 on a distroless base with no shell, and it supports a read-only root file system.

1. Check the image's signature, as described in [Check the image signature](#check-the-image-signature).
1. Create the master key and keep a copy apart from the database (see [The master key](#the-master-key)):

   ```sh
   openssl rand -base64 32 > master_key
   ```

1. Start the server with the database URL, the app's origins, and the master key:

   ```sh
   docker run -d --name tensile-auth --read-only --cap-drop ALL \
     --security-opt no-new-privileges:true \
     -p 127.0.0.1:8080:8080 \
     -e TENSILE_AUTH_ORIGINS=https://app.example.com \
     -e TENSILE_AUTH_DATABASE_URL_FILE=/run/secrets/database_url \
     -e TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/master_key \
     -v "$PWD/database_url:/run/secrets/database_url:ro" \
     -v "$PWD/master_key:/run/secrets/master_key:ro" \
     ghcr.io/tensile-tools/tensile-auth-server:v0.3.0
   ```

To try the server on one machine with Postgres, use the Compose file in [`examples/server`](../examples/server/README.md). `just smoke-server` starts that example and checks that it answers.

#### Check the image signature

The release workflow signs every image keylessly with its GitHub identity, and Sigstore's public transparency log records the signature. With cosign 2.0 or later, check that the release workflow of `tensile-tools/tensile-auth` signed the image at its tag:

```sh
cosign verify ghcr.io/tensile-tools/tensile-auth-server:v0.3.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/tensile-tools/tensile-auth/.github/workflows/release.yml@refs/tags/v0.3.0 \
  --certificate-github-workflow-repository tensile-tools/tensile-auth \
  --certificate-github-workflow-trigger push
```

For another version, change both `v0.3.0`s.

To deploy exactly what you verified, run the image by the digest that `cosign verify` prints. Each image also carries an SPDX SBOM and SLSA provenance for each architecture; `docker buildx imagetools inspect --format '{{json .SBOM}}' IMAGE` prints the SBOM.

### Run the binary

The image is the supported way to run the server. To run the binary without Docker, for example under systemd, build it from a checkout of the repository at a release tag. You need the Go version in `go.mod`.

```sh
git checkout v0.3.0
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X tensile.tools/auth/server.Version=v0.3.0" \
  -o /usr/local/bin/tensile-auth-server ./cmd/tensile-auth-server
```

Run it as an unprivileged user: the binary refuses to run as UID 0. With no command it runs `serve`. It reads `/etc/tensile-auth/config.toml` when that file exists.

To try it on your computer with nothing to set up, run `tensile-auth-server dev`. `dev` keeps everything in memory, serves only localhost origins, writes email to standard error, and refuses `database_url`.

## Configure

Settings come from, in order of precedence: flags, then `TENSILE_AUTH_` environment variables, then a TOML file, then defaults. `--config` or `TENSILE_AUTH_CONFIG` names the file.

- **Variables.** Each key maps to `TENSILE_AUTH_` and its path in upper case, with `__` between sections. For example, `passwords.mailer_url` is `TENSILE_AUTH_PASSWORDS__MAILER_URL`. A list is comma-separated.
- **Flags.** Each key maps to a flag: its path with `_` replaced by `-`, for example `--ops-listen`.
- **Secrets.** `database_url`, `master_key`, `passwords.mailer_url`, and `rate_limits.backend` can be read from a file with the `_FILE` suffix, for example `TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/master_key`. Their flags take only the file form, such as `--master-key-file`, so a secret never appears in a process list.
- **Unknown keys stop the server.** A key in the file, or a `TENSILE_AUTH_` variable, that matches no setting is refused, so a misspelled setting fails at startup instead of being ignored.

To check a configuration without serving, run `tensile-auth-server check`. It runs every startup check, including the database and the master key, and exits with 0 or 1.

| Key | Default | Meaning |
|---|---|---|
| `database_url` | None; required | A `postgres://` URL, or `sqlite:///absolute/path` for a single node |
| `origins` | None; required | The app's public origins, for example `https://app.example.com`. Each must use `https://`, except on localhost |
| `rp_id` | The host of the first origin | The passkey relying party ID. It must be the host of every origin or a parent domain of it, and contain a dot |
| `rp_name` | `rp_id` | The name some authenticators show |
| `master_key` | None; required | 32 random bytes in standard base64 |
| `listen` | `:8080` | The API listener |
| `ops_listen` | `:9090` | The ops port, which serves [`/livez` and `/readyz`](#monitor). It must differ from `listen` |
| `trusted_proxies` | Empty | CIDRs whose `X-Forwarded-For` the server trusts for the client's address |
| `preset` | `standard@1` | The preset that sets the sign-in methods and session lengths. `tensile-auth-preset -all` lists them |
| `migrate` | `auto` | `auto`, `check`, or `off`; see [Upgrade](#upgrade) |
| `shutdown_timeout` | `8s` | How long in-flight requests get after `SIGTERM` |
| `passwords.enabled` | `true` | `false` serves passkeys only; set `preset` to `passkey-only@1` with it |
| `passwords.mailer_url` | None | Required with passwords: an `smtp://` or `smtps://` URL, or an `https://` webhook to the app. `smtp://` requires STARTTLS outside loopback; see [Mail](#mail) |
| `passwords.accept_bcrypt` | `false` | Verifies bcrypt hashes imported from another product, and replaces each with Argon2id at its first sign-in |
| `cache.enabled` | `true` | On Postgres, caches token lookups and clears every replica's cache through `LISTEN/NOTIFY` |
| `rate_limits.backend` | `postgres` on Postgres, `memory` on SQLite | `postgres`, `memory` for a single node, or a `redis://` or `rediss://` URL. It sets where the counters live, not the limits; see [Rate limits](#rate-limits) |
| `sessions.default_scopes` | Empty | The scopes of every session when no hook sets them |
| `hooks.url` | None | The app's endpoint for the sign-up and session scopes hooks |
| `webhooks.url` | None | The app's endpoint for events |
| `admin.allowed_networks` | Empty, which allows any | CIDRs whose clients may reach `/admin/` |
| `oauth.enabled` | `false` | Mounts the OAuth and OpenID Connect provider; see [OAuth](#oauth) |
| `log.format` | `json` | `json` or `text` |

A configuration file looks like this. Keep secrets out of it and pass them with `_FILE` variables:

```toml
origins = ["https://app.example.com"]
preset = "passkey-only@1"
trusted_proxies = ["10.0.0.0/8"]

[passwords]
enabled = false

[webhooks]
url = "https://app.example.com/hooks/auth"
```

### Mail

With passwords on, the server sends the confirmation, reset, and notice emails through `passwords.mailer_url`, in one of these forms:

- **`smtps://user:password@host`** connects with TLS from the first byte, on port 465 by default.
- **`smtp://user:password@host`** connects on port 587 by default, and requires STARTTLS with a certificate valid for `host`. The server refuses to send through an SMTP server that doesn't offer STARTTLS, except on a loopback host: `localhost` or a loopback address, such as `127.0.0.1`.
- **`https://`** posts each message to the app as a webhook signed like [hooks and webhooks](#hooks-and-webhooks), and the app sends it. `http://` works only on a loopback host.

The `from` query parameter sets the sender, for example `?from=Acme%20%3Cno-reply@acme.example%3E`. It defaults to `no-reply@` and `rp_id`.

A delivery that fails never changes the answer, so the answer can't reveal which addresses get mail: a sign-up still answers 202. The server logs the failure at error level as `the mailer failed`, with the reason, for example `mailer: the SMTP server doesn't offer STARTTLS; use smtps:// or a server that does`. When a person gets no email, read the server's log first.

For a mailbox on your computer during development, run a local SMTP server that keeps every message, such as [Mailpit](https://mailpit.axllent.org/), which listens for SMTP on port 1025 and shows the mail on port 8025:

- **The binary.** Run Mailpit on the same computer, and set `passwords.mailer_url` to `smtp://localhost:1025`. Plain SMTP works there, because `localhost` is a loopback host.
- **The image.** Inside the container, `localhost` is the container itself, so run Mailpit in the server container's network. Publish Mailpit's web port on the server container, and set the mailer to `smtp://localhost:1025`:

  ```sh
  docker run -d --name tensile-auth \
    -p 127.0.0.1:8080:8080 -p 127.0.0.1:8025:8025 \
    -v tensile-auth-data:/home/nonroot \
    -v "$HOME/tensile-auth-dev/master_key:/run/secrets/master_key:ro" \
    -e TENSILE_AUTH_DATABASE_URL=sqlite:///home/nonroot/auth.db \
    -e TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/master_key \
    -e TENSILE_AUTH_ORIGINS=http://localhost:3000 \
    -e TENSILE_AUTH_PASSWORDS__MAILER_URL=smtp://localhost:1025 \
    ghcr.io/tensile-tools/tensile-auth-server:v0.5.1
  docker run -d --name mailpit --network container:tensile-auth axllent/mailpit
  ```

  Then open `http://localhost:8025`.

`tensile-auth-server dev` writes each email to standard error instead, but it serves no `/v1/` API and refuses `oauth.enabled`, so an app that uses the SDK can't use it.

### Rate limits

The server applies the library's fixed limits to sign-in and sign-up attempts. No setting changes them: `rate_limits.backend` sets only where the counters live. Each limit is a burst, then a steady rate, and an answer over a limit is 429 `throttled` with `Retry-After`. These are the limits that sign-up and sign-in meet:

| Action | For each client address | For each email address |
|---|---|---|
| Email and password sign-up, and a password reset request | 5, then 1 every 12 minutes | 3, then 1 every 20 minutes |
| Email and password sign-in | 10 a minute | 10, then 20 an hour |
| Each step of a passkey sign-up or sign-in | 10 a minute | None |

For example, a sixth sign-up from one address within a few minutes answers 429 with `Retry-After: 720`.

To start again while you test, restart the server. With SQLite, the counters live in memory by default, so a restart clears them: `docker restart tensile-auth` for the image. Each client is one address, so behind a proxy that doesn't pass the client's address, every person shares one count; see [Put the server behind the app's proxy](#put-the-server-behind-the-apps-proxy).

### The master key

The master key wraps every key the server stores: the TOTP keyring, the OpenID Connect signing key, the audit checkpoint key, and the webhook signing secret. The server never stores the master key itself.

- **The first start** writes a key-check value and generates one key of each kind. Every later start opens the key-check value first. A master key that doesn't open it stops the server, so a wrong key never creates a second set of keys.
- **Back it up apart from the database.** Store it in your password manager or secret store, not beside the database backups. Losing it loses every TOTP secret, so those people enroll again, and every signing key, which the server regenerates.
- **Never put it in a variable that a process list or a log can show.** Use `TENSILE_AUTH_MASTER_KEY_FILE`.

### Rotate keys

`tensile-auth-server keys status` lists each key, when it became active, and how many TOTP secrets each TOTP key still seals. `keys rotate KIND` adds the next key of one kind:

| Kind | What rotation does |
|---|---|
| `totp` | The next key seals from 24 hours later. The server reseals each secret on its next use and in an hourly pass |
| `oidc` | The next key appears in the key set at once and signs from 24 hours later; the old public key stays for 24 hours after that |
| `checkpoint` | The next key signs from now on; old public keys stay, so old checkpoints keep verifying |
| `webhook` | The next secret signs from now on, and the old secret also signs for 24 hours |

The server loads keys when it starts. After `keys rotate totp` or `keys rotate oidc`, restart every replica within 24 hours, before the next key starts to seal or sign.

After `keys rotate webhook`, run `keys webhook-secret`. It prints each live secret as `whsec_` and base64, newest first. Give the app both until the old one expires.

To rotate the master key:

1. Generate the new key: `openssl rand -base64 32 > master_key.new`.
1. Rewrap every stored key under it, in one transaction:

   ```sh
   tensile-auth-server keys rewrap --new-master-key-file master_key.new
   ```

1. Set `master_key` to the new key on every replica, and restart them. A replica that still has the old key refuses to start.
1. Back up the new key, then destroy the old one.

To rotate an app key, create a second key with `app-key create NAME`, deploy it to the app, and revoke the first with `app-key revoke ID`. `app-key list` shows every key.

## Back up and restore

Back up two things, and keep them apart:

- **The database.** On Postgres, use your usual tooling, for example `pg_dump --format=custom` or continuous archiving. On SQLite, copy the file with `sqlite3 auth.db ".backup backup.db"`, which is safe while the server runs.
- **The master key.** Without it, a restored database has no TOTP secrets and no signing keys.

The database stores tokens only as SHA-256, and every key sealed under the master key, so a database backup alone doesn't let anyone sign in as your users. Protect it as you protect the master key anyway: it holds every address and password hash.

To restore, load the backup into an empty database, then start the server with the same master key. Sessions created after the backup are gone, so those people sign in again.

## Upgrade

Migrations only add tables and columns, so a rollback to the previous minor release keeps working. A database whose schema is newer than the binary stops the server, so an older image never writes to a schema it doesn't know.

The server has two sets of migrations: the library's and its own. `migrate` decides what happens at startup:

- **`auto`**, the default, applies pending migrations under a lock, then serves. Replicas that start at once are safe.
- **`check`** refuses to start while a migration is pending.
- **`off`** skips the check, for operators who apply the library's migrations with their own tooling.

To upgrade with zero downtime on Postgres:

1. Read the release's section in `CHANGELOG.md`.
1. Set `migrate` to `check` on every replica.
1. Run the migrations once, as a job with the new image and the servers' configuration. `migrate` needs only `database_url`:

   ```sh
   docker run --rm -e TENSILE_AUTH_DATABASE_URL_FILE=/run/secrets/database_url \
     -v "$PWD/database_url:/run/secrets/database_url:ro" \
     ghcr.io/tensile-tools/tensile-auth-server:v0.4.0 migrate
   ```

1. Roll out the new image. Old replicas keep serving against the migrated schema while new ones start.

On a single node, replace the image and keep `migrate` at `auto`.

## Move to another install

`tensile-auth-server export` writes every sign-in record to one age-encrypted file: addresses, password hashes, passkeys, TOTP secrets, recovery codes, identities, and agents. `import` reads it into another install, where everyone signs in as the same user. Both work on Postgres and SQLite, and while the server runs. The full guide is [`export.md`](export.md).

```sh
tensile-auth-server export --out users.jsonl.age
tensile-auth-server import users.jsonl.age --dry-run
tensile-auth-server import users.jsonl.age
```

- Without `--recipient`, `export` generates a passphrase and prints it once. Store it apart from the file.
- An export records `export_started` and `users_exported`, and each raises a `high` alert in the admin API. Delete the file once the move is done.
- Passkeys work only under the same `rp_id`. To import into an install with another `rp_id`, add `--drop-passkeys`, and those people add a passkey again.
- To import from Auth0, Clerk, or Supabase, use `import --from auth0`, `clerk`, or `supabase`, and set `passwords.accept_bcrypt` so their bcrypt hashes verify.

## Set up the first administrator

The admin API serves `/admin/` on every server with a database. Only people in the server's administrators table reach it, and only with a second factor.

1. Run `tensile-auth-server admin invite`. With Docker, run it inside the container:

   ```sh
   docker exec tensile-auth /tensile-auth-server admin invite
   ```

1. Open the link it prints within 15 minutes. The link is `{first origin}/admin/invite#inv_…`; the code stays in the fragment, so it never reaches a log.
1. Sign in with a passkey. The invitation works once.

`admin list` shows the administrators, and `admin grant USER` and `admin revoke USER` change them. To expose the admin API, have the app's proxy forward `/admin/`, and set `admin.allowed_networks` to keep it to your office or VPN; outside those networks every admin path answers 404.

## OAuth

With `oauth.enabled`, the server is an OAuth 2.0 and OpenID Connect provider, for example for a CLI that signs in with the device flow or an MCP client.

```toml
[oauth]
enabled = true

[[oauth.clients]]
id = "my-cli"
name = "My CLI"
native = true
grants = ["device_code", "refresh_token"]
scopes = ["repo"]

[[oauth.clients]]
id = "dashboard"
name = "Dashboard"
secret_sha256 = ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
redirect_uris = ["https://dashboard.example.com/callback"]
grants = ["authorization_code", "refresh_token"]

[[oauth.resources]]
uri = "https://app.example.com/mcp"
name = "Notes MCP server"
scopes = ["notes.read"]
```

- **Clients and resources come only from the file.** They have no variables or flags.
- **The file holds no client secret.** `secret_sha256` lists the hex SHA-256 of each valid secret: `printf %s "$SECRET" | sha256sum`. A client without one is public.
- **Grants** are `authorization_code`, `refresh_token`, `device_code`, and `token_exchange`.
- **A resource's `uri`** is the MCP server's canonical URI. It must use `https://`, except on a loopback host, such as `http://localhost:3000/mcp`, for development.
- **A token gets only scopes the person holds.** Approval grants the scopes that the approving session holds, so a resource's `scopes` reach a token only when sessions carry them: set `sessions.default_scopes`, or answer them from the `session_scopes` hook.
- **The issuer** defaults to the first origin, and must use `https://` outside localhost. The provider signs with the server's OpenID Connect key, and serves the key set at `/login/oauth/keys`, with the next and previous keys during a rotation.
- **The app serves two pages.** The consent page, at `oauth.interaction` (default: the first origin and `/oauth/consent`), calls `GET /auth/oauth/requests/{id}` and then `approve` or `deny`. The request ID arrives in the page's `request` query parameter. Show `granted_scopes`, and say that the app doesn't get `withheld_scopes`. The device page, at `oauth.device_page` (default: `/login/device`), calls `GET /auth/device/{code}` and then `approve` or `deny`. Both need a signed-in person.
- **The app's proxy forwards** `/login/oauth/`, `/login/device/`, and `/.well-known/` besides `/auth/`.

`dev` refuses `oauth.enabled`.

## Hooks and webhooks

Both are signed with [Standard Webhooks](https://www.standardwebhooks.com/): HMAC-SHA256 over the ID, the timestamp, and the body, in the `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers, with one signature for each live secret. `tensile-auth-server keys webhook-secret` prints the secrets for the app's Standard Webhooks library. Both URLs must use `https://`, except on loopback, and `dev` refuses them.

### Hooks

With `hooks.url` set, the server asks the app before it acts, and waits up to 2 seconds for a signed answer:

- **`sign_up`**, before it creates an account. The app answers `{"allow": true}`, optionally with its own `"user_id"`, or `{"allow": false}`.
- **`session_scopes`**, when a session starts. The app answers the session's scopes, in place of `sessions.default_scopes`.

The answer must be 200, signed with a live webhook secret, carry the request's own `webhook-id`, and have a timestamp within 5 minutes. Hooks fail closed: a timeout, an error, or an unsigned answer refuses the sign-up with 503 `unavailable`, and gives a session no scopes. A `user_id` must match `^[A-Za-z0-9._:@-]{1,128}$` and name no user the server already knows.

### Webhooks

With `webhooks.url` set, the server delivers events after their change commits: `user.created`, `user.erased`, `email.verified`, `email.changed`, `agent.created`, `agent.revoked`, and `session.revoked`.

- **At least once.** The server reads events from the sealed audit log in order and moves its cursor only after the app answers 2xx within 10 seconds. The app deduplicates by `webhook-id`, which stays the same on every retry, and upserts on `user.created`.
- **From when you turn them on.** The first delivery starts at the end of the audit log, so no past events are sent.
- **Retries.** A failed delivery is retried with backoff from 1 second to 1 hour, and every later event waits behind it. After 15 minutes of failures, the admin API raises a `high` `webhook_late` alert until a delivery succeeds. After 72 hours, the server skips the event, records `server.webhook_skipped`, and raises `webhook_skipped`; reconcile the app's records from the audit log.
- **One replica delivers at a time**, so adding replicas never sends an event twice at once.

## Put the server behind the app's proxy

The app forwards these path prefixes to the server, and no others:

- `/auth/`, always.
- `/admin/`, when administrators use the admin API through the app.
- `/login/oauth/`, `/login/device/`, and `/.well-known/`, with OAuth.

The SDK's proxy does this for Node apps; see `createProxy` in the SDK. A proxy that you write yourself must:

- Forward only the library's cookies: `__Host-session`, `__Host-pending`, `__Host-signup`, `__Host-known`, `__Host-reset`, and the device-bound session cookies.
- Forward the `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `User-Agent`, `Content-Type`, `Accept`, `Authorization`, and `DPoP` request headers, and the `Secure-Session-*` and `Sec-Secure-Session-Id` headers.
- Return the server's status, body, `Set-Cookie`, and headers unchanged.
- Cap request bodies at 1 MiB.
- Never send the app key back in a response.

Set these timeouts:

| Path | Timeout | Why |
|---|---|---|
| `/auth/claims/` | 65 seconds | A claim long-polls for up to 60 seconds |
| Every other `/auth/` path | 30 seconds | Sign-in, step-up, and account calls |
| `POST /v1/check`, from the app's backend | 5 seconds, with no retry | It's on every request's path. A timeout fails the request closed |
| `POST /v1/check` with `Prefer: wait=N` | N seconds plus 5, at most 65 | The server holds an agent's approval retry for up to N seconds |

The server takes the client's address, which per-client rate limits and the audit log use, from the first of these that applies:

1. `Tensile-Client-IP`, which the SDK's proxy sets, when the same request carries a live app key in `Tensile-App-Key`. The server checks the key before it trusts the header. It ignores the header when the key is missing, malformed, unknown, or revoked, when the request holds more than one `Tensile-Client-IP` header, or when the value isn't a single IP address, for example a list, an address with a port, a prefix, or an address with a zone.
2. `X-Forwarded-For`, read from the right, when the request comes from an address in `trusted_proxies`.
3. The address of the peer.

An IPv6 address counts as the /64 that it's in. Behind the SDK's proxy, you don't need `trusted_proxies`. Behind another proxy, set `trusted_proxies` to the addresses of the proxy that connects to the server, and have it append the client's address to `X-Forwarded-For`.

`/v1/check` takes the end user's address from `request.client_ip`, which the app key on the call vouches for. When `request.client_ip` is missing or isn't a single IP address, the check counts against the app's own address.

Don't publish the ops port, `9090`, which serves [`/livez` and `/readyz`](#monitor), and don't forward it. The server refuses `ops_listen` equal to `listen`.

### Approval waits

An agent that retries an approvable route with `Prefer: wait=N` waits in that request for its person's decision. The app holds the agent's connection, and the server holds the app's `/v1/check` call, which sends `Prefer: wait=N` too. The SDK does this for you, with its `approvalWait` option as the cap:

- On a long-running server, `approvalWait` defaults to 50 seconds, under the common 60-second idle timeout of load balancers. Keep it below the idle timeout of every proxy between the agent and the app.
- On a detected serverless platform (`VERCEL`, `AWS_LAMBDA_FUNCTION_NAME`, `NETLIFY`, or an edge runtime), it defaults to 0, so the agent retries after `Retry-After` instead. A function stopped mid-wait can spend the approval without running the route, which fails closed but makes the person tap again. To wait there, set `approvalWait` and the function's limit together: `maxDuration >= approvalWait + 5`, for example `approvalWait: 25` with `export const maxDuration = 30`.

The server holds at most 4 waits for each agent, 256 for each app key, and 1,024 in all, on each replica. A wait over any of them answers `approval_pending` at once, never 429. Each wait rereads the database every 2 seconds, so a decision on another replica reaches it within 2 seconds. When the server shuts down, every wait answers `approval_pending` at once, so none outlives `shutdown_timeout`. A check without `Prefer` answers at once, and its refusal offers the agent no wait.

## Monitor

The ops port serves two endpoints:

| Endpoint | Answers 200 when |
|---|---|
| `GET /livez` | The process serves HTTP. Use it as the liveness probe, so the orchestrator restarts only a hung process |
| `GET /readyz` | The database answers within 1 second, both schema versions match the binary, the rate-limit backend answers, the background worker is alive, and, with the cache on, the cache watcher is listening. Use it as the readiness probe |

When a check fails, `/readyz` answers 503 with a JSON body that names each failed check, for example `{"ready": false, "failed": {"cache_watcher": "…"}}`, and logs it at warning level. The checks are `database`, `schema`, `rate_limits`, `service`, and `cache_watcher`, and `shutdown` while the server stops after `SIGTERM`. `tensile-auth-server health` asks the local `/readyz` and exits with 0 or 1; the image's `HEALTHCHECK` runs it.

A Kubernetes container spec looks like this:

```yaml
livenessProbe:
  httpGet: { path: /livez, port: 9090 }
readinessProbe:
  httpGet: { path: /readyz, port: 9090 }
  periodSeconds: 5
```

A database outage answers 503 on every API route, never 401, so a person is never signed out by an outage. While the cache watcher is down, the cache is bypassed: the server stays correct, only slower, and `/readyz` reports it so the orchestrator can route around that replica.

Also watch these:

- **The admin API's alerts.** `GET /admin/v1/alerts` reports token reuse, leaked tokens, suspected passkey clones, TOTP locks, bursts of failures, sign-up spikes, exports, and late or skipped webhooks.
- **The logs.** The server logs JSON to standard error. It never logs a request body, a credential, or a token.

## Troubleshoot

The server exits with status 1 and a message that names the setting and the fix. `tensile-auth-server check` prints every refusal at once.

| Message starts with | Cause and fix |
|---|---|
| `the server runs as root (UID 0)` | Run as an unprivileged user. The image runs as 65532; don't override it with `--user 0` |
| `origins is missing` | Set `TENSILE_AUTH_ORIGINS` to the app's public origins |
| `origin … uses http://` | Passkeys and `Secure` cookies need `https://` outside localhost. Use the app's public `https://` origin, not the server's address |
| `rp_id … isn't the host of origin` | `rp_id` must be every origin's host or a parent domain of it. Unset it to use the first origin's host |
| `rp_id … isn't a registrable domain` | Use a host with a dot, such as `app.example.com` |
| `database_url is missing` | Set `TENSILE_AUTH_DATABASE_URL_FILE`. For a single node, use `sqlite:///absolute/path` |
| `database_url: a SQLite URL needs an absolute path` | Write three slashes and an absolute path: `sqlite:///var/lib/tensile-auth/auth.db` |
| `postgres doesn't answer after 30s of retries` | Check the URL, the network between the server and Postgres, and that Postgres runs |
| `the database's library schema is version …, newer than this binary's` | The database was migrated by a newer release. Run that release or a later one |
| `migrate is check and migrations are pending` | Run `tensile-auth-server migrate` with the new image, then start the servers |
| `master_key is missing` | Set `TENSILE_AUTH_MASTER_KEY_FILE` to a file holding 32 random bytes in base64 |
| `master_key isn't 32 bytes in standard base64` | Generate one with `openssl rand -base64 32`. Check that the file has no extra characters other than a trailing newline |
| `master_key doesn't open the key-check value` | The key isn't the one this database first started with. Restore the right key; after `keys rewrap`, every replica needs the new one |
| `preset … has no passwords, but passwords.enabled is true` | Set `passwords.enabled` to `false` with `passkey-only@1`, or choose a preset with passwords |
| `passwords are on without passwords.mailer_url` | Set the mailer URL, or turn passwords off |
| `… uses http:// outside loopback` | `hooks.url`, `webhooks.url`, and an `https` mailer must use `https://` |
| `rate_limits.backend is memory on Postgres` | Replicas wouldn't share counters. Use `postgres` or a `redis://` URL |
| `listen and ops_listen are the same address` | Give the ops port, which serves [`/livez` and `/readyz`](#monitor), its own address |
| An unknown key or variable | Fix the spelling; the server names the key. A variable for a setting that this release doesn't have is refused too |

At run time:

| Symptom | Cause and fix |
|---|---|
| Every unsafe `/auth/` request from the browser answers 403 `cross_origin` | The page's origin isn't in `origins`, for example `https://www.example.com` beside `https://example.com`. Add every origin people reach the app on |
| Passkey sign-in fails in the browser with a relying party error | `rp_id` doesn't match the page's host. Users must reach the app on an origin in `origins` |
| `/v1/check` answers 401 `app_key_invalid` | The app key was revoked or mistyped. Create one with `app-key create NAME` |
| Every person is throttled at once | The server sees one client address for everyone. Behind the SDK's proxy, pass the client's address to the proxy so that it sends `Tensile-Client-IP`. Behind another proxy, set `trusted_proxies` and forward `X-Forwarded-For`. See [Put the server behind the app's proxy](#put-the-server-behind-the-apps-proxy) |
| `/readyz` reports `cache_watcher` | The server lost its `LISTEN` connection to Postgres. It bypasses the cache until it reconnects; check connection limits and idle timeouts on any pooler in between |
| Sign-up answers 202, but no email arrives | The mailer failed, and the log says why after `the mailer failed`. An `smtp://` server without STARTTLS is refused outside loopback; see [Mail](#mail) |
| Sign-ups answer 429 `throttled` while you test | The sign-up limit for your address applies; see [Rate limits](#rate-limits). Restart the server to clear counters kept in memory |
| Sign-ups answer 503 `unavailable` with `hooks.url` set | The sign-up hook failed or answered unsigned. Check the app's logs, and that it signs with a live secret from `keys webhook-secret` |
| A `webhook_late` alert | `webhooks.url` doesn't answer 2xx within 10 seconds. Fix the endpoint; delivery resumes from the failing event |
| Accepting an invitation answers 404 `not_found` | The invitation expired after 15 minutes or was used. Run `admin invite` again |
| The admin API answers 404 everywhere | The client's address is outside `admin.allowed_networks` |

Every problem a client can see is in the [error catalog](errors.md), with its status and fix.
