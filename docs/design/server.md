# Design: the Docker server and the TypeScript SDK

This is the design for two parts:

- **The Docker server.** `docker run` with a Postgres URL gives an HTTP API for sign-up, sign-in, sessions, agents, and approvals, plus the admin API, so apps in any language can use the library, the way people self-host Kratos or Keycloak.
- **The TypeScript SDK.** A thin `@tensile-tools/auth` package for backends, with middleware for Next.js, Express, and Hono, that talks to the server.

It adds no screens: the library provides data, ceremonies, and errors, as [the v1 design](v1.md) describes.

## Summary

- **One implementation.** The server is a Go binary, `cmd/tensile-auth-server`, built on the library's own packages. The SDK is a thin client of it. No security rule is written twice: the roughly 170 invariants in [`ARCHITECTURE.md`](../ARCHITECTURE.md) stay in Go. Porting the library to TypeScript and compiling it to WebAssembly are rejected (see [Rejected options](#rejected-options)).
- **The app proxies the server.** The app forwards `/auth/*` to the server, so sessions stay in `__Host-` cookies on the app's own origin, cross-origin protection keeps working, and the browser client runs unchanged. Option (a), a server on its own subdomain, is rejected for apps on a single origin.
- **The app checks every request with the server.** One call, `POST /v1/check`, authenticates the credential, applies a `Need`, and redeems an approval, so revocation stays immediate. An opt-in cache in the SDK serves only allowed results, and only while an invalidation stream is connected, with the same rule as `cachestore` and `pgstore.Watch`.
- **An app key verifies, but never mints.** The app's key (`tsk_…`) can check credentials and read users. Every call that acts for a person, such as creating an agent, also carries that person's own credential, and the server applies the library's rules to it.
- **The API is described by one OpenAPI 3.1 document.** The SDK's types are generated from it, and drift tests keep the document, the Go handlers, and the Go types in step, as `authadmin` does.
- **The image is distroless, non-root, multi-arch, signed, and has an SBOM.** It is a public package, signed keylessly by the release workflow and recorded in Sigstore's public transparency log.

## Goals and non-goals

Goals:

- A non-Go app reaches the same security as a Go app that embeds the library, with no rule it has to remember.
- `docker run` with `TENSILE_AUTH_DATABASE_URL` and `TENSILE_AUTH_ORIGINS` starts a server that passes `authhttp.Mux.Check`.
- A Next.js app gets passkey sign-in, step-up, agents, and approvals in under 15 minutes from `npm install`, the same DX gate as the Go guide.
- Revocation reaches every app replica on its next request, or within 100 milliseconds with the SDK cache on.

Non-goals:

- **A hosted service.** The server is self-hosted. [`ARCHITECTURE.md`](../ARCHITECTURE.md) says the library is "not a hosted identity provider"; that stays true, and that page says the server is a packaging of the library that the app's operator runs.
- **Screens.** The server serves JSON routes, the two email-link pages that `authroutes` serves, and the browser client's files. Sign-in pages and the admin panel UI are separate items (see [Decisions](#decisions)).
- **A permissions system.** Scopes stay opaque strings, as in the library.
- **Several apps on one server.** One server serves one app: one relying party ID and one set of origins. Run one server per app.

## Part 1: The binary and its packaging

### Where the code lives

| Path | Contents |
|---|---|
| `cmd/tensile-auth-server` | `main.go` only: parses flags, calls `server.Main`, and exits with its code |
| `server` | Configuration, startup checks, the `/v1` handlers, key management, the event stream, webhooks, and the lifecycle. Importable, so tests and Go apps can start a server in-process |
| `server/migrations` | The server's own tables, with their own version table |
| `server/openapi.json` | The merged OpenAPI document, built by `go generate` and checked by drift tests |
| `Dockerfile` | The image, at the repository root |
| `sdk/` | The TypeScript SDK (see [Part 5](#part-5-the-sdk)) |

The binary has subcommands, so operators run them in the container with `docker exec`, which works without a shell in a distroless image:

| Command | What it does |
|---|---|
| `tensile-auth-server serve` | Starts the server. The default when no subcommand is given |
| `tensile-auth-server dev` | Starts a server with an in-memory store and `auth.WithDevTools`, for localhost only; it refuses any other origin |
| `tensile-auth-server migrate` | Applies pending migrations and exits, for operators who run migrations as a separate job |
| `tensile-auth-server check` | Loads the configuration, runs every startup check, and exits with 0 or 1 without serving |
| `tensile-auth-server health` | Calls `/readyz` on the ops port of the local process; the image's `HEALTHCHECK` |
| `tensile-auth-server app-key create NAME` / `revoke ID` / `list` | Manages app keys. Prints a key once |
| `tensile-auth-server admin grant USER` / `revoke USER` / `invite` | Manages administrators. `invite` prints a single-use link that makes the person who opens it, signs up, and adds a passkey an administrator; it works once, within 15 minutes |
| `tensile-auth-server keys status` / `rotate KIND` / `rewrap` | Shows and rotates keys at rest (see [Secrets and keys at rest](#secrets-and-keys-at-rest)) |

### Configuration

The server reads, in order of precedence: flags, then environment variables, then a TOML file, then defaults. The file is optional; `--config` or `TENSILE_AUTH_CONFIG` names it, and the image looks for `/etc/tensile-auth/config.toml`. TOML parsing uses `BurntSushi/toml`, whose metadata lists undecoded keys, so an unknown key stops the server. Each environment variable maps to one file key: `TENSILE_AUTH_` followed by the key path in upper case, with `__` between sections, for example `TENSILE_AUTH_PASSWORDS__MAILER_URL` for `passwords.mailer_url`. Every secret can also be read from a file with the `_FILE` suffix, for Docker and Kubernetes secrets, for example `TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/master_key`.

The settings that matter most:

| Key | Environment variable | Default | Meaning |
|---|---|---|---|
| `database_url` | `TENSILE_AUTH_DATABASE_URL` | none, required | Postgres connection URL |
| `origins` | `TENSILE_AUTH_ORIGINS` | none, required | The app's public origins, comma-separated, for example `https://app.example.com`. Passed to `authhttp.WithOrigins` and the passkey origins |
| `rp_id` | `TENSILE_AUTH_RP_ID` | the host of the first origin | The passkey relying party ID |
| `master_key` | `TENSILE_AUTH_MASTER_KEY` | none, required outside `dev` | 32 random bytes, base64. Wraps every key stored in the database |
| `listen` | `TENSILE_AUTH_LISTEN` | `:8080` | The API listener |
| `ops_listen` | `TENSILE_AUTH_OPS_LISTEN` | `:9090` | Health and metrics. Never proxied |
| `trusted_proxies` | `TENSILE_AUTH_TRUSTED_PROXIES` | empty | CIDRs whose `X-Forwarded-For` the server trusts, for `authhttp.WithClientIP` |
| `preset` | `TENSILE_AUTH_PRESET` | `standard@1` | The preset the service, passwords, and routes are built from |
| `passwords.enabled` | `TENSILE_AUTH_PASSWORDS__ENABLED` | `true` | `false` sets `authroutes.Config.PasskeyOnly` |
| `passwords.mailer_url` | `TENSILE_AUTH_PASSWORDS__MAILER_URL` | none | `smtp://` or `smtps://` URL, or an `https://` webhook that the app answers by sending the message |
| `migrate` | `TENSILE_AUTH_MIGRATE` | `auto` | `auto`, `check`, or `off` (see [Migrations](#migrations-at-startup)) |
| `cache.enabled` | `TENSILE_AUTH_CACHE__ENABLED` | `true` | Wraps the store in `cachestore`, kept fresh by `pgstore.Watch` |
| `rate_limits.backend` | `TENSILE_AUTH_RATE_LIMITS__BACKEND` | `postgres` | `postgres` (`pgstore.NewRateLimits`) or a `redis://` URL (`ratelimit/redislimit`) |
| `hooks.url` | `TENSILE_AUTH_HOOKS__URL` | none | The app's endpoint for synchronous hooks: sign-up and session scopes |
| `webhooks.url` | `TENSILE_AUTH_WEBHOOKS__URL` | none | The app's endpoint for events delivered after commit |
| `sessions.default_scopes` | `TENSILE_AUTH_SESSIONS__DEFAULT_SCOPES` | empty | Scopes for every session when no hook answers them |
| `oauth.enabled` | `TENSILE_AUTH_OAUTH__ENABLED` | `false` | Mounts the `oauth` provider; `[[oauth.clients]]` and `[[oauth.resources]]` list clients and MCP servers |
| `federation` | `[[federation.providers]]` | none | Google, GitHub, or OpenID Connect providers |
| `admin.allowed_networks` | `TENSILE_AUTH_ADMIN__ALLOWED_NETWORKS` | empty, any | CIDRs that may reach `/admin/` |
| `audit.checkpoint_every` | `TENSILE_AUTH_AUDIT__CHECKPOINT_EVERY` | `1h` | How often the server signs a checkpoint |
| `audit.checkpoint_sink` | `TENSILE_AUTH_AUDIT__CHECKPOINT_SINK` | `stdout` | `stdout` or `file:///path` (see [The audit log](#the-audit-log)) |
| `shutdown_timeout` | `TENSILE_AUTH_SHUTDOWN_TIMEOUT` | `8s` | How long in-flight requests get on `SIGTERM`; under Docker's default 10-second stop timeout |
| `log.format` | `TENSILE_AUTH_LOG__FORMAT` | `json` | `json` or `text`, through `log/slog` |

An environment variable that starts with `TENSILE_AUTH_` and matches no key stops the server, so a misspelled variable fails at boot instead of being ignored.

Where the table above is silent, the server chooses:

- **Flags.** Each key has one flag: its path with `_` replaced by `-`, for example `--ops-listen` and `--passwords.mailer-url-file`. A secret (`master_key`, `database_url`, `passwords.mailer_url`, and `rate_limits.backend`) has only the `-file` form, so a secret never appears in a process list. `--config` names the file.
- **`rp_name`** (`TENSILE_AUTH_RP_NAME`), the name some authenticators show, defaults to `rp_id`.
- **`rate_limits.backend`** defaults to `postgres` on Postgres and to `memory` on SQLite and in `dev`. `memory` is refused on Postgres, because replicas wouldn't share counters.
- **Keys for later features**, such as `hooks.url`, `webhooks.url`, `oauth`, `federation`, `admin`, and `audit`, are added with the feature. Until then they are unknown keys and stop the server, so a setting is never accepted and ignored.
- **`rp_id` must contain a dot** outside localhost. The browser refuses a public suffix such as `github.io` itself; the server refuses a bare top-level domain, which would let every site under it claim the app's passkeys.
- **`listen` and `ops_listen` must differ**, so the ops endpoints never share the proxied port.
- **`dev`** listens on `localhost:8080` and `localhost:9090`, defaults `origins` to `http://localhost:8080`, writes email to standard error, seals TOTP secrets with a key that lives as long as the process, serves the browser client's developer panel at `/auth/dev/`, and refuses `database_url`.

### Migrations at startup

The server owns two sets of migrations:

- The library's, applied by `pgstore.Migrate`, which takes an advisory lock and is safe when several replicas start at once.
- Its own, in `server/migrations`, recorded in `tensile_auth_server_schema_version`: app keys, administrators, wrapped keys, the webhook cursor, and the checkpoint state.

`migrate` decides what happens at startup:

- **`auto`**, the default, applies pending migrations of both sets under the lock, then serves.
- **`check`** refuses to start when a migration is pending, for operators who run `tensile-auth-server migrate` as a job before a rollout.
- **`off`** skips the check, for operators who migrate with their own tooling from `pgstore.Migrations()`.

In every mode, a database whose schema is newer than the binary stops the server, as `pgstore.Migrate` does: an older image never writes to a schema it doesn't know. Migrations only add, so a rollback to the previous minor release keeps working; a migration that removes or rewrites data waits for a major version.

How this works in the server, where the text above is silent:

- **SQLite.** `database_url` is a `postgres://` URL, or `sqlite:///absolute/path` for a single node (Decision 4). `server/migrations` holds one set per database, in `postgres/` and `sqlite/`. Server tables start with `auth_server_`.
- **`check` never migrates.** With `migrate=auto` it reports pending migrations as fine, since `serve` would apply them; with `migrate=check` it refuses them, as `serve` would.
- **Retries.** The server retries a Postgres that doesn't answer for 30 seconds, with backoff from 100 milliseconds to 2 seconds, then refuses to start.
- **The cache is for Postgres.** `cache.enabled` wraps the Postgres store in `cachestore`, kept fresh by `pgstore.Watch`. A SQLite node reads its own file, so it runs without a cache.
- **`health`** reads only `ops_listen`, from the same flags, variables, and file, so it needs no secret, and calls `127.0.0.1` when `ops_listen` has no host.

### Health and readiness

Both endpoints are on the ops listener, `:9090`, never on the API listener, so the app's proxy can't expose them.

| Endpoint | Answers 200 when |
|---|---|
| `GET /livez` | The process serves HTTP. It checks nothing else, so an orchestrator restarts only a hung process |
| `GET /readyz` | Postgres answers a ping within 1 second; both schema versions match the binary; the rate-limit backend answers; the `svc.Run` goroutine is alive; and, with the cache on, `pgstore.Watch` is listening. Otherwise 503 with a JSON body that names each failed check, for example `{"ready": false, "failed": {"cache_watcher": "…"}}`. The rate-limit check spends one attempt on its own key, `server:readyz`, with a limit of about a million a second, so it never throttles a person |
| `GET /metrics` | Prometheus text format: request counts and latencies by route, `/v1/check` outcomes, unsealed audit events and the age of the oldest, webhook backlog, and cache bypass state |

A store outage answers 503 on every API route, never 401, as `TestStoreFailureIsNotUnauthenticated` requires. Until the watcher first listens, and while it is down, the cache is bypassed, so the server stays correct and only slower; readiness reports it, so an orchestrator can route around a replica that lost its listen connection.

### The image

| Property | Choice |
|---|---|
| Base | The `gcr.io/distroless/static` `nonroot` variant on the newest Debian release, pinned by digest and updated by Dependabot. No shell, no package manager |
| Build | A multi-stage `Dockerfile`: `golang` builder, `CGO_ENABLED=0`, `-trimpath`, `-mod=readonly`, `-ldflags="-s -w"` with the version stamped in. Every dependency is pure Go: `pgx`, and `ncruces/go-sqlite3` for `dev` |
| User | UID and GID 65532 (`nonroot`). The binary also refuses to run as UID 0 |
| File system | Runs with a read-only root file system; it writes nothing to disk unless `audit.checkpoint_sink` names a file on a mounted volume |
| Architectures | `linux/amd64` and `linux/arm64`, cross-compiled by Go inside `docker buildx`, without QEMU |
| Ports | `8080` (API) and `9090` (ops) |
| Health check | `HEALTHCHECK CMD ["/tensile-auth-server", "health"]` |
| SBOM | An SPDX SBOM attestation from BuildKit (`--sbom=true`) for each architecture |
| Provenance | SLSA provenance from BuildKit (`--provenance=mode=max`) |
| Signing | `cosign sign` on the image digest, see below |
| Tags | `vX.Y.Z`, `X.Y`, and the digest. No `latest` while the API is below v1.0 |
| Registry | `ghcr.io/tensile-tools/tensile-auth-server`, a public package |

CI signs keylessly with GitHub's OIDC token. The signature names the release workflow at the tag and is recorded in Sigstore's public Rekor log, so no signing key or secret exists. The operator guide gives the `cosign verify` command with the workflow identity.

A `docker compose` example in `examples/server` starts Postgres 18 and the server, and the `release` workflow builds, signs, and pushes the image on each version tag, after the release gate in [`RELEASING.md`](../RELEASING.md) passes.

## Part 2: How a non-Go app uses it

### The two options

**(a) The server owns the sign-in pages and cookies on a subdomain**, for example `auth.example.com`, and the app on `app.example.com` verifies sessions.

- The library's cookies are `__Host-session`, which browsers keep host-only, so `app.example.com` never receives the server's cookie. To share it, the server would set `Domain=example.com` cookies instead. Every subdomain can then read them, and set its own to shadow them ("cookie tossing"), including subdomains served by third parties such as a marketing site or a status page. That breaks invariant 13.
- Without a shared cookie, the app becomes an OpenID Connect relying party of the server, with its own session. The app's session then outlives a revocation unless the app checks back on every request or implements back-channel logout: two sessions to keep in step, and revocation is no longer immediate by construction.
- The browser client's `fetch` steps up and retries on the app's own origin. Across origins, it needs credentialed CORS, and `http.CrossOriginProtection`, the library's CSRF defense, refuses cross-origin cookie requests by design.
- Step-up and approvals become redirects to another origin and back.
- In its favour: one sign-in for several apps on different subdomains, and the app needs no proxy.

**(b) The app proxies the server.** The app forwards `/auth/*`, and optionally `/admin/*`, `/login/oauth/*`, `/login/device/*`, and `/.well-known/*`, to the server, which sees the app's public origin.

- Cookies stay `__Host-` on the app's origin, set by the server's responses and passed through the proxy unchanged.
- The browser's requests stay same-origin, so `Sec-Fetch-Site` stays `same-origin` and cross-origin protection works as it does for a Go app. The server adds each configured origin with `CrossOriginProtection.AddTrustedOrigin`, because the proxied request's `Host` is the server's, not the app's; the configured origins are the app's own, so this trusts nothing the browser would call cross-origin.
- Passkeys use the app's domain as the relying party ID, with no related-origin setup.
- The browser client runs unchanged with its `defaultEndpoints`.
- The cost: the app adds one route that proxies, which the SDK provides for each framework, and sign-in calls take one more hop, about 1 millisecond within a region. Sign-in calls are rare, so this doesn't touch the request path.

**The choice: (b).** It keeps every invariant the library already proves for cookies, CSRF, and revocation, and the browser client needs no change. Option (a) trades those for single sign-on across apps. An operator who needs that later can turn on the `oauth` provider, which is already an OpenID Connect provider, and accept option (a)'s trade-offs for those apps; that is a later item, not this design.

### The proxy

The SDK's proxy is a Fetch API handler, `(Request) => Promise<Response>`, that each framework adapter wraps. It:

- Forwards only allowlisted path prefixes: `/auth/` always, and `/admin/`, `/login/oauth/`, `/login/device/`, and `/.well-known/` only when the app turns them on. Any other path answers 404 without reaching the server.
- Forwards only the library's cookies: `__Host-session`, `__Host-pending`, `__Host-signup`, `__Host-known`, and the device-bound session cookies. The app's other cookies never reach the server.
- Forwards `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `User-Agent`, `Content-Type`, `Accept`, `Authorization`, and `DPoP`, and the `Secure-Session-*` headers that DBSC uses. It drops hop-by-hop headers.
- Adds `Tensile-App-Key` with the app key, and `Tensile-Client-IP` with the client address the framework reports. The server trusts `Tensile-Client-IP` only on a request with a live app key, which it checks first, and only when the request holds one such header whose value is a single IP address. Otherwise it ignores the header and uses `X-Forwarded-For` through `trusted_proxies`, or the peer address (invariant 227).
- Returns the server's response with its status, body, `Set-Cookie`, `Cache-Control`, `WWW-Authenticate`, `Retry-After`, `Tensile-Auth-Fresh-Until`, and DBSC headers, and nothing else. `Tensile-App-Key` never appears in a response.
- Streams bodies both ways and caps request bodies at 1 MiB.

### How the app checks a request

Three ways to check a request:

| Approach | Latency per request | Revocation | Verdict |
|---|---|---|---|
| Ask the server on every request (`/v1/check`) | One call in the same region: `Authenticate` on Postgres is under 1 ms at p99, and the call adds 1 to 2 ms over a kept-alive connection | Immediate: the next request after `Revoke` commits is refused | **Chosen, the default** |
| JWTs, verified locally with keys the SDK caches | None after the first key fetch | Not before the token expires; a revocation list brings back a call or a delay | Rejected, as in [the v1 design](v1.md): "it would lose instant revocation and reuse detection" |
| Cache the server's answers in the SDK | None on a hit | Immediate only if every replica hears every revocation; otherwise as stale as the cache | **Opt-in, with the invalidation stream below** |

The SDK cache follows the same rules as `cachestore` with `pgstore.Watch` (invariants 20 and 21):

- **Only allowed results are cached.** A refusal of any kind is always decided by the server, which records it as `access_denied` (invariant 101). A cached principal that doesn't meet a route's need goes to the server, which refuses and records.
- **Some requests always go to the server**: every DPoP request, because a proof works once (invariant 87), every request with `Tensile-Approval`, every need with `Within`, `Assurance`, or a `Purpose`, because freshness changes with time, and every request whose cookie is due for rotation.
- **The cache works only while the stream is connected.** The SDK holds `GET /v1/events/stream`, a server-sent events stream that carries the hashes of every session the server revokes, rotates, or steps up, fed by the same `LISTEN/NOTIFY` that `pgstore.Watch` hears. While the stream is down, the SDK bypasses the cache; when it reconnects, it clears the cache before using it.
- **An entry lives at most 30 seconds**, so idle timeouts and `last_seen` stay within 30 seconds of the truth.
- **The cache is keyed by the SHA-256 of the credential**, never the credential.

Serverless runtimes, such as Vercel functions, can't hold a stream for long, so on them every request calls `/v1/check`. Long-running Node servers get the cache.

The check call:

```http
POST /v1/check
Tensile-App-Key: tsk_…
Content-Type: application/json

{
  "credential": {"cookie": "tss_…"},
  "request": {"method": "DELETE", "url": "https://app.example.com/repos/7", "client_ip": "203.0.113.9", "user_agent": "…"},
  "need": {"action": "repo.delete", "human": true, "assurance": "multi", "within_seconds": 600, "scopes": ["repo:admin"]},
  "approval": {"id": "apr_…", "action": {"kind": "repo.delete", "resource": "7", "summary": "Delete the repository 7"}}
}
```

- `credential` holds exactly one of `cookie` (the `__Host-session` value), `authorization` (the request's `Authorization` header), or `authorization` with `dpop` (the `DPoP` header). The server applies `authhttp.Middleware`'s rules to it: only human session tokens from cookies (invariant 69), DPoP for bound tokens (invariant 83), and resource-bound tokens refused unless `resource` names their resource. With `resource`, only an OAuth access token issued for that resource passes, as with `mcpauth` (invariant 158).
- `request.url` is the URL the client called on the app. The server checks a DPoP proof's `htu` against it, and refuses a URL whose origin isn't in `origins`.
- `need` is optional; without it, the call only authenticates. With it, the server calls `svc.Require`, after `auth.WithNeeds` tightens it.
- `approval` is optional; with it, the server calls `svc.RedeemApproval`.

The answer is 200 whenever the server could decide, so the call's own status describes only the app's call: 401 means a bad app key, 429 a throttled app key, and 503 an outage. The end user's outcome is in the body:

```json
{"allowed": true,
 "principal": {"user": "usr_…", "session": "ses_…", "kind": "human", "agent": null, "scopes": ["repo:admin"],
               "assurance": "multi", "methods": ["passkey"], "authenticated_at": "…", "expires_at": "…", "fresh_until": "…"},
 "set_cookies": ["__Host-session=…; Path=/; Secure; HttpOnly; SameSite=Lax"],
 "headers": {"Tensile-Auth-Fresh-Until": "…"}}
```

```json
{"allowed": false,
 "problem": {"status": 403, "code": "human_required", "title": "…", "fix": "…",
             "challenge": {"action": "repo.delete", "human": true, "approval": {"id": "apr_…", "url": "https://app.example.com/approve/apr_…"}}},
 "set_cookies": [], "headers": {}}
```

The SDK copies `set_cookies` and `headers` onto the app's response, so cookie rotation (`authhttp.WithRotation`), cleared stale cookies (invariant 79), and the freshness header work as they do in Go. A problem is the same RFC 9457 shape the browser client already reads.

### How needs, step-up, approvals, and agents reach a Node app

- **`Need`.** A route declares its need to the adapter, for example `auth.need({action: 'repo.delete', human: true, assurance: 'multi', within: '10m'})`. The adapter sends it with `/v1/check`, and the server decides, records, and explains. An adapter has no "check it yourself" path.
- **Step-up.** A refusal with `step_up_required` or `stronger_factor_required` reaches the browser as the problem, with its RFC 9470 `WWW-Authenticate` challenge, and the browser client's `fetch` steps up through the proxied `/auth/passkey/step-up/*` routes and retries once, as it does for a Go app. For a page navigation in Next.js, the adapter redirects to the app's configured step-up page with a `next` parameter.
- **Approvals.** `auth.approvable(need, describe)` wraps a route like `authhttp.Approvable`. For an agent that hits a human-only need, the server creates the approval from the described action and answers `human_required` with `challenge.approval`. The human opens the approval page, which the app builds with the browser client; it calls the proxied routes the server adds, `GET /auth/approvals/{id}`, `POST /auth/approvals/{id}/begin`, `POST /auth/approvals/{id}/finish`, and `POST /auth/approvals/{id}/deny`, which wrap `svc.Approval`, `passkey.BeginApproval`, `passkey.FinishApproval`, `svc.Approve`, and `svc.Deny`. The agent retries with `Tensile-Approval`, and the adapter sends the approval and the action with `/v1/check`, which redeems it once (invariant 118).
- **Agents calling the app.** An agent sends `Authorization: Bearer tsa_…`, or `DPoP` with a proof, to the app. The adapter forwards the header, the proof, and the request's method and URL, and the server answers a principal whose `kind` is `agent`, with `agent` set and `user` naming the responsible human.
- **Agents managed by a person.** The app's settings pages call proxied browser routes that the server adds under `/auth/agents/`: list the session tree, create an agent, delegate a token, revoke one's own session or agent, peek at a claim, and claim. They wrap `svc.SessionTree`, `svc.CreateAgent`, `svc.Delegate`, `svc.RevokeOwn`, `svc.RevokeOwnAgent`, `svc.PeekClaim`, and `svc.ClaimAgent`. The browser client gains matching methods.
- **Agents managed by the app's backend.** When the app's server code creates an agent for a person, for example after a "Connect Claude Code" button, it calls `/v1/agents` with the app key and the person's credential in `subject`. The server authenticates the subject and applies the library's rules to it; with the app key alone, the call is refused.
- **Agent self-signup.** The server mounts the signup routes when `signup.enabled` is set, so an agent registers with the server through the app's proxy and waits on `CollectClaimWait`.

### How the app's user rows link to the server's user IDs

The library never creates accounts: `password.Config.NewUser`, `authroutes.Config.NewUser`, and the federation sign-up hook decide. The server keeps that rule and moves the hook to the app:

1. **The server owns the ID.** By default, a sign-up gets `usr_` followed by a random string, as `authroutes` does. `principal.user` is that ID everywhere: in `/v1/check`, in events, and in webhooks.
2. **The app stores it.** The app's users table gets a unique, non-null `auth_user_id` column. The app never derives the user from an email address, because addresses change (`email.changed`) and identities are keyed by subject, never by address (invariant 90).
3. **The app may decide sign-ups.** With `hooks.url` set, the server calls `POST {hooks.url}` with `{"type": "sign_up", "method": "passkey", "name": "…", "email": "…"}` before it creates an account. The app answers within 2 seconds with `{"allow": true}`, optionally with its own `"user_id"` (1 to 128 bytes, unique), or `{"allow": false}`. A timeout, a 5xx, or an unsigned answer refuses the sign-up with 503: the hook fails closed.
4. **The app may set scopes.** With `hooks.url` set, the server also calls it with `{"type": "session_scopes", "user": "usr_…"}` when a session starts, in place of `authroutes.Config.Scopes`; without the hook, sessions get `sessions.default_scopes`.
5. **The app may provision lazily.** Without a hook, the SDK's `onFirstSeen(principal)` callback runs the first time a process sees a user ID, so the app can upsert its row on that user's first request.
6. **The app hears changes.** With `webhooks.url` set, the server delivers `user.created`, `user.erased`, `email.verified`, `email.changed`, `agent.created`, `agent.revoked`, and `session.revoked` after commit.

Hooks and webhooks are signed with the [Standard Webhooks](https://www.standardwebhooks.com/) scheme: HMAC-SHA256 over the ID, timestamp, and body, in `webhook-id`, `webhook-timestamp`, and `webhook-signature`. The SDK's `auth.webhooks.verify(request)` checks the signature and refuses a timestamp more than 5 minutes old. Webhooks are read from the audit log by sequence, with a cursor in the server's tables, so an event is delivered at least once, and only after its change committed: the audit log is the outbox, and no extra write joins the change's transaction. Delivery retries with exponential backoff from 1 second to 1 hour, for 72 hours, and the admin API's alerts report a backlog older than 15 minutes.

### Mail

`passwords.mailer_url` picks how the server sends the password package's messages (Decision 6). Where the text above is silent, the server chooses:

- **SMTP.** `smtp://user:password@host:587` uses STARTTLS, and refuses a server that doesn't offer it outside loopback; `smtps://…:465` uses TLS from the first byte. The `from` query parameter sets the sender, for example `?from=Example%20%3Cauth%40example.com%3E`; the default is `no-reply@` followed by `rp_id`. Each message is plain text in English, rendered by the server.
- **Webhook.** An `https://` URL, or `http://` on loopback, gets a `POST` with a JSON body: `type` (`"email"`), `kind` (the `password.MessageKind`), `to`, `user`, `other`, `code`, `code_purpose`, `link`, `expires_at`, `valid_for`, and the server's own `subject` and `text`, so the app can send them as they are or write its own. It's signed like every hook and webhook, with Standard Webhooks headers and one signature per live webhook secret. The app answers 2xx once it has sent the message; anything else, or no answer within 10 seconds, fails the flow.
- **The webhook secret reaches the app** through `tensile-auth-server keys webhook-secret`, which prints each live secret as `whsec_` and base64, newest first, for the app's Standard Webhooks library. During a rotation it prints both.
- **User IDs.** An email and password sign-up gets `usr_` and 192 random bits, as a passkey sign-up does, until the sign-up hook exists.
- **Tests.** The browser client's own test suite runs against a scripted fake in Node, so it can't target a server. The server's Go test drives the same calls the client makes, passkey sign-up, sign-in, step-up, and sign-out with a virtual authenticator, through a `httputil.ReverseProxy` that changes `Host`.

## Part 3: The API surface

### What the server mounts

| Prefix | Handler | Authenticated by | Proxied by the app |
|---|---|---|---|
| `/auth/` | `authroutes.Mount`, with `Passkeys`, `Passwords` or `PasskeyOnly`, `TOTP`, `Recovery`, `Preset`, and `DeviceBound` from the configuration | The browser's cookie | Always |
| `/auth/approvals/`, `/auth/agents/`, `/auth/claims/`, `/auth/oauth/`, `/auth/device/` | Routes the server adds, listed below | The browser's cookie | Always |
| `/admin/v1/` | `authadmin.New`, with an `Authorizer` that reads the server's administrators | The browser's cookie, through `authhttp.WithAdminPrefix("/admin/")` | When the app turns it on |
| `/login/oauth/`, `/login/device/`, `/.well-known/` | `oauth.Provider.Register`, when `oauth.enabled` is set | Clients and tokens, as the provider does | When the app turns it on |
| `/v1/` | The app API, listed below | `Tensile-App-Key`, and a subject credential where noted | Never |
| `:9090/livez`, `/readyz`, `/metrics` | The lifecycle | None; the ops port isn't published | Never |

Every route registers on one `authhttp.Mux` with its rule, so `Mux.Check` and `authtest.Routes` cover the server's routes like an app's own. The `/v1/` routes are `authhttp.Public` to the Mux and check the app key themselves, because an app key isn't a principal.

**`mcpauth` isn't mounted.** It protects an MCP server built on the Go SDK, which runs in its own process. The server is the authorization server for MCP clients through `oauth`, with `[[oauth.resources]]` listing the MCP servers. A Go MCP server verifies with `mcpauth.Introspection` against the server's introspection endpoint. A TypeScript MCP server calls `/v1/check` with `resource` set to its canonical URI, and the server applies `mcpauth`'s audience rule: only an OAuth access token whose audience is that resource passes (invariant 158). Per-tool scopes stay in the MCP server.

Routes the server adds for the browser:

| Route | Wraps |
|---|---|
| `GET /auth/approvals/{id}`, `POST …/begin`, `POST …/finish`, `POST …/deny` | `svc.Approval`, `passkey.BeginApproval`, `passkey.FinishApproval` with `svc.Approve`, `svc.Deny` |
| `GET /auth/agents/tree` | `svc.SessionTree` |
| `POST /auth/agents`, `POST /auth/agents/{id}/delegate`, `POST /auth/agents/{id}/revoke` | `svc.CreateAgent`, `svc.Delegate`, `svc.RevokeOwnAgent` |
| `POST /auth/sessions/{id}/revoke`, `POST /auth/sessions/revoke-others` | `svc.RevokeOwn`, `svc.RevokeOthers` |
| `POST /auth/tokens` | `svc.CreatePAT` |
| `POST /auth/claims/peek`, `POST /auth/claims/claim` | `svc.PeekClaim`, `svc.ClaimAgent` |
| `GET /auth/oauth/requests/{id}`, `POST …/approve`, `POST …/deny` | `oauth.Provider.Authorization`, `Approve`, `Deny`: the JSON behind the app's consent page, which `oauth.Config.Interaction` points at |
| `GET /auth/device/{code}`, `POST …/approve`, `POST …/deny` | `oauth.Provider.DeviceRequest`, `ApproveDevice`, `DenyDevice` |
| `GET /auth/recovery/sign-ins`, `POST /auth/recovery/undo` | `svc.RecoverySignIns`, `svc.UndoRecovery` |

The app API:

| Route | Needs | Does |
|---|---|---|
| `POST /v1/check` | App key | Authenticates, applies a need, and redeems an approval |
| `GET /v1/events/stream` | App key | Server-sent events with session hashes to drop from the cache |
| `GET /v1/users/{id}` | App key | `svc.User`: the summary, with the address and whether it's verified |
| `POST /v1/agents`, `POST /v1/agents/{id}/delegate`, `POST /v1/approvals` | App key and `subject` | `svc.CreateAgent`, `svc.Delegate`, and `svc.RequestApproval`, as the subject |
| `GET /v1/sessions/tree` | App key and `subject` | `svc.SessionTree` for the subject's own user |
| `GET /v1/meta` | App key | The server's version, the API versions it serves, and the preset |
| `GET /v1/openapi.json` | None | The merged OpenAPI document |

`subject` carries the person's credential in the same shape as `credential` in `/v1/check`. An app key never names a user to act as.

### Decisions made while building the app API

These close gaps that the SDK's build found, and choices the text above left open:

- **App keys are `tsx_`, not `tsk_`.** `tsk_` is already the library's claim code (`token.KindClaimCode`, `k`), so app keys take the kind `x`. They have the library's token format, length, and checksum, are stored only as SHA-256 in `auth_server_app_keys`, and are managed with `tensile-auth-server app-key create NAME`, `revoke ID`, and `list`. `leakscan.WithRevoker` adds a hook that the handler asks after `RevokeLeaked`; the server mounts `leakscan` at `POST /auth/leakscan`, which the app proxies with the rest of `/auth/`, with a revoker that revokes a reported app key, live or not, labels it `true_positive`, and records `server.app_key_leaked` with the place it was found in `Source`.
- **How `/v1/check` decides.** The server rebuilds the end user's request from `request` and `credential`, and serves it through `authhttp.Middleware`, then `authhttp.RequireNeed` or, with `approval`, `authhttp.Approvable`. Every rule a Go app gets applies, with no second implementation: human session tokens only from cookies, DPoP, resource binding, rotation cookies, and the freshness headers.
- **Cross-origin protection.** `request.origin` and `request.sec_fetch_site` carry the browser's `Origin` and `Sec-Fetch-Site`. On a cookie request with an unsafe method, the server applies the same `http.CrossOriginProtection`, with the configured origins trusted, and answers `allowed: false` with `cross_origin` when it fails. The SDK must send both headers whenever the browser sent them.
- **An origin outside `origins`** is a refusal, `allowed: false` with the code `origin_not_allowed`, never a 400. A 400 is only for a body that doesn't parse or a credential with both `cookie` and `authorization`.
- **Creating an approval.** `approval` holds `action`, and `id` only on the retry. Without `id`, an agent that misses the need gets `human_required` with `challenge.approval`, an approval for exactly `action`, as `authhttp.Approvable` answers; with `id`, the server redeems that approval for `action` once.
- **`resource`** is a top-level field of the check request.
- **Session kinds** in `principal.kind` are `human`, `agent`, `pat`, and `oauth`.
- **The two 401s.** A bad app key answers the call with 401 and `app_key_invalid`. A bad end-user credential answers 200 with `allowed: false` and `unauthenticated` in `/v1/check`; on the routes that act for a person, a bad `subject` answers 401 with `unauthenticated`, so the SDK can tell them apart by code.
- **Subjects on `GET` routes.** `GET /v1/sessions/tree` takes the subject in a `Tensile-Subject` header holding base64url JSON in the shape of `credential`, as the SDK sends, so the route stays a `GET`.
- **`GET /v1/users/{id}`** answers 404 with a problem, code `not_found`, for an unknown user, which a server without `/v1` never sends. The address comes from the `EmailStore`, since `UserSummary` has none; a user without one answers `"email": null`.
- **The proxy's lists** add the `__Host-reset` cookie, the `Sec-Secure-Session-Id` request header, and the `Content-Type`, `Location`, and `Tensile-Auth-Assurance` response headers, plus the security headers the server sets: `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options`.
- **Timeouts.** A claim long-polls for up to 60 seconds, so the proxy's timeout for `/auth/claims/` must be at least 65 seconds; 30 seconds is enough for every other `/auth/` route. `/v1/check` keeps its 5 seconds with no retry, except a check that waits for an approval, which gets its wait plus those 5 seconds, at most 65 seconds. The API listener sets only `ReadHeaderTimeout`, so it can hold that response.
- **The webhook secret** reaches the app with `tensile-auth-server keys webhook-secret` (see [Mail](#mail)).
- **The document.** `server/v1.openapi.json` is hand-written and checked by drift tests. `authroutes/openapi.json` documents every route `authroutes.Mount` can serve, with each optional route included; its drift test checks the route set, that public routes have no security, and that every other operation names its need's action in `x-tensile-action`. Its request and response bodies are plain objects until the SDK needs their types. `go generate ./server` merges both into `server/openapi.json`, which `/v1/openapi.json` serves; a test fails when the file is stale. `authadmin/openapi.json` joins the merge too.
- **`dev` serves no `/v1`**, because app keys live in the database.
- **Each app key's limit** is 2,000 requests a second with a burst of 4,000, in memory on each replica, with `golang.org/x/time/rate`, which the library already uses.
- **Routes the server adds under `/auth/`** are documented in `server/auth.openapi.json`, which joins the merge; a test checks that every route the built server serves is in the merged document.
- **Subjects.** A subject is a cookie, which holds only a human session token, or a bearer token of any kind, authenticated with `authhttp.Middleware`'s rules. A token bound to a key can't be a subject, because the call has no proof for it, so it answers 401 `unauthenticated`. `POST /v1/approvals` takes the agent as its subject; `RequestApproval` returns the pending approval for the same action instead of a new one, and `need.approval_ttl_seconds` sets `Need.ApprovalTTL`, from 60 to 86,400 seconds or 0 for 5 minutes. `/v1/check` refuses a TTL outside that range with 400 rather than reaching `authhttp.Approvable`, which panics on one.
- **Approval waits in `/v1/check`.** The app holds the agent's connection and the server holds the app's check call, so a serverless app keeps no state. The call's `Prefer: wait=N` header is the app's cap: `v1.decide` passes it to `authhttp.WithApprovalWait`, so the refusal on the creating check offers at most N seconds, and a check without the header offers none and tells the agent to retry after `Retry-After`. On a retry with `approval.id`, the server copies the header onto the rebuilt request, so `Approvable` runs `RedeemApprovalWait` and the wait, the second authentication, and the redeem stay one call. The SDK sends the smallest of the agent's own `Prefer` and its `approvalWait` option. The header, not a body field, keeps the call compatible both ways: `check` decodes with `DisallowUnknownFields`, and an older server ignores the header and answers at once. Each app key holds at most 256 waits on each replica, counted in `v1`, besides the library's 4 per agent and 1,024 per replica; a wait over any of them answers `approval_pending` at once. A wait whose app disconnects writes nothing. Shutdown cancels every wait, as it ends event streams, and each answers `approval_pending`, so no wait outlives `shutdown_timeout`.
- **Unknown users.** `GET /v1/users/{id}` answers 404 for a user with no session, no agent, and no address, which is all the library knows of a user.
- **Browser routes for a person** (`/auth/agents/…`, `/auth/tokens`, and `/auth/claims/…`) need a human session at `AssuranceRecovering`, as `authroutes`' account routes do, and the service applies its own needs inside each call.
- **DPoP in `/v1/check`.** The server keeps one `dpop.Verifier` per configured origin, because a verifier checks `htu` against its own origin. Spent proof IDs go to `pgstore.ProofReplays` on Postgres, pruned every hour, so every replica refuses a replay; a SQLite node keeps them in memory.
- **Rotation in `/v1/check`.** A session cookie older than 15 minutes is rotated, as `authhttp.WithRotation(15 * time.Minute)` does for a Go app, and the new cookie is in `set_cookies`.
- **Consent and device routes.** They exist only while the OAuth provider is mounted, and need a human session at `AssuranceRecovering`, like the other browser routes; the provider applies `oauth.NeedApprove` when the person approves. `GET /auth/oauth/requests/{id}` answers the request with `login_required`, which is true when the client sent `prompt=login` or `max_age` and the session is older; approving such a request answers 403 `login_required`. Approve and deny answer `{"redirect_to": "…"}`, the URL the app's page sends the browser to, rather than a redirect, so the page decides how to navigate. The device routes take the user code as the person typed it, in the path, and answer 204 when they decide.
- **The browser client** gains `agentsTree`, `createAgent`, `delegate`, `revokeAgent`, `createToken`, `peekClaim`, `claimAgent`, `authorization`, `approveAuthorization`, `denyAuthorization`, `deviceRequest`, `approveDevice`, and `denyDevice`, with matching entries in `Endpoints`. A plain `authroutes` server doesn't serve these routes, so the calls answer 404 there.
- **The event stream.** `pgstore.Watch`'s notifications carry only the schema, not the session that changed, so the stream carries no hashes: it sends `event: ready` once subscribed and `event: invalidate` after each change, and the SDK clears its whole cache on each. On Postgres, one watcher feeds both the cache and the stream, and runs even with `cache.enabled` off. On SQLite, the service's observer publishes every event except refused attempts, since one process makes every change. While the watcher can't listen, every stream ends and a new one answers 503 `unavailable` with `Retry-After: 1`. A comment goes out every 15 seconds, so proxies keep the stream open, and shutdown ends every stream rather than waiting `shutdown_timeout` for them.
- **Hooks.** A hook's request is signed like a webhook. Its answer must be 200 with Standard Webhooks headers that carry the request's own `webhook-id`, a timestamp within 5 minutes, and a signature with a live webhook secret; anything else fails closed. A `user_id` from the sign-up hook must match `^[A-Za-z0-9._:@-]{1,128}$` and name no user the server knows (no session, agent, address, or passkey), so a sign-up never joins an existing account. The passkey hook sends `name`; the password hook sends `email` and `email_verified`. A refusal answers a passkey sign-up with 403 `signup_rejected`, and closes a password sign-up the way the password package already does, without telling whether the address has an account. A failed hook answers 503 `unavailable`. A failed session scopes hook gives the session no scopes, never `sessions.default_scopes`, because the app hasn't said what the person may do. `dev` refuses `hooks.url` and `webhooks.url`, because it keeps no signing secret.
- **Webhooks.** `Event.Seq` can commit out of order on Postgres, so the deliverer reads sealed events by chain position with `ChainEvents`, sealing first, and keeps its cursor, one row in `auth_server_webhook_cursor`, at the position of the last event delivered. The first delivery creates the cursor at the chain head, so turning webhooks on sends no past events. The cursor row is held `FOR UPDATE SKIP LOCKED` during a batch of up to 100 events, so one replica delivers at a time. The lock lasts only as long as the connection, so before each delivery the deliverer checks that its transaction is still alive, and a replica that lost its connection stops the batch rather than deliver alongside the replica that holds the row. `webhook-id` is `msg_evt` followed by the position, the same on every retry. Types come from audit events: `agent.created` (`agent_created`, `agent_claimed`), `agent.revoked`, `session.revoked` (`session_revoked`, `user_revoked`), `email.verified`, `email.changed`, `user.erased` (`factors_deleted`), and `user.created`, from a sign-up's first passkey or address, which have no session. A person who signs up with a passkey and later confirms an address without a session can produce a second `user.created`, so the app upserts. Failures past 15 minutes log at error level and raise a `high` `webhook_late` alert in `GET /admin/v1/alerts`, read from the cursor through `authadmin.WithAlertSource`, until a delivery succeeds. An event skipped after 72 hours is recorded as `server.webhook_skipped` after the cursor's transaction, and raises `webhook_skipped` for as long as it is inside the alert scan's window.
- **The admin API.** `authadmin` is mounted at `/admin/` on every server with a database, with `authhttp.WithAdminPrefix("/admin/")`; the app chooses whether to proxy it. Its `Authorizer` reads `auth_server_admins`. `admin grant USER`, `admin revoke USER`, and `admin list` manage the table, and record `server.admin_granted` and `server.admin_revoked` after the change, as app keys do. `admin.allowed_networks` compares the client address that the Mux's client key reads, and answers 404 outside it.
- **Admin invitations.** `admin invite` prints `{first origin}/admin/invite#inv_…`. The code is 32 random bytes in base64url, stored only as its SHA-256 in `auth_server_admin_invites`, and kept in the fragment so it never reaches a log. The admin panel's page, which comes with the screens item, posts it to `POST /auth/admin/invites/accept`, under `/auth/` because the person isn't an administrator yet. Accepting needs a human at `AssuranceMulti` within 15 minutes, so every administrator holds a factor that meets the admin API's need, and spends the code and grants the role in one transaction.
- **The OAuth provider.** `[oauth]` takes `enabled`, `issuer` (default: the first origin), `interaction` (default: the first origin and `/oauth/consent`), and `device_page`. `[[oauth.clients]]` and `[[oauth.resources]]` are arrays of tables, so they come only from the file; neither has variables or flags. A client lists `secret_sha256`, the hex SHA-256 of each secret, so the file holds no secret. Grants are named `authorization_code`, `refresh_token`, `device_code`, and `token_exchange`. The provider signs with the OpenID Connect key current when the server starts, and checks DPoP at the token endpoint with the issuer's origin and the shared replay cache. The server serves `/login/oauth/keys` itself from its sealed keys, so the key set carries the next and previous keys during a rotation; like a TOTP rotation, every replica must restart within the 24 hours before the next key signs. `dev` refuses `oauth.enabled`.
- **The merged document.** `authadmin/openapi.json` joins the merge under `/admin`: its paths move to `/admin/v1/…`, its components and tags gain an `Admin` or `admin.` prefix so they never collide with the app API's, and its document-wide security moves onto each operation. `authadmin.OpenAPI` exports the document for this. The test that every served route is documented skips subtrees, such as `/admin/`, and the provider's endpoints, which discovery describes.
- **The image.** The `Dockerfile` builds on `golang:1.26.4-trixie` and runs on `gcr.io/distroless/static-debian13:nonroot`, Debian 13 being the newest release; both are pinned by digest, and Dependabot's `docker` entry updates them. The builder stage runs on `$BUILDPLATFORM` and cross-compiles to `$TARGETARCH`, so `docker buildx` builds both architectures without QEMU. `.dockerignore` leaves out `sdk/`, `docs/`, and every `node_modules`, and keeps `client/dist`, which the binary embeds.
- **OpenID conformance against the server (not built).** `conformance/run.sh` and the `conformance` workflow target `examples/ghserver`, which serves its own demo sign-in page (a user name field and a button) and consent page, and the suite's scripted browser drives those. The server serves neither page and can't sign anyone in without a passkey, which the scripted browser can't use, so pointing the suite at the binary isn't a configuration change. It needs:
  1. **A front app for the test**, `conformance/front`, in Go: it terminates TLS as `https://tensile` with a self-signed certificate, proxies `/auth/`, `/login/oauth/`, and `/.well-known/` to the server, and serves a sign-in page and a consent page with the element IDs that `conformance/tensile.json` drives (`user`, `sign-in`, and `approve`).
  2. **A user who signs in with a password.** The sign-in page posts to `/auth/password/sign-in` through the proxy. `standard@1` creates no account before the address is confirmed, so the run seeds `alice` with `tensile-auth-server import` from a fixture export holding an Argon2id hash, and sets `passwords.mailer_url` to a webhook on the front app that accepts every message.
  3. **A consent page that follows the server's JSON**: it reads `GET /auth/oauth/requests/{id}`, sends the browser to the sign-in page with a `next` parameter when `login_required` is true, so `oidcc-prompt-login` and `oidcc-max-age-1` see a second sign-in, and navigates to the `redirect_to` that approve answers.
  4. **The server's configuration**: `origins` and `oauth.issuer` set to `https://tensile`, and two `[[oauth.clients]]` tables matching `ConformanceClients`, with `secret_sha256`, `first_party`, and the suite's redirect URI. The issuer must be `https://`, which the front app provides.
  5. **A second job in the workflow**, or a `TARGET=server` switch in `run.sh`, that builds the server and the front app, starts them in the Compose file in place of `ghserver`, and runs the same two plans with the same expected failures. Results go in [`oidc-conformance.md`](../security/oidc-conformance.md).

  The provider code is the same `oauth` package in both binaries; what the server run adds is coverage of the server's configuration loading, its sealed OpenID Connect key, and its key set.
- **The release workflow.** `.github/workflows/release.yml` runs on `v*` tags. Its `smoke` job builds the image for the runner's platform and runs `scripts/smoke-server.sh` against `examples/server` with `SMOKE_IMAGE`; its `publish` job runs in the `release` environment, whose required reviewer confirms the release gate, refuses a tag that isn't on `main`, builds both architectures without a build cache, and pushes `vX.Y.Z` and `X.Y`. Its `sign` job signs the index digest keylessly with cosign and verifies the signature against the workflow identity; it holds the only OIDC token for the image and runs nothing but cosign. See [`RELEASING.md`](../RELEASING.md#the-server-image).
- **The compose example.** `examples/server/compose.yaml` builds the image from the repository, so the example runs the code it sits beside; the published image is `ghcr.io/tensile-tools/tensile-auth-server`. It runs the server read-only as UID 65532 with every capability dropped, reads `database_url` and `master_key` from secret files, publishes only `127.0.0.1:8080`, and uses `passkey-only@1`, so it needs no mail server.
- **Problems in the documents.** `Problem` carries `detail`, `retry_after`, and `challenge`, which refers to a `Challenge` schema with `ChallengeApproval` and `Purpose`, in `server/v1.openapi.json`, `authroutes/openapi.json`, and `server/auth.openapi.json` alike, so the merge shares one definition. Every response that answers a problem declares `application/problem+json`, the type `authhttp.WriteProblem` sends. `satisfy_with` lists all seven methods the library has, so the browser client's `Method` gains `password` and `bridged`, and the SDK's contract test checks the whole `Problem` in both directions. The `/v1` `Need` schema already carried `approval_ttl_seconds`, the field `/v1/check` reads. authadmin's operation IDs gain an `admin` prefix in the merge, because `getUser` was in both documents and broke the generated types.

### Versioning

- **Paths carry the major version.** `/v1/` and `/admin/v1/`. Within a major version, changes only add: a field, a route, or an error code that an older client can ignore. A breaking change gets `/v2/`, served beside `/v1/` for at least 6 months and 2 minor releases, and `/v1/` responses then carry `Deprecation` and `Sunset` headers (RFC 9745 and RFC 8594).
- **Browser routes follow the browser client.** `/auth/` changes only together with the client, which the server serves from `/auth/client/` from the same build, so a page that imports it always matches the server.
- **Problem codes are fixed within a major version**, as `authadmin` fixes its `Code` set, and the `type` URIs keep the `urn:tensile:auth:problem:` scheme.
- **One version number.** The Go module, the image, the browser client, and the SDK share a version and a tag. The SDK sends `Tensile-Auth-SDK: <version>` and reads `GET /v1/meta` at startup; it logs a warning when the server is older than the API version it was generated from, and refuses only when the server lacks `/v1/`.

### The OpenAPI document

- **Hand-written, checked by tests.** As in `authadmin`, each package keeps its own OpenAPI 3.1 file next to its handlers: `authadmin/openapi.json` as it is, plus `authroutes/openapi.json` and `server/v1.openapi.json`. Each has the drift tests `authadmin` has: every route in the handler table appears in the document and the reverse, every response type's fields match its schema's properties and `required` list, and the error codes match.
- **One merged document.** `go generate ./server` merges the three into `server/openapi.json`, with shared components for `Problem`, `Challenge`, `Principal`, and `Need`, and a test fails when the committed file differs from a fresh merge. The server serves it at `/v1/openapi.json`.
- **One source for shared types.** The browser client's `Problem` and `Challenge` in `client/src/problem.ts` must stay assignable to and from the generated types; a type-level test in `just sdk` checks both directions.
- **Code generation from Go types isn't used.** It would add a framework to the handlers for about 40 routes, and the drift tests already catch every mismatch that generation would prevent.

## Part 4: Security

### Origins, CSRF, and cookies

- **Origins.** `origins` lists the app's public origins. `Mux.Check` refuses an `http://` origin other than localhost. Each origin is a passkey origin and a trusted origin for cross-origin protection. `/v1/check` refuses a `request.url` outside them.
- **CSRF.** Browser requests reach the server same-origin through the proxy, so `http.CrossOriginProtection` sees `Sec-Fetch-Site: same-origin` and accepts them, and refuses `cross-site`. Bearer requests skip it, as in the library (invariant 12). The proxy forwards `Origin` and `Sec-Fetch-Site` unchanged; a test fails if it drops either.
- **Cookies.** Every cookie keeps the library's attributes: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` (invariant 13). The server never sets `Domain`, which is why option (a) is rejected. The proxy forwards only the library's cookies, in both directions.
- **Subdomains.** A sibling subdomain can't read `__Host-` cookies or set ones that shadow them. An app that serves user content keeps it on another registrable domain, as it would with the Go library.

### Secrets and keys at rest

The server keeps no secret in the clear in Postgres. One master key, given in `TENSILE_AUTH_MASTER_KEY` or its `_FILE` form and never stored, wraps every data key the server keeps in its `keys` table, sealed with the library's `seal` package (an AEAD bound to the row). The server writes a key-check value at first start; a master key that doesn't open it stops the server, so a wrong key never generates a second set of keys.

| Secret | Kept as | Rotation |
|---|---|---|
| Session, agent, PAT, OAuth, and app-key tokens | SHA-256 only, with no pepper, as `ARCHITECTURE.md` decides | Tokens rotate as the library rotates them; an app key is rotated by creating a second key, deploying it, and revoking the first |
| TOTP keyring | Sealed in `keys` | `keys rotate totp` adds a primary key; the server reseals each secret on its next use and in a background pass, and `keys status` shows how many secrets each key still seals; the old key is removed when none |
| OpenID Connect signing key (ES256) | Sealed in `keys` | `keys rotate oidc` publishes the next key in the key set 24 hours before signing with it, and keeps the old public key for 24 hours after |
| Audit checkpoint key (Ed25519) | Sealed in `keys`; public keys served at `/v1/audit/keys` | `keys rotate checkpoint`; old public keys stay, so old checkpoints keep verifying |
| Webhook and hook signing secret | Sealed in `keys` | `keys rotate webhook` signs with both secrets for 24 hours, as Standard Webhooks allows |
| Master key | Outside the database only | `keys rewrap --new-master-key-file` rewraps every data key in one transaction |
| Database URL, SMTP password, federation and OAuth client secrets | Environment or `_FILE` only | The operator's |

How the server keeps these keys, where the table is silent:

- **One table**, `auth_server_keys`, holds each key as a row with its kind, a random ID such as `totp-20261201-1a2b3c4d`, the sealed material, and when it becomes active and retires. Each row is sealed with associated data that names its kind and ID, so a sealed value can't be moved to another row. The key-check value is the row with kind `check`.
- **The first start** writes the key-check value and generates one key of each kind, in one transaction under a lock, so replicas that start at once generate one set. Every later start opens the key-check value before it changes anything.
- **A rotated TOTP key seals from 24 hours later**, like an OpenID Connect key, rather than at once: the server loads keys when it starts, so every replica must restart within those 24 hours to open secrets sealed under the new key. `keys rotate` says so.
- **Resealing.** The `totp` package reseals a secret on its next use. Each server also reseals, at start and every hour, every secret not under the current key, with compare-and-set on the sealed value, and only while its own primary key is the current one, so a server that started before a rotation never reseals back under the older key.
- **An old TOTP key isn't removed automatically.** `keys status` shows how many secrets each key seals. A server that hasn't restarted since a rotation may still seal under the old key, so deleting it at zero could strand a secret; removal waits for an explicit command, which isn't built.
- **Events.** Key changes record `server.key_created`, `server.key_rotated`, and `server.keys_rewrapped`, with `Source` set to `server`. On Postgres they commit in the change's transaction; on SQLite, whose store can't join another transaction, right after it.
- **Serving the public keys** (`/v1/audit/keys` and the OpenID key set) comes with the features that add checkpoints and the OAuth provider.

Losing the master key loses every TOTP secret, so those users enroll again, and the signing keys, which the server regenerates. The operator guide says to back the master key up apart from the database. Support for a cloud KMS in place of the master key is an open question.

The server never logs a request body, a `credential`, or a `subject`; a test sends tokens through every route and checks the log output, extending invariant 1.

### Rate limits

- **Sign-in actions** use `ratelimit.DefaultRules` on the configured backend, so every replica shares the counters (invariant 44).
- **The client key** comes from, in order: `Tensile-Client-IP` on a request with a live app key, when the request holds one such header and its value is a single IP address with no zone (invariant 227); `X-Forwarded-For` through `trusted_proxies`, read from the right (invariant 112); or the peer address. IPv6 keys are /64 prefixes. The server sets this with `authhttp.WithClientKey`, falling back to `authhttp.ClientIP`, and keys an address with `authhttp.ClientKey`. `Mux.Check` passes because the server always configures a client key.
- **Failed checks count.** A credential that `/v1/check` rejects counts against `request.client_ip`, is recorded with it (invariant 41), and is bounded like every failure (invariant 42). The app key on the call vouches for `request.client_ip`. A value that isn't a single IP address is ignored, and the check counts against the app's own address, the client key of the `/v1/check` request.
- **Each app key has a limit** of 2,000 requests per second with a burst of 4,000, in memory on each replica, so a leaked key can't flood the database. A throttled call answers 429 with `Retry-After`.
- **Hooks and webhooks are bounded**: at most 16 concurrent outbound calls, with a 2-second timeout for hooks and 10 seconds for webhooks.
- **Admin changes** stay rate-limited per administrator (invariant 62).

### The audit log

- **Every change records its event in the same transaction**, as the library does (invariant 18). The server's own changes, such as app keys, administrators, and key rotations, record events through the same store, with a `server.` action prefix.
- **`svc.Run` runs once per replica**, in its own goroutine, from start to shutdown. Sealing is serialized across servers (invariant 48), so any number of replicas is safe. Readiness fails if the goroutine exits.
- **Shutdown follows one order.** On `SIGTERM`, the server fails readiness, stops accepting connections, gives in-flight requests up to `shutdown_timeout`, and only then cancels `svc.Run`'s context, which flushes failure summaries and seals once more. Requests that were still running record their events before the final seal.
- **Checkpoints.** Every `audit.checkpoint_every`, the server calls `svc.Checkpoint` with the previous checkpoint and writes the signed result to the sink: a JSON log line on `stdout`, for the operator's log pipeline, or a file on a mounted volume. Both keep it out of reach of someone who controls only the database, which [the audit-chain design](audit-chain.md) requires.
- **Tamper detection doesn't stop sign-in.** A failed `svc.VerifyAudit` against the latest checkpoint is logged at error level and raised as an admin alert, but the server keeps serving; refusing to start would let anyone who can edit one row take sign-in down for everyone.
- **Webhooks read the log.** See [How the app's user rows link](#how-the-apps-user-rows-link-to-the-servers-user-ids).

### The admin panel's protection

- **Every request under `/admin/` needs a human with `AssuranceMulti`**, whichever route serves it, because the server sets `authhttp.WithAdminPrefix("/admin/")` (invariant 110).
- **The `Authorizer` reads the server's administrators table.** The first administrator comes from `admin invite` or `admin grant`, run in the container; there is no default account and no default password.
- **Changes need a fresh human session**, record the administrator in the change's own event, and pass the limiter (invariants 60 to 62). A recovery-code session can't make changes (invariant 100).
- **The admin prefix is proxied only when the app turns it on**, because passkeys are bound to the app's relying party ID, so the panel lives on the app's origin. `admin.allowed_networks` limits it further by the client address.
- **The panel's pages** are served with `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` and no inline script.

### What's refused at startup

The server exits with status 1 and a message that names the setting and the fix when any of these hold. `tensile-auth-server check` runs the same checks without serving.

- `database_url` is missing, or Postgres doesn't answer within 30 seconds of retries.
- The database schema is newer than the binary, or a migration is pending with `migrate=check`.
- `origins` is missing, or lists an `http://` origin other than localhost; or `rp_id` isn't the host of every origin or a registrable suffix of it.
- `authhttp.Mux.Check` fails: a route without a rule, an admin route below a multi-factor human, no client key, or no limiter.
- `authroutes.Mount`'s preset check fails, for example `passkey-only@1` with passwords on, or a preset with a recovery gate without recovery codes.
- Passwords are on without `passwords.mailer_url`.
- `master_key` is missing outside `dev`, isn't 32 bytes, or doesn't open the key-check value.
- A configuration key or a `TENSILE_AUTH_` variable is unknown, or a value doesn't parse.
- `hooks.url`, `webhooks.url`, or an `https` mailer uses `http://` outside loopback.
- `oauth.enabled` is set with an `http://` issuer outside localhost, or a resource that isn't an absolute `https` URI.
- `dev` runs with an origin other than localhost, or `auth.WithDevTools` would be on outside `dev`.
- The process runs as UID 0.

A server with no app key and no administrator starts, and logs the commands that create them.

## Part 5: The SDK

### Package layout

One package, `@tensile-tools/auth`, in `sdk/` beside `client/`, with subpath exports so an app installs one dependency and pays only for the adapter it imports:

| Export | Contents |
|---|---|
| `@tensile-tools/auth` | `createTensile`, `check`, the proxy handler, the cache, `webhooks.verify`, the problem and principal types, and `as(subject)` for calls on a person's behalf. Uses only `fetch`, Web Crypto, and Web Streams, so it runs on Node 22 or later, Bun, and Deno |
| `@tensile-tools/auth/next` | The Next.js adapter |
| `@tensile-tools/auth/express` | The Express adapter, for Express 5 |
| `@tensile-tools/auth/hono` | The Hono adapter, for Hono 4 and 5 |

```text
sdk/
  package.json        "@tensile-tools/auth"; next, express, and hono are optional peer dependencies
  src/
    gen/api.ts        generated: request and response types for every route
    core.ts           createTensile, check, as(subject), meta check
    proxy.ts          the Fetch API proxy handler
    cache.ts          the opt-in cache and the event stream
    webhooks.ts       Standard Webhooks verification
    problem.ts        re-exports the browser client's Problem and Challenge
    next.ts, express.ts, hono.ts
  test/
```

The SDK has no runtime dependencies. The browser client stays a separate package, `@tensile-tools/auth-client`, because it runs in the browser and is embedded in the Go binary; the SDK re-exports its types.

### Generated and handwritten code

- **Generated**: `src/gen/api.ts`, the TypeScript types for every request and response, by `openapi-typescript`, a development dependency only. `just sdk` regenerates it and fails when the committed file differs.
- **Handwritten**: the dozen calls the SDK makes, typed by the generated `paths`; the proxy; the cache and stream; webhook verification; and the adapters. A generated client would add a runtime dependency to save about 150 lines, and the calls need handwritten care anyway: retries, timeouts, and the cache rules.
- **Refusals stay data.** `check` returns `{allowed: true, principal}` or `{allowed: false, problem}`, never throws for a refusal, and throws only for an outage or a bad app key. An adapter turns an outage into a 503, never a 401 (principle 3 in `ARCHITECTURE.md`).
- **Transport safety.** `createTensile` refuses an `http://` server URL unless the host is loopback, a private address, or a single-label name such as `tensile-auth` on a Compose network. Every call has a 5-second timeout and no retry for `/v1/check`, so an outage fails fast.

### The adapters

Every adapter has the same five parts:

| Part | Next.js | Express | Hono |
|---|---|---|---|
| Proxy | `export const { GET, POST, PUT, DELETE } = auth.proxy` in `app/auth/[...path]/route.ts` | `app.use(auth.proxy())`, before body parsers | `app.all('/auth/*', auth.proxy())` |
| Principal | `await auth.principal()` in Server Components, route handlers, and Server Actions, read from `cookies()` and `headers()`; `undefined` when signed out | `app.use(auth.authenticate())` sets `req.principal` | `app.use(auth.authenticate())` sets `c.get('principal')` |
| Need | `await auth.require(need)`: redirects pages to the sign-in or step-up page, and throws a problem response in route handlers | `auth.need(need)` middleware | `auth.need(need)` middleware |
| Approval | `auth.approvable(need, describe, handler)` for route handlers | `auth.approvable(need, describe)` middleware | `auth.approvable(need, describe)` middleware |
| Person's calls | `auth.as(await auth.subject()).agents.create(…)` | `auth.as(req).agents.create(…)` | `auth.as(c).agents.create(…)` |

In Next.js, `proxy.ts` (the file that Next.js 16 renamed from `middleware.ts`) is optional: `auth.gate({ matcher, signIn: '/sign-in' })` redirects signed-out navigations early, but it never replaces `auth.require` in the page or handler, because the proxy file can't see which need a page declares. A need is always checked where the data is read.

A Next.js app, in 10 lines:

```ts
// lib/auth.ts
import { tensile } from '@tensile-tools/auth/next'
export const auth = tensile({ url: process.env.TENSILE_AUTH_URL!, appKey: process.env.TENSILE_AUTH_APP_KEY!, signIn: '/sign-in' })

// app/auth/[...path]/route.ts
import { auth } from '@/lib/auth'
export const { GET, POST } = auth.proxy

// app/settings/page.tsx (imports auth the same way)
export default async function Settings() {
  const p = await auth.require({ action: 'settings.view', human: true })
  return <SettingsForm user={await db.user.findUniqueOrThrow({ where: { authUserId: p.user } })} />
}
```

An Express route that an agent may ask its human to approve:

```ts
app.delete('/repos/:id',
  auth.approvable({ action: 'repo.delete', human: true, scopes: ['repo:admin'] },
    req => ({ kind: 'repo.delete', resource: req.params.id, summary: `Delete the repository ${req.params.id}` })),
  async (req, res) => { await repos.delete(req.params.id, req.principal.user); res.sendStatus(204) })
```

### The test plan

| Layer | What runs | Where |
|---|---|---|
| Unit | `node --test` on the core, the proxy, the cache, webhooks, and each adapter with a fake server, as `client/` tests run | Every pull request, `just sdk` |
| Types | `tsc --noEmit`; the generated file matches the document; the client's problem types match the generated ones in both directions | Every pull request |
| Contract | The SDK against the server image built from the same commit, with Postgres 18, through `docker compose`: every `/v1` route, every refusal shape, and the proxied `/auth` routes | Every pull request, `just sdk-e2e` |
| End to end | Playwright with Chromium's virtual authenticator against `examples/next`: passkey sign-up, sign-in, step-up on a stale session, an agent's approval tapped through, and a revocation from a second browser refusing the next request | Every pull request |
| Frameworks | The contract and end-to-end suites against Next.js `latest`, `canary`, and `rc`; Express 5; Hono 4 on Node and Bun, and Hono 5 for the type check and unit tests; on Node 22 and 24 | Pinned versions on every pull request; `next@canary` and `next@rc` daily on a schedule, which opens an issue when it fails |
| Server | Go integration tests for each startup refusal, the shutdown order, the readiness checks, and `authtest.Routes` over the server's Mux; a container smoke test that checks UID 65532, a read-only root file system, and `/readyz` | Every pull request, in `just ci` and `just test-pg` |
| Release | `cosign verify` and `docker buildx imagetools inspect` show a signature, an SBOM, and provenance for both architectures | Every version tag |

Each security rule below is a named test and becomes a row in the invariants table in [`ARCHITECTURE.md`](../ARCHITECTURE.md) when its pull request lands:

- An app key alone can't create, delegate, approve, or revoke anything for a user; every call on a person's behalf needs that person's credential, and the library's rules apply to it.
- `/v1/check` applies `authhttp.Middleware`'s rules: only human session tokens as `cookie`, DPoP for bound tokens with `htu` equal to `request.url`, and a `request.url` outside `origins` refused.
- Every refusal from `/v1/check` is recorded as `access_denied`, and the SDK cache never serves one.
- The SDK cache serves nothing while its stream is down, clears itself on reconnect, never caches a DPoP request, an approval, or a need with freshness, assurance, or a purpose, and keeps an entry at most 30 seconds; a revocation reaches a connected SDK within 100 milliseconds.
- The proxy forwards only allowlisted paths and the library's cookies, keeps `Origin` and `Sec-Fetch-Site`, and never returns the app key.
- The server trusts `Tensile-Client-IP` only with a live app key, checked before the header, and only when its value is a single IP address.
- A sign-up hook that times out, fails, or answers unsigned refuses the sign-up.
- A webhook is delivered only after its change commits, at least once, and with a valid signature.
- No request body, credential, or subject reaches the server's logs.
- The server refuses to start for every case in [What's refused at startup](#whats-refused-at-startup).
- A wrong master key stops the server and never generates keys.

## Rejected options

| Option | Why not |
|---|---|
| Port the library to TypeScript | Two implementations of about 170 invariants drift, and every security fix lands twice |
| Compile the library to WebAssembly for Node | `pgx` doesn't run in WebAssembly, and the store is the library's center |
| Option (a): the server on its own subdomain with shared cookies | It drops `__Host-` and breaks invariant 13, or adds a second session that revocation doesn't reach at once; see [The two options](#the-two-options) |
| JWT access tokens for the app to verify locally | They can't be revoked before they expire, which the v1 design already rejects |
| A cache with only a time-to-live | Revocation would wait for the cache to expire |
| A synchronous user-creation hook as the only way to create accounts | The app's outage would stop every sign-up; it stays optional, with server-owned IDs by default |
| Code generation of the OpenAPI document from Go types | It adds a framework for about 40 routes; drift tests already catch mismatches |
| `ko` for the image | Fewer operators know it, and a `Dockerfile` lets anyone build the image with the tools they have |
| Signing with a long-lived key pair | The key is a secret to guard and rotate; keyless signing ties each signature to the workflow and the tag |

## Decisions

These answer the open questions from the first draft.

1. **Sign-in pages.** The server stays API-only. Non-Go apps use the drop-in sign-in screens from the roadmap's screens item through the SDK.
2. **The admin panel.** The server ships the admin API only. The panel UI comes with the screens item.
3. **Registry and signing.** The image is a public package, `ghcr.io/tensile-tools/tensile-auth-server`, signed keylessly by the release workflow.
4. **Databases.** Postgres for servers, and SQLite through `sqlitestore` for a single-node install, so a trial needs no database.
5. **User IDs and scopes.** The server mints `usr_` IDs, the sign-up hook may replace them, and scopes come from the hook or a static list.
6. **Mail.** SMTP, plus a webhook to the app.
7. **The SDK cache.** It ships off by default and is reconsidered after one release.
8. **Runtimes.** Node 22 and later, Bun, and Deno. Edge runtimes come later.
9. **The npm scope.** `@tensile-tools`, for both `@tensile-tools/auth` and `@tensile-tools/auth-client`.
10. **A cloud KMS.** Not built.
11. **Licence.** Apache-2.0, like the library.
12. **Single sign-on across apps.** Not built.
