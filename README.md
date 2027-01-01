# tensile-auth

> [!WARNING]
> **tensile-auth is archived.** v0.5.2 is the last release. Nobody maintains it, and nobody fixes security problems found in it, so don't use it for a new app. If you already run it, plan a move: [the leaving guide](docs/export.md) exports your users.

[![CI](https://github.com/tensile-tools/tensile-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tensile-tools/tensile-auth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/tensile.tools/auth.svg)](https://pkg.go.dev/tensile.tools/auth)
[![npm](https://img.shields.io/npm/v/@tensile-tools/auth?label=npm)](https://www.npmjs.com/package/@tensile-tools/auth)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17526/badge)](https://www.bestpractices.dev/projects/17526)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tensile-tools/tensile-auth/badge)](https://scorecard.dev/viewer/?uri=github.com/tensile-tools/tensile-auth)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Like Better Auth, but built for agents. Open source, for Go and TypeScript.

A person signs in with a passkey. Each agent they hand work to gets its own narrower, shorter-lived session. When an agent tries something risky, the person approves that exact action with one tap, and the agent runs it once.

Read the [docs](docs/README.md), start with the [quickstart](#quickstart), or point your coding agent at [`llms.txt`](llms.txt).

## Archived

Development ran from November 2026 to January 2027. The code stays public under [Apache-2.0](LICENSE) for anyone who wants to read it, fork it, or take parts of it.

What the project taught:

- **A working library isn't a used one.** It had tests, conformance runs, signed releases, and docs, and almost no users. Talk to the people you build for before you build this much.
- **Agent approvals were a solution ahead of its demand.** Few developers were asking for per-action approvals or a tamper-evident audit log. More were asking how to make an MCP server's sign-in work with the clients people already use.
- **A second server is a high price for a TypeScript app.** The SDK needs `tensile-auth-server` running beside the app, and most TypeScript developers expect a package that runs inside it.

What it never finished:

- `tensile-auth-server` has no sign-in with Google, GitHub, or another OpenID Connect provider. Only the Go library does, through `federation`.
- Of the real MCP clients, only Codex CLI completed a sign-in against the example server. [The MCP design](docs/design/mcp.md#not-verified-with-a-real-client) lists the clients that were never tested.
- It had no external security audit.

Parts worth reading: [the security invariants](docs/ARCHITECTURE.md), each one a test; [the MCP authorization design](docs/design/mcp.md); and [the store conformance suite](storetest).

## The idea in code

```go
svc, _ := auth.New(memstore.New())

// After your app has signed alice in:
_, alice, _ := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo:read", "repo:write"}})

// alice registers an agent and hands it a narrower, shorter-lived session.
agent, _ := svc.CreateAgent(ctx, alice, auth.AgentSpec{Name: "Claude Code", Scopes: []string{"repo:read"}})
tok, _, _ := svc.Delegate(ctx, alice, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"repo:read"}})

p, _ := svc.Authenticate(ctx, tok.Reveal()) // p.User == "alice", p.IsAgent() == true
_ = svc.Revoke(ctx, alice.Session)          // the agent's session ends too, immediately
```

Every principal names the human it acts for. A delegated session gets a subset of its parent's scopes, never outlives its parent, and ends when its parent ends.

## Agents ask, people approve

Wrap a risky route with `authhttp.Approvable`:

```go
mux.Handle("DELETE /repos/{id}", authhttp.Public, authhttp.Approvable(auth.Need{Action: "repo.delete", Human: true}, func(r *http.Request) auth.Action {
	return auth.Action{Kind: "repo.delete", Resource: r.PathValue("id"), Summary: "Delete the repository " + r.PathValue("id")}
})(http.HandlerFunc(deleteRepo)))
```

1. **The agent asks.** An agent that calls the route gets a link instead of a yes.
2. **The person taps.** They open the link and approve with a passkey, which signs that exact action.
3. **It runs once.** The agent's retry waits for the decision, runs the route once, and leaves a signed receipt in the audit log.

The [approvals guide](docs/guide.md#9-approvals) covers waiting, notifications, and serverless apps.

## Quickstart

```bash
go get tensile.tools/auth@latest
```

The service, every sign-in route, and one element make a complete passkey sign-in. Error handling is left out here:

```go
store := memstore.New()
limiter, _ := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
svc, _ := auth.New(store, auth.WithLimiter(limiter))
go svc.Run(ctx) // seals the audit log
pk, _ := passkey.New(svc, store, passkey.Config{RPID: "localhost", Origins: []string{"http://localhost:8080"}})
mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins("http://localhost:8080"))
authroutes.Mount(mux, authroutes.Config{Passkeys: pk, PasskeyOnly: true})
```

```html
<tensile-sign-in redirect="/"></tensile-sign-in>
<script type="module" src="/auth/client/elements/index.js"></script>
```

To see it working, run `go run ./examples/quickstart` and open `http://localhost:8080`. [`examples/quickstart`](examples/quickstart/main.go) is the same code with its errors handled. For a complete app with agents, approvals, a CLI, and an MCP server, run `go run ./examples/agents` and follow [its tour](examples/agents/README.md).

## Presets

A preset is a complete configuration in one line. Its name is versioned, so `standard@1` means the same settings forever, and it states the [OWASP ASVS 5.0](docs/security/asvs-5.0.md) level it reaches.

```go
p := preset.MustGet(preset.Standard)
// auditKey is at least 32 random bytes that you keep for the life of the
// audit log, for example from a secret manager.
svc, err := auth.New(store, p.ServiceOptions(auth.WithLimiter(limiter), auth.WithAuditKey(auditKey))...)
```

A preset with passwords needs an audit key: `password.New` refuses to start without one.

| Preset | For | Passwords | Second factor | ASVS 5.0 |
|---|---|---|---|---|
| `consumer@1` | Consumer apps | 8 characters, breached-password check required | Optional | Level 1, and Level 2 except 6.3.3 |
| `standard@1` | Most apps, and the default | 15 characters; no account until the address is confirmed | A passkey offered after the first sign-in | Level 1, and Level 2 except 6.2.12 and 6.3.3 |
| `strict@1` | Admin and finance apps | 15 characters | Required, with a recovery path, before a full session | Level 2 |
| `passkey-only@1` | Apps with no passwords | None | The passkey, with confirmed recovery codes | Level 2 |

To see every setting a preset expands to, run `go run ./cmd/tensile-auth-preset standard@1`.

## No paid tier

Passkeys, two-step sign-in, recovery codes, sign-in with Google, GitHub, or any OpenID Connect provider, the OAuth provider, MCP authorization, and the audit log are all in this library, under [Apache-2.0](LICENSE). Security features never move behind a paid tier.

## How it compares

tensile-auth is an embedded framework: it runs inside your Go binary and stores users in your database. Each row was checked against the project's own repository, docs, or pricing page on 23 November 2026 and again on 3 December 2026.

| Project | Runs as | Licence | Passkeys | Choose it when |
|---|---|---|---|---|
| tensile-auth | A library in your binary | Apache-2.0 | Yes | People and their agents both call your Go app |
| [go-webauthn](https://github.com/go-webauthn/webauthn) | A library in your binary | BSD-3-Clause | Yes | You add passkeys to your own user system |
| [goth](https://github.com/markbates/goth) | A library in your binary | MIT | No | You need sign-in with many OAuth providers |
| [authboss](https://github.com/aarondl/authboss) | A library in your binary | MIT | No | You want password accounts and TOTP in your binary |
| [Ory Kratos](https://github.com/ory/kratos) | A server you operate | Apache-2.0 | Yes | You want identity flows as an API, with your own screens |
| [Zitadel](https://github.com/zitadel/zitadel) | A server you operate | AGPL-3.0 | Yes | You need multi-tenant B2B identity, SAML, and SCIM |
| [Keycloak](https://github.com/keycloak/keycloak) | A server you operate | Apache-2.0 | Yes | You need SAML, LDAP, and enterprise single sign-on |
| Auth0, Clerk, WorkOS | A hosted service | Proprietary | Yes; on Clerk's paid plans, and in WorkOS's hosted sign-in | You'd rather pay than operate identity |

[Better Auth](https://github.com/better-auth/better-auth) (MIT) runs inside your own TypeScript server and has no Go SDK. It adds agents with its [Agent Auth plugin](https://better-auth.com/docs/plugins/agent-auth), which its docs call not yet stable, and keeps its stored audit log in its [paid hosted service](https://better-auth.com/pricing). Choose it when your whole app is TypeScript, or you need organizations, SAML, or SCIM today. These facts were checked on 5 December 2026.

tensile-auth has no SAML, no SCIM, no organizations, and no external security audit, and it is pre-1.0.

## Apps in other languages

`tensile-auth-server` runs the library as one binary, and `@tensile-tools/auth`, the TypeScript SDK, connects a Node, Bun, or Deno app to it, with adapters for Next.js, Express, and Hono. Start with the [Node integration guide](docs/guide-node.md) and the [operator guide](docs/server.md).

```bash
npm install @tensile-tools/auth @tensile-tools/auth-client
```

## Everything it does


- **Human and agent sessions.** Agents can delegate to sub-agents, and every principal still names the responsible human.
- **Delegation only narrows:** a child gets a subset of its parent's scopes, never outlives its parent, and depth is capped.
- **Human login with passkeys, or an email and a password.** `passkey` handles discoverable passkeys with user verification and step-up, `password` handles email and password sign-in held to OWASP ASVS 5.0 Level 2, `recovery` issues one-time recovery codes, and `totp` adds TOTP as a second factor. Adding or removing a factor needs a session that authenticated within 10 minutes, and `Principal.MultiFactor` reports how strongly a session signed in.
- **Passwords that can't weaken an account.** Argon2id hashes, a 15-character minimum, a list of 10,000 common passwords, and an optional breached-password check (`password/pwned`). A password alone is single-factor, and it never stands in for a passkey or TOTP the account has: such an account's password session is never fresh. Sign-up, sign-in, and forgot-password answer the same for every address, nothing locks an account, and a code sent by email never signs anyone in. An account with an unconfirmed address can't use agents.
- **Agents that sign themselves up.** With `auth.WithSignup`, an agent registers itself, gets a sandboxed token and a single-use claim code, and waits for a fresh, multi-factor human to claim it. Unclaimed agents are deleted at their claim deadline.
- **Personal access tokens and OAuth.** Scoped, expiring personal access tokens (`tsp_…`), and an OAuth 2 and OpenID Connect provider with the device flow, the code flow with PKCE, rotating refresh tokens, and token exchange onto delegation. `gh auth login --hostname` works against it.
- **MCP authorization.** The provider is an MCP authorization server: resource indicators (RFC 8707) bind each token to one MCP server, every authorization response carries `iss` (RFC 9207), and clients such as Claude Code and ChatGPT connect with their client ID metadata documents, fetched with SSRF protection, or, behind a flag, with dynamic registration. `mcpauth` makes a server built on the official Go MCP SDK a resource server, with per-tool scopes, and each connected client is a connection you list, audit tool by tool, and revoke on its own.
- **Social login that can't take over accounts.** `federation` signs people in with Google, GitHub, or any OpenID Connect provider. Identities are keyed by the provider's subject, never by email address; linking needs a signed-in, recently verified human; and your sign-up hook alone decides who gets an account.
- **Opaque, checksummed tokens** (`tss_…`, `tsa_…`, `tsp_…`, `tso_…`, `tsr_…`) that secret scanners can detect, and `leakscan`, which revokes a token when a scanner reports it. Only their SHA-256 is stored, and the `Token` type redacts itself everywhere.
- **Agent tokens bound to keys.** With DPoP (RFC 9449), an agent's token works only with a fresh proof signed by the agent's private key, so a leaked token alone gets nowhere. `auth.RequireAgentKeys` refuses to create unbound agent sessions.
- **Quotas.** `auth.WithQuota` checks a hook before agent creation, signup, claims, delegation, and personal access token creation. The built-in `auth.Caps` caps enabled agents per human and live sessions per agent, and a quota that fails refuses the action.
- **Rotation** with a 10-second grace window. Reusing a rotated-out token revokes the whole session tree.
- **`net/http` middleware** that accepts `Bearer`, `DPoP`, `gh`'s `token` scheme, git's Basic auth, and cookies, with CSRF protection built in.
- **A built-in audit log.** Every session start, delegation, rotation, revocation, agent change, and detected token reuse is recorded in the same transaction as the change. Failed sign-ins, throttled attempts, rejected tokens, and denied requests are recorded too, with the client, and bounded so attackers can't flood the table. Read it with `svc.Events`. Events are sealed into a hash chain, so `svc.VerifyAudit` detects edits and deletions, and signed checkpoints catch a rebuilt chain.
- **Rate limiting built in.** `ratelimit` throttles sign-in attempts per client and per identified user, with counters in memory, Redis or Valkey, or PostgreSQL, so every server shares them. Attackers can slow themselves down but can't lock anyone else out.
- **Fast checks across servers.** `cachestore` caches token lookups, and `pgstore.Watch` clears every server's cache through Postgres `LISTEN/NOTIFY` when any server revokes or rotates a token. If the watcher loses its connection, the cache switches itself off.
- **An admin API.** `authadmin` serves versioned JSON routes that your administrators, human or agent, use to inspect users, sessions, delegation trees, and agents, revoke them, page through the audit log, and see alerts. You mount it behind your own admin check, and an OpenAPI 3.1 document describes it.
- **Leave in one command.** `tensile-auth-server export` writes every person's address, password hash, passkeys, TOTP secret, recovery codes, and identities to one age-encrypted file, and `import` signs them all in elsewhere as the same user. It also imports from Auth0, Clerk, and Supabase. See [the leaving guide](docs/export.md).
- **A `Store` interface** with in-memory, SQLite, and PostgreSQL stores, and a conformance suite that every store must pass.


## Protect an MCP server with the sign-in you already have

You don't need the library's provider to use `mcpauth`. If your authorization server, such as Auth0, Okta, Keycloak, or Clerk, issues JWT access tokens, verify them with `mcpauth.JWT`:

```go
v, err := mcpauth.JWT(mcpauth.JWTConfig{
	Issuer:   "https://example.us.auth0.com/", // exactly as the tokens' iss holds it
	Audience: "https://notes.example.com/mcp", // configure your server to put this in aud
})
p, err := mcpauth.New(mcpauth.Options{
	Resource:             "https://notes.example.com/mcp",
	AuthorizationServers: []string{"https://example.us.auth0.com/"},
	Verifier:             v,
	Scopes:               []string{"notes:read"},
	ToolScopes:           map[string][]string{"notes_list": nil, "notes_add": {"notes:write"}},
})
p.Register(mux, "/mcp", server, &mcp.StreamableHTTPOptions{Stateless: true})
```

The verifier finds the keys through the issuer's metadata, accepts only asymmetric signatures, and requires the issuer, an expiry, and your MCP server as audience. A JWT can't be revoked before it expires, so keep tokens short or set `MaxAge`.

If your application has its own login but no OAuth server, `authhttp.Bridge` puts that login in front of the library's provider and consent page. See [`examples/mcpserver`](examples/mcpserver) with `-own-login`, and [the design](docs/design/mcp-existing-auth.md).

An MCP server in a Node, Bun, or Deno app on `tensile-auth-server` doesn't use `mcpauth`: it serves its metadata and its 401 challenge itself, and checks each request with the SDK's `check` and `resource`. See [A TypeScript MCP server](docs/guide.md#a-typescript-mcp-server).

## Learn more

- The [integration guide](docs/guide.md) walks through a Go app from sign-in to agents.
- Coding agents start from [`llms.txt`](llms.txt) and the [skill](skills/tensile-auth/SKILL.md). To use the skill in Claude Code, copy `skills/tensile-auth` into your project's `.claude/skills/`.
- Every error clients can see is in the [error catalog](docs/errors.md).
- The design decisions and the security invariants (each one a test) are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
- Releases are listed in [`CHANGELOG.md`](CHANGELOG.md), and [`docs/RELEASING.md`](docs/RELEASING.md) describes the release gate.

## Packages

| Package | Purpose |
|---|---|
| `auth` | Sessions, delegation, tokens, agent signup, personal access tokens, OAuth grants, quotas, the audit log and its hash chain, and errors. Standard library only |
| `authhttp` | Middleware (Bearer, DPoP, `token`, Basic, and cookies), `Require`, `RequireScope`, `RequireFresh`, and cookie helpers |
| `authadmin` | Admin API: users, sessions, agents, revocation, the audit log, and alerts, with an OpenAPI document |
| `memstore` | In-memory `Store` for tests and examples |
| `sqlitestore` | SQLite `Store` for local and small installs (cgo-free) |
| `pgstore` | PostgreSQL `Store` (pgx v5) for servers, `Watch` to keep caches fresh across servers, `NewRateLimits` for rate-limit counters, and `NewProofReplays` for DPoP proof IDs |
| `passkey` | Passkey registration, sign-in, and step-up (go-webauthn) |
| `password` | Email and password sign-up, confirmation, sign-in, step-up, change, reset, and address change, with Argon2id (x/crypto) |
| `password/pwned` | An opt-in breached-password check against the Have I Been Pwned range API |
| `preset` | Versioned presets: a complete configuration in one line, with its ASVS level |
| `recovery` | One-time recovery codes |
| `totp` | TOTP as a second factor, with sealed secrets |
| `federation` | Sign-in with Google, GitHub, and other OpenID Connect providers, with safe account linking (zitadel/oidc, x/oauth2) |
| `ratelimit` | A ready-made limiter for sign-in attempts, with an in-memory backend |
| `ratelimit/redislimit` | Rate-limit counters in Redis or Valkey (go-redis/redis_rate) |
| `ratelimit/limittest` | Conformance suite for rate-limit backends |
| `dpop` | DPoP proofs of possession for agent tokens: verification, signing for clients, and an in-memory replay cache (go-jose) |
| `dpop/redisreplay` | DPoP replay cache in Redis or Valkey |
| `dpop/replaytest` | Conformance suite for replay caches |
| `leakscan` | Handler for secret-scanning alerts that revokes leaked tokens (GitHub's format) |
| `oauth` | OAuth 2 and OpenID Connect provider: device flow, code flow, refresh, token exchange, resource indicators, client ID metadata documents, and dynamic registration (zitadel/oidc) |
| `mcpauth` | Protects an MCP server built on the official Go SDK: Protected Resource Metadata, audience checks, per-tool scopes, audited tool calls, and verifiers for this library's tokens, introspection, and JWT access tokens from another authorization server (modelcontextprotocol/go-sdk) |
| `authexport` | Export every sign-in record to one age-encrypted file, and import it into another store as the same users (filippo.io/age) |
| `cachestore` | Short-lived cache of token lookups that wraps any `Store` |
| `server` | The tensile-auth server: the library as one binary for apps in any language, with its configuration, startup checks, and health endpoints. `cmd/tensile-auth-server` runs it; the [operator guide](docs/server.md) covers installing, configuring, and running it |
| `sdk` | `@tensile-tools/auth`, the TypeScript backend SDK for the server, with Next.js, Express, and Hono adapters. A Node, Bun, or Deno app uses it to proxy `/auth/` and check each request; the [Node integration guide](docs/guide-node.md) walks through it |
| `storetest` | Conformance suites for stores: `storetest.Run(t, newStore)`, and `RunFactors`, `RunSignup`, `RunSignupSettings`, `RunDevices`, `RunIdentities`, `RunEmails`, and `RunTransfer` for the optional store interfaces |

To see passkey sign-up, sign-in, step-up, and recovery codes in a browser, run `go run ./examples/passkeyapp` and open `http://localhost:8080`. To sign the gh CLI in to a server built on the library, see `examples/ghserver`. To connect Claude Code to an MCP server protected by the library, see [`examples/mcpserver`](examples/mcpserver/README.md). The [security self-assessment](docs/security/asvs-5.0.md) maps the library to OWASP ASVS 5.0.

## Repository layout

The Go files in the root folder are package `auth`; its documentation is in [`doc.go`](doc.go). Each package in the table above has its own folder, and every folder has a `README.md` that lists what's in it. The other folders:

| Folder | What it holds |
|---|---|
| [`docs/`](docs) | The integration guide, the server's operator guide, the error catalog, the design and security invariants, the release process, and the designs behind each feature |
| [`examples/`](examples) | Runnable applications built on the library |
| [`client/`](client) | The browser client, in TypeScript, and its compiled build that `authroutes` serves |
| [`skills/`](skills) | The agent skill and the test that keeps its recipe compiling |
| [`cmd/`](cmd) | `tensile-auth-server`, the server; `tensile-auth-preset`, which prints a preset; and the FIDO conformance server |
| [`internal/`](internal) | Packages the library shares but applications can't import |
| [`tools/`](tools) | The development tools, in their own module, and the common-password generator |
| [`bench/`](bench) | The coding-agent benchmark |
| [`conformance/`](conformance) | The OpenID conformance run against `examples/ghserver` |
| [`.github/workflows/`](.github/workflows) | The CI, fuzzing, workflow audit, and conformance workflows |
| [`.githooks/`](.githooks) | The pre-commit hook that `just hooks` installs |

## Development

Needs Go 1.26+, [`just`](https://github.com/casey/just) and [`golangci-lint`](https://golangci-lint.run) v2.

```bash
just hooks   # once: run fmt-check and lint before every commit
just ci      # everything CI runs: actions-check, fmt-check, lint, tidy-check, test (race), vuln
just fuzz    # every fuzz target, FUZZTIME=10s each by default
just fuzz-changed  # only the targets your changes since origin/main can affect
just cover   # coverage report
just test-pg # Postgres store tests in a throwaway Postgres 18 container (needs Docker)
just test-redis # Redis limiter and DPoP replay cache tests in a throwaway Valkey 8 container (needs Docker)
just test-gh # the real gh CLI against examples/ghserver on port 443 (Linux, needs gh)
just api-check # API compatibility with the latest release tag (gorelease)
```

Licence: [Apache-2.0](LICENSE). The project is archived and takes no issues, pull requests, or security reports; see [`SECURITY.md`](SECURITY.md).
