# @tensile-tools/auth

The backend SDK of the tensile-auth server. A Node, Bun, or Deno app uses it to check each request with the server in one call, to act for a person, and to verify webhooks. It has no runtime dependencies: it uses only `fetch`, Web Crypto, and Web Streams.

It is versioned with the Go library:

```sh
npm install @tensile-tools/auth @tensile-tools/auth-client
```

## Use it with Next.js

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

The browser talks to the app's own origin: the proxy route forwards `/auth/*` to the server, so sessions stay in `__Host-` cookies and the [browser client](../client/README.md) works unchanged. Every page or handler checks its need with the server, which decides, records, and explains. See [`examples/next`](examples/next/README.md) for the whole app.

## Use it without a framework

```ts
import { createTensile } from '@tensile-tools/auth'

const auth = createTensile({ url: process.env.TENSILE_AUTH_URL!, appKey: process.env.TENSILE_AUTH_APP_KEY! })

const r = await auth.check({
  credential: { cookie: sessionCookieValue },
  request: { method: 'DELETE', url: 'https://app.example.com/repos/7', client_ip: ip },
  need: { action: 'repo.delete', human: true, assurance: 'multi', within: '10m' },
})
if (!r.allowed) return problemResponse(r.problem)
```

- `check({credential, request, need?, approval?, resource?, signal?})` calls `POST /v1/check`. It returns `{allowed: true, principal}` or `{allowed: false, problem}`, with `set_cookies` and `headers` to copy onto the app's response. It never throws for a refusal. It throws a `TensileError` only when the server can't decide: an outage, a timeout, or a bad or throttled app key. Answer those with 503, never 401.
- `credentialOf(request)` reads a request's credential as `authhttp.Middleware` does: `Authorization` first, with `DPoP` for the DPoP scheme, then the `__Host-session` cookie.
- `requestInfo(request, clientIp)` describes a request for `check`.
- `as(subject).agents.create`, `.agents.delegate`, `.approvals.request`, and `.sessions.tree` act for a person. `subject` is that person's credential, or a request that carries it: the app key alone never acts for anyone. A refusal throws a `ProblemError`.
- `users.get(id)` returns a user's summary, `{id, email, email_verified, live_sessions, agents, last_seen_at}`, or `undefined`.
- `meta()` returns the server's version. The first call to the server also checks it, and warns when the server is older than the SDK.
- `webhooks.verify(request)` checks a Standard Webhooks signature with `webhookSecret`, refuses a timestamp more than 5 minutes from now, and returns the event. Hooks such as `sign_up` are signed the same way.
- `webhooks.answer(event, answer)` answers a hook, `sign_up` with `{allow, user_id?}` or `session_scopes` with `{scopes}`, signed for the hook's own `webhook-id`. The server refuses an answer without that signature and fails closed: a sign-up gets 503, and a session gets no scopes.
- `proxy(routes)` returns the proxy for the browser routes, a Fetch API handler. It forwards `/auth/`, and `/admin/`, `/login/oauth/`, `/login/device/`, and `/.well-known/` only when `routes` turns them on. It forwards only the library's cookies and a fixed set of headers, adds the app key and the client's address, never returns the app key, and caps request bodies at 1 MiB.
- `onFirstSeen(principal)` runs the first time the process sees a user ID, before the request continues, so the app can create its own row for that user.

`createTensile` refuses an `http://` server URL unless the host is loopback, a private address, or a single-label name such as `tensile-auth` on a Compose network. Every call has a 5-second timeout, set with `timeoutMs`, and `check` never retries; a check that waits for an approval gets its wait on top. The proxy waits up to 30 seconds for the `/auth/` routes, and up to 65 seconds for `/auth/claims/`, which long-polls for up to 60 seconds.

## Wait for an approval

An agent that an approvable route refuses gets an approval and retries with `Tensile-Approval: <id>`. With `Prefer: wait=N` on the retry, the route holds the request until the person approves or denies, and runs once, so the agent doesn't poll. The server holds the app's check call, so the app keeps no state between the two requests.

`approvalWait`, in seconds from 0 to 60 or a duration such as `'25s'`, caps the wait and is the wait the refusal offers in `wait_hint`:

| Where the app runs | Default | Why |
|---|---|---|
| A long-running server | 50 | Under the common 60-second idle timeout of load balancers |
| A detected serverless platform: `VERCEL`, `AWS_LAMBDA_FUNCTION_NAME`, `NETLIFY`, or an edge runtime | 0 | The SDK can't read the function's limit, and a function stopped mid-wait can spend the approval without running the route. The agent retries after `Retry-After` instead |

On serverless, turn waiting on with the function's limit, and keep `maxDuration >= approvalWait + 5`:

```ts
// app/api/repos/[id]/route.ts, on Vercel
export const maxDuration = 30
export const DELETE = auth.approvable(need, describe, handler, { wait: 25 })
```

- The wait is the smallest of the agent's `Prefer`, the route's `wait` or `approvalWait`, 60 seconds, and the approval's remaining life. A retry without `Prefer` doesn't wait.
- `approvable` in each adapter takes `{ wait }` to replace `approvalWait` for one route. `auth.approvalWait` reports the value in effect.
- A waiting check's timeout is its wait plus `timeoutMs`, so a wait that runs out is `approval_pending` with `Retry-After`, never a `TensileError`.
- The check ends when the agent disconnects. Express builds the signal from the response's `close` event; Hono and Next.js use `req.signal`. Without an adapter, pass `signal` and `approval.wait` to `check`.
- The server holds at most 4 waits for each agent and 256 for each app key on each replica; over either, the retry answers at once. A server older than this ignores `Prefer` and answers at once.

## Cache checks

Every `check` calls the server by default, so a revocation applies to the next request. A long-running process can cache allowed answers instead:

```ts
const auth = createTensile({ url, appKey, cache: true })
```

The cache follows the server's own cache rules:

- It holds `GET /v1/events/stream` open, and serves nothing until the stream sends `ready`.
- Each `invalidate` event clears it, so a revocation reaches it within 100 milliseconds. The stream carries no session hashes, so every change clears everything.
- When the stream ends, fails, or stays silent for 45 seconds, it serves nothing until the next `ready`. It reconnects after 1 second, backing off to 30.
- It holds only allowed answers that set no cookie, for at most 30 seconds and never past the session's expiry, keyed by the SHA-256 of the credential and the facts the answer depends on.
- It never caches a DPoP request, an approval, or a need with `within` or `assurance`.

Set `cache: { ttlMs, maxEntries }` to hold answers for less time or hold fewer of them. `auth.cache.active` and `auth.cache.size` report its state, and `auth.close()` stops the stream. Leave it off on serverless runtimes, which can't hold a stream.

## Adapters

| Import | For |
|---|---|
| [`@tensile-tools/auth/next`](next/README.md) | Next.js 16 and later, App Router |
| [`@tensile-tools/auth/express`](express/README.md) | Express 5 |
| [`@tensile-tools/auth/hono`](hono/README.md) | Hono 4 and 5 |

Each adapter has the same parts: a proxy for the browser routes, a principal, a need, an approvable need, and calls on a person's behalf. Its framework is an optional peer dependency.

## Contents

| Name | What it holds |
|---|---|
| [`src/`](src) | The TypeScript source |
| [`test/`](test) | The tests and the mock server they run against |
| [`e2e/`](e2e) | The contract test against the real server, and the software passkey it signs up with |
| [`next/`](next), [`express/`](express), [`hono/`](hono) | The adapters' READMEs |
| [`examples/next/`](examples/next) | A Next.js app with Playwright tests against the mock |
| [`package.json`](package.json), [`package-lock.json`](package-lock.json) | The package and its development dependencies |
| [`tsconfig.json`](tsconfig.json), [`tsconfig.build.json`](tsconfig.build.json) | The TypeScript settings for the type check and for the build |

## Check it

To type-check, test, and build the SDK, run `just sdk`. It needs Node 22.18 or later, which runs TypeScript without a build step.

To build the example app and run its Playwright tests, run `just sdk-example`.

To check the SDK against the real server, run `just sdk-e2e`. It needs Go, at least 1,500 MB of free disk, and 20% of free memory.

## The contract

`src/gen/api.ts` is generated from the server's `server/openapi.json`. To regenerate it after the document changes, run `npm run gen` in `sdk/`. `just sdk` fails when the committed file differs from a fresh generation.

`src/api.ts` narrows the generated types, for example `assurance` to its 4 values, and `test/contract.ts` fails the type-check when the SDK sends or reads a field the document lacks.

`just sdk-e2e` builds the server, starts it with SQLite, and checks the SDK against it with a real app key and a real passkey sign-up: `/v1/check`, the routes that act for a person, an agent's approval from request to redeem, approval waits, the proxy, the Hono adapter, the cache, and hook answers.

## See also

- [The server and SDK design](../docs/design/server.md)
- [The browser client](../client/README.md)
