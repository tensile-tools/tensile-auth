# test

The tests of the SDK, which run with Node's test runner against an in-process mock of the server. To run them with the type check and the build, run `just sdk`.

## Contents

| Name | What it holds |
|---|---|
| [`mock.ts`](mock.ts) | A mock tensile-auth server that follows `docs/design/server.md`. It doesn't verify WebAuthn signatures, so it's for tests only |
| [`mock-server.ts`](mock-server.ts) | Serves the mock over HTTP for the example app, with test-only controls under `/mock/` |
| [`core.test.ts`](core.test.ts) | The tests of the core client and webhooks |
| [`contract.ts`](contract.ts) | Type-level checks of the SDK's types against the generated ones. `npm run check` runs them |
| [`adapters.ts`](adapters.ts) | One suite of adapter tests, run for each framework |
| [`express.test.ts`](express.test.ts), [`hono.test.ts`](hono.test.ts) | The suite for Express, over HTTP, and for Hono, in-process |
| [`rebuild.test.ts`](rebuild.test.ts) | The method attestation and the rebuilt request of the Next.js adapter |
| [`clientip.test.ts`](clientip.test.ts) | Forged forwarded headers, the configured header only, `trustedProxies` with IPv4 and IPv6 CIDRs, and `hops` |
| [`body.test.ts`](body.test.ts) | The 1 MiB body limit for webhooks, server answers, and uploads |
| [`proxy.test.ts`](proxy.test.ts) | The proxy's invariant tests, and passkey routes through the proxy |
| [`nextpath.test.ts`](nextpath.test.ts) | The example app's `nextPath`: it follows `next` only to a URL on the app's own origin, including after dot segments are removed |
| [`cache.test.ts`](cache.test.ts) | The cache's rules: on only after `ready`, cleared by `invalidate`, off while the stream is down, and what it never holds |

## See also

- [The SDK](../README.md)
