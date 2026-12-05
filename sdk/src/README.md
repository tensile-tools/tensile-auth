# src

The TypeScript source of `@tensile-tools/auth`. `npm run build` compiles it to `../dist/`, which Git ignores.

## Contents

| Name | What it holds |
|---|---|
| [`index.ts`](index.ts) | The entry point of `@tensile-tools/auth` |
| [`core.ts`](core.ts) | `createTensile`: `check`, `as(subject)`, `users`, `meta`, and transport safety |
| [`proxy.ts`](proxy.ts) | The proxy for the browser routes, a Fetch API handler |
| [`cache.ts`](cache.ts) | The opt-in cache of check answers, and the event stream that clears it |
| [`transport.ts`](transport.ts) | Which server URLs the SDK talks to |
| [`clientip.ts`](clientip.ts) | The client's address, from the one forwarded header `trustProxy` names, sent by a proxy in `trustedProxies` |
| [`body.ts`](body.ts) | Body reads with a 1 MiB limit |
| [`adapt.ts`](adapt.ts) | What every adapter does with a request: `decide` turns `/v1/check` into a principal or a response |
| [`next.ts`](next.ts), [`express.ts`](express.ts), [`hono.ts`](hono.ts) | The Next.js, Express, and Hono adapters |
| [`rebuild.ts`](rebuild.ts) | Rebuilds the request a Server Component or Server Action serves, unsafe unless `gate` attested its method |
| [`problem.ts`](problem.ts) | The browser client's `Problem` and `Challenge`, re-exported, and problem responses |
| [`webhooks.ts`](webhooks.ts) | Standard Webhooks verification |
| [`gen/api.ts`](gen/api.ts) | The types of the `/v1` API, generated from `server/openapi.json` with `npm run gen`. Don't edit it |
| [`api.ts`](api.ts) | The generated types, narrowed for the SDK, and the types of the routes the server doesn't serve yet |

## See also

- [The SDK](../README.md)
