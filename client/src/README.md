# src

The TypeScript source of the browser client. `npm run build` compiles it to `../dist/`, which the Go package `client` embeds.

## Contents

| Name | What it holds |
|---|---|
| [`index.ts`](index.ts) | The entry point, which exports the public API |
| [`client.ts`](client.ts) | `createAuthClient`: the ceremonies and their outcomes, step-up, approvals, password-manager sync, and PRF keys |
| [`problem.ts`](problem.ts) | Problem details (RFC 9457) as tensile-auth writes them |
| [`webauthn.ts`](webauthn.ts) | WebAuthn: JSON options in, JSON credentials out, and capability detection |
| [`elements/`](elements) | The Web Components: drop-in sign-in and account screens |
| [`devtools.ts`](devtools.ts) | The developer panel, which works only against a server with dev tools on |

## See also

- [Browser client](../../client/README.md)
