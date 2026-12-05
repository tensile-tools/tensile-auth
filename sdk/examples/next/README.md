# examples/next

A Next.js 16 app on `@tensile-tools/auth/next`: passkey sign-up and sign-in, a page that needs a person, a page that needs a recent proof, an agent's request approved with a passkey, and sessions revoked from another browser. Its `lib/auth.ts`, `app/auth/[...path]/route.ts`, and `app/settings/page.tsx` are the 10-line example from `docs/design/server.md`.

It runs against the mock server in [`../../test/mock.ts`](../../test/mock.ts), which doesn't verify passkey signatures, so it is a test fixture, not a starting point for production. It has no dependencies of its own: it uses `next`, `react`, and `@playwright/test` from the SDK's `node_modules`, and imports the SDK from `../../src` through `tsconfig.json` paths.

## Run the tests

To build the app and run its Playwright tests with Chromium's virtual authenticator, run `just sdk-example`. It starts the mock on port 8787 and the app on port 3000, and needs Chromium for Playwright 1.65 already installed.

## Contents

| Name | What it holds |
|---|---|
| [`lib/auth.ts`](lib/auth.ts) | The adapter, configured from `TENSILE_AUTH_URL` and `TENSILE_AUTH_APP_KEY` |
| [`app/`](app) | The pages and route handlers |
| [`proxy.ts`](proxy.ts) | `auth.gate`, which redirects signed-out navigations and carries rotated cookies |
| [`e2e/`](e2e) | The Playwright tests |
| [`playwright.config.ts`](playwright.config.ts) | Starts the mock and the app, and passes the mock's URL and app key |

## See also

- [The Next.js adapter](../../next/README.md)
