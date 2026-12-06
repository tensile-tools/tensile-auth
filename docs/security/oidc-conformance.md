# OpenID conformance

This page describes how the OpenID Foundation's conformance suite tests the `oauth` provider, and records the results.

## What runs

The `conformance` workflow (`.github/workflows/conformance.yml`) runs on every version tag, as a job of the `release` workflow that must pass before anything is published, and on demand from the Actions tab or with `gh workflow run conformance.yml --ref <branch>`. It starts the suite's prebuilt images (`registry.gitlab.com/openid/conformance-suite`, pinned to a release), MongoDB, and `examples/ghserver` in one Docker network, and runs two test plans with the suite's `scripts/run-test-plan.py` in development mode:

- `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`: the code flow, ID tokens, userinfo, `prompt`, `max_age`, code reuse, refresh tokens, and key handling.
- `oidcc-config-certification-test-plan`: the discovery document and the key set.

The suite drives a scripted browser through the example's demo sign-in page and consent page. Its configuration is in `conformance/tensile.json`; the two static clients are `ConformanceClients` in `examples/ghserver`.

To run it on your machine, run:

```bash
SUITE_DIR=path/to/conformance-suite conformance/run.sh
```

`SUITE_DIR` is a checkout of `gitlab.com/openid/conformance-suite` at the same release as the images, for its scripts. The script needs Docker, Go, and Python 3 with `httpx` and `pyparsing`. Results are written to `conformance/results`.

## Results

Run on 14 November 2026 with the suite's `latest` images and `main` scripts: 0 failures. CI runs the same plans with the `release-v5.3.4` images and scripts.

| Plan | Passed | Review | Warning | Skipped |
|---|---|---|---|---|
| `oidcc-basic-certification-test-plan` (35 modules) | 24 | 4 | 3 | 4 |
| `oidcc-config-certification-test-plan` | 1 | 0 | 0 | 0 |

- **Review** means the module passed and saved a screenshot for a person to check: the second sign-in page for `oidcc-prompt-login` and `oidcc-max-age-1`, and the error page for an unregistered redirect URI (`oidcc-ensure-registered-redirect-uri`) and for a redirect URI only inside a request object (`oidcc-ensure-request-object-with-redirect-uri`).
- **Warnings**, all expected:
  - `oidcc-codereuse-30seconds`: a reused code fails, but the tokens it already issued stay valid. RFC 6749 says the server "should" revoke them; doing so needs a record of every redeemed code.
  - `oidcc-ensure-request-with-acr-values-succeeds`: the provider ignores `acr_values` and issues no `acr` claim.
  - `oidcc-claims-essential`: the provider ignores the `claims` request parameter; claims follow scopes.
- **Skipped**, as expected: `oidcc-scope-address`, `oidcc-scope-phone`, and `oidcc-scope-all`, because discovery doesn't list the `address` and `phone` scopes, and `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`, because the provider rejects request objects with `request_not_supported`.

The suite found three defects, which are fixed: token responses lacked `Cache-Control: no-store`, ID tokens carried scope claims that belong in userinfo, and request objects were rejected before the redirect URI was verified, so the client never heard why.

## Expected failures and warnings

`conformance/expected-failures.json` lists every result that isn't a pass, with the reason. The job fails on any other failure or warning, and on an expected one that stops happening.

## Not covered

- **Dynamic client registration, the implicit and hybrid flows, form post, and logout.** The provider doesn't implement them, so their plans don't apply.
- **Certification.** Certification is submitted from a deployed instance. The project doesn't pay for certification; the suite's results stand in for it.
- **The server binary.** The suite runs against `examples/ghserver`, not `tensile-auth-server`, which serves no sign-in or consent page for the suite's scripted browser to drive. [The server design](../design/server.md#decisions-made-while-building-the-app-api) lists what a run against the server needs.
- **The device flow and token exchange.** The suite has no plans for them; `oauth` tests them, and `TestRealGH` runs the real gh CLI through the device flow.
