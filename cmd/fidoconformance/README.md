# FIDO conformance server

`fidoconformance` serves the `passkey` package through the REST API that the FIDO Alliance conformance tool calls in its server tests. Run it by hand before v1.0, and commit the results.

The tool is a desktop application that the FIDO Alliance distributes to registered members, so CI can't run it. The Go tests in this directory check that the server speaks the tool's request and response shapes; they don't replace a run of the tool.

## Run the tests

1. Start the server:

   ```bash
   go run ./cmd/fidoconformance -addr localhost:8443 -origin http://localhost:8443
   ```

2. In the conformance tool, choose **FIDO2 Server - MDS3 Tests**, and set the server URL to `http://localhost:8443`.
3. Select every test, and run them.
4. Export the results, and save them as `results/vX.Y.Z.md` in this directory, with the tool version and the date.
5. For each failure, record whether it's listed in [Failures by design](#failures-by-design). Fix any failure that isn't, before the release.

## How the server maps the tool's API

The tool identifies users by username. The library signs in only with discoverable passkeys and takes no username. The server bridges the two:

| Tool call | Library call |
|---|---|
| `POST /attestation/options` for a new username | `BeginFirstRegistration`, bound to the username |
| `POST /attestation/options` for a known username | `BeginRegistration` through the username's session, which the server refreshes first |
| `POST /attestation/result` | `FinishRegistration`, then `StartSession` for a new user |
| `POST /assertion/options` with a username | `BeginStepUp` of the username's session, so the allowed credentials are that user's |
| `POST /assertion/options` with no username | `BeginLogin`, a discoverable sign-in |
| `POST /assertion/result` | `FinishStepUp` or `FinishLogin` |

## Failures by design

The library makes choices that some conformance tests don't expect. Each choice is documented in [the human login design](../../docs/design/human-login.md). Tests that depend on them fail:

- **Request options are ignored.** Every registration requires a discoverable credential and user verification, and requests no attestation. The server doesn't echo a requested `attestation: "direct"`, `residentKey: "discouraged"`, or `userVerification: "preferred"`.
- **Assertions without user verification are rejected,** even when the options request `userVerification: "discouraged"`.
- **No attestation trust.** The library doesn't check attestation certificates against the FIDO Metadata Service, because it requests no attestation. Tests that expect the server to reject a response with an untrusted or revoked attestation chain fail.
