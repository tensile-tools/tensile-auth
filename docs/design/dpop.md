# Design: proof of possession for agent tokens (DPoP)

This is the design for binding agent sessions to keys, so a stolen agent token is useless without the agent's private key. It implements DPoP, [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449), for agent session tokens (`tsa_`).

## Goals

- A stolen agent token, sent without a proof from its key, is rejected like any other bad token: the same 401 for the client, and a distinct reason in the audit log for the operator.
- Delegation never loses a binding: a session delegated from a bound session is always bound, to the same key or to its own.
- An operator can require that every new agent session is bound.
- The hot path writes to the database only when the operator chooses a shared replay cache.
- The root package stays dependency-free: JWT parsing lives in package `dpop`, on `go-jose/go-jose` v4, which the module already uses for ID tokens.

## How it works

1. The agent generates an ECDSA P-256 or Ed25519 key pair and keeps the private key.
2. The application computes the key's RFC 7638 SHA-256 thumbprint (`jkt`) with `dpop.Thumbprint` or `dpop.ThumbprintJWK`, and passes it when it creates the agent's session: `DelegateSpec.KeyThumbprint`, `ClaimSpec.KeyThumbprint`, `SignupRequest.KeyThumbprint`, or a DPoP proof at the OAuth token endpoint for token exchange.
3. The store keeps the thumbprint on the session, in `SessionRecord.KeyThumbprint` (column `key_thumbprint`: `pgstore` migration 0015, `sqlitestore` migration 0014).
4. With each request, the agent sends `Authorization: DPoP <token>` and a proof in the `DPoP` header, made with `dpop.Sign`: a JWT signed by its key, naming the method (`htm`), the URL (`htu`), the time (`iat`), a unique ID (`jti`), and the token's hash (`ath`).
5. `authhttp.Middleware`, configured with `authhttp.WithDPoP`, checks the proof with `dpop.Verifier` and passes the result to `Service.Authenticate` in the context, as an `auth.KeyProof`.
6. The service looks up the token as usual, then compares the session's thumbprint with the proof's, and the proof's `ath` with the token, both in constant time. Only then does it call `KeyProof.Spend`, which records the `jti` in a replay cache and fails if it was already there.

## API

Root package (`auth`), standard library only:

- `SessionRecord`, `Principal`, and `SessionInfo` gain `KeyThumbprint`.
- `DelegateSpec`, `ClaimSpec`, and `SignupRequest` gain `KeyThumbprint`. An empty value in `DelegateSpec` inherits the parent's binding.
- `KeyProof` carries a checked proof: `Thumbprint`, `TokenHash`, `Failure`, `AllowUnbound`, and `Spend`. `WithKeyProof` and `KeyProofFrom` put it in and read it from a context.
- `TokenHash` computes the `ath` value of a token.
- `RequireAgentKeys` is a `Service` option that refuses to create unbound agent sessions with `ErrKeyRequired`.
- `ErrProofReplayed` is what `Spend` returns for a replayed proof.
- New reasons for `token_rejected` events: `key_required`, `key_mismatch`, `proof_token_mismatch`, `not_key_bound`, and `proof_replayed`.

Package `dpop`:

- `New` returns a `Verifier`. `WithOrigin`, the public scheme and host, is required. `WithSkew`, `WithReplays`, and `WithClock` are optional.
- `Verifier.Verify` checks a proof without the replay check. `Verifier.KeyProof` and `Verifier.Request` return the `auth.KeyProof` for a request, with a `Failure` reason when the proof fails.
- `ReplayCache` is the replay cache interface. `Memory` is the in-process default; `pgstore.ProofReplays` and `dpop/redisreplay` are shared caches; `dpop/replaytest` is their conformance suite.
- `Sign`, `Thumbprint`, and `ThumbprintJWK` serve clients and applications.
- Rejection reasons: `proof_malformed`, `proof_type`, `proof_algorithm`, `proof_key`, `proof_signature`, `proof_method`, `proof_url`, `proof_time`, and `proof_token_hash`.

Package `authhttp`: `WithDPoP(v)` accepts the `DPoP` scheme. Every 401 then adds `WWW-Authenticate: DPoP algs="ES256 EdDSA"`. A token sent with the `DPoP` scheme to middleware without `WithDPoP` is rejected with reason `dpop_disabled`.

Package `oauth`: `Config.DPoP` checks proofs at the token endpoint for token exchange. Introspection reports `cnf.jkt` and `token_type` `DPoP` for bound tokens, and discovery lists `dpop_signing_alg_values_supported`.

## Proof checks

`dpop.Verifier.Verify` accepts a proof only when all of these hold, in this order:

| Check | Rule | Reason on failure |
|---|---|---|
| Size and form | 1 byte to 8 KiB, compact JWS with three parts | `proof_malformed` |
| `typ` | `dpop+jwt`, compared case-insensitively (RFC 7515, section 4.1.9) | `proof_type` |
| `alg` | `ES256` or `EdDSA`; `none`, `HS256`, RSA, and every other value are rejected before parsing | `proof_algorithm` |
| `crit` | absent | `proof_malformed` |
| `jwk` | present, a valid public key, P-256 for `ES256` or Ed25519 for `EdDSA`; private and symmetric keys are rejected | `proof_key` |
| Signature | verifies with the `jwk`, through `go-jose`'s `ParseSignedCompact` with the same algorithm allowlist | `proof_signature` |
| `jti` | 1 to 256 bytes | `proof_malformed` |
| `iat` | present, an integer | `proof_malformed` |
| `htm` | equals the request method, case-sensitively | `proof_method` |
| `htu` | an absolute `http` or `https` URL with no query or fragment, equal to the request URL without its query, after lowercasing the scheme and host and removing a default port (RFC 3986, section 6.2.2) | `proof_url` |
| Time | `iat` within the skew of the server's time, 60 seconds by default, 1 second to 5 minutes | `proof_time` |
| `ath` | when a token comes with the proof, equals the base64url SHA-256 of the token | `proof_token_hash` |

The path compares byte for byte, so a trailing slash or a different case in the path fails. A proof with more than one `DPoP` header fails with `proof_malformed`.

The verifier checks `htu` against the origin set with `dpop.WithOrigin` and the request's path. It never reads the `Host` header or `X-Forwarded-*` headers, which a client controls: a proof checked against them could be one made for another host that accepts the same token.

## Binding rules

| Where a session is created | Binding |
|---|---|
| `Delegate` from an unbound parent | `DelegateSpec.KeyThumbprint`, or unbound |
| `Delegate` from a bound parent | `DelegateSpec.KeyThumbprint`, or the parent's: never unbound |
| `ClaimAgent` | `ClaimSpec.KeyThumbprint`, or unbound |
| `RegisterAgent` | `SignupRequest.KeyThumbprint`, or unbound |
| Token exchange (`oauth`) | the key of the DPoP proof sent to the token endpoint, or else as `Delegate` |
| Any of these with `RequireAgentKeys` | must end up bound, or the call fails with `ErrKeyRequired` |

Human sessions, personal access tokens, and OAuth access and refresh tokens are never bound.

## Presentation rules

`Service.Authenticate`, `Rotate`, `StepUp`, `RefreshGrant`, and `CollectClaim` check the binding. `CollectClaim` checks the signup session's binding when it is bound, and otherwise the claimed session's, against a proof that covers the signup token. `Inspect` doesn't, so introspection and revocation work without a proof.

| Token | Proof in the context | Result |
|---|---|---|
| Unbound | none | accepted, as before |
| Unbound | any | rejected, `not_key_bound`, unless `AllowUnbound` |
| Bound | none, for example a Bearer token | rejected, `key_required` |
| Any | one that failed its checks | rejected with the proof's reason |
| Bound | from another key | rejected, `key_mismatch` |
| Bound | `ath` for another token | rejected, `proof_token_mismatch` |
| Bound | valid, already spent | rejected, `proof_replayed` |
| Bound | valid, fresh | accepted |

Every rejection matches `ErrUnauthenticated`, and the service records a `token_rejected` event with the session, when known, and the reason. A replay cache that fails returns a server error (HTTP 503), not a rejection.

At the token endpoint, the proof binds the token being issued, so an unbound subject token is accepted with any valid proof (`AllowUnbound`), and the issued token is bound to the proof's key. A bound subject token needs a proof from its own key that covers it with `ath`. Without that rule, a thief could exchange a stolen bound token for one bound to the thief's key.

## Replay cache

`KeyProof.Spend` runs only after the token is found, is live, and agrees with the proof. Only a caller holding a live token, and for a bound token its key, can add IDs to the cache. An attacker with neither can't flood it.

Each ID is recorded under the SHA-256 of the key thumbprint and the `jti`, until `iat` plus the skew, after which the time check rejects the proof anyway.

| Cache | Scope | Cost per accepted proof | Bound |
|---|---|---|---|
| `dpop.Memory` (default) | one process | none outside the process | 100,000 IDs by default (`WithMemorySize`); evicts the least recently recorded |
| `pgstore.ProofReplays` | every server on the database | one `INSERT ... ON CONFLICT` into an unlogged table | expired rows are pruned, up to 10,000 every 1,000 proofs |
| `dpop/redisreplay` | every server on the database | one `SET NX` with an expiry | keys expire on their own |

## Threats

| Threat | Mitigation |
|---|---|
| A bound token leaks, for example in a log | Without the private key, no proof matches the session's thumbprint: `key_required` or `key_mismatch`. |
| A token and a proof are captured together | The proof names one method and URL, works for at most twice the skew, and its `jti` works once per replay cache. |
| A thief rebinds a stolen token through token exchange | A bound subject needs a proof from its own key (`key_mismatch`), covering it (`proof_token_mismatch`). |
| A thief delegates an unbound child from a stolen bound token | Delegation from a bound parent always binds the child, and authenticating the parent needs the key. |
| Algorithm confusion: `none`, `HS256` with the public key as secret, or a key that doesn't match `alg` | An explicit two-algorithm allowlist, checked before and during parsing, and a key type check for the algorithm. |
| A proof carries its own private key, or a symmetric key | Only valid public keys are accepted. |
| Flooding the replay cache to evict IDs | Only callers with a live token can add IDs; the memory cache is bounded. |
| A client probes which check failed | Every failure gets the same 401; only the audit log has the reason. |

## Limits

- **No server nonces.** RFC 9449, section 8 lets a server require a nonce in each proof, to limit proofs that a client creates ahead of time. This version doesn't support them, so a proof made by malware on the agent's machine stays usable for the skew window. Keep the window short.
- **Per-server replay protection by default.** With the in-memory cache and several servers, a captured proof can be replayed once on each server within its window. Use `pgstore.ProofReplays` or `redisreplay` for several servers.
- **Memory eviction.** When the memory cache is full, it evicts IDs whose proofs are still within their window, which reopens those proofs to replay. Size it above the proofs a server accepts within twice the skew.
- **Integer `iat` only.** A fractional `iat`, which RFC 7519 allows, is rejected.
- **Exact paths.** The path isn't percent-decoded before comparison, so a client must send the same encoding as the request.
- **The binding trusts the parent `Principal`.** `Delegate` takes the parent's binding from the `Principal` it's given, as it takes the parent's scopes. A `Principal` built by hand without `KeyThumbprint` produces an unbound child.
- **Unbound sessions keep working.** `RequireAgentKeys` affects only new sessions. Agent sessions created before it was set stay unbound until they end, at most `Policy.AgentMax` (8 hours by default).
- **Signup sessions.** A claimed agent's session is bound only by `ClaimSpec.KeyThumbprint`; it inherits neither the signup session's key nor the claimer's. The agent can show its thumbprint with its claim code. `CollectClaim` still needs a proof from the signup session's key when that session is bound, so a stolen bound signup token can't collect an unbound claimed session. After the signup session's claim deadline, `DeleteExpired` removes it, and only the claimed session's own binding is checked.
- **Token endpoint for other grants.** Only token exchange accepts DPoP. The code, device, and refresh grants issue OAuth tokens, which are never bound.
