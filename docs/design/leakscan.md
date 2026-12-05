# Design: leaked-token revocation

This is the design for package `leakscan`, which revokes session tokens that a secret scanner finds in public. It matches the request format of GitHub's [secret-scanning partner program](https://docs.github.com/en/code-security/secret-scanning/secret-scanning-partnership-program/secret-scanning-partner-program). Nothing in this repository registers with GitHub or with any other service; [Register with GitHub](#register-with-github) describes what a self-hosting administrator does later.

## Goals

- A token that appears in public stops working within seconds of the scanner reporting it, together with every session delegated from it.
- Only the scanner can trigger a revocation. Anyone else who sends a request changes nothing and learns nothing.
- Every leak is in the audit log, with where the scanner found the token.
- The work for one request is bounded, so the endpoint can't be used to load the database.

## How it works

1. GitHub finds a string that matches the token pattern, for example `tss_` followed by 49 base62 characters, in a public repository, package, or log.
2. GitHub sends a `POST` to the endpoint that the administrator registered. The body is a JSON array of matches. The `Github-Public-Key-Identifier` header names the signing key, and the `Github-Public-Key-Signature` header holds a base64 DER ECDSA signature over the SHA-256 of the raw body.
3. `leakscan.Handler` asks the service's limiter whether to proceed, reads at most `Limits.MaxBody` bytes, and verifies the signature with `crypto/ecdsa.VerifyASN1` against GitHub's published key with that identifier.
4. The handler rejects the request if it saw the same signed body within `Limits.ReplayWindow`.
5. For each match, at most `Limits.MaxTokens`, the handler calls `auth.Service.RevokeLeaked`. It checks the token's format and checksum, looks the token up by its SHA-256 hash, and, if a session holds it, revokes that session's tree and records a `token_leaked` event.
6. The handler answers `200` with one entry for each distinct token:

   ```json
   [{"token_hash": "<SHA-256 of the token, hex>", "token_type": "tensile_session", "label": "true_positive"}]
   ```

Request body, as GitHub sends it:

```json
[{"token": "tss_…", "type": "tensile_session", "url": "https://github.com/octo/repo/blob/0123abc/.env", "source": "content"}]
```

## API

```go
// Root package.
func (s *Service) RevokeLeaked(ctx context.Context, raw, source string) (bool, error)
const EventTokenLeaked EventKind = "token_leaked"
// Event.Source: where the token was found.

// Package leakscan.
func New(svc *auth.Service, opts ...Option) (*Handler, error)
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request)
func WithKeySource(src KeySource) Option   // for tests
func WithHTTPClient(c *http.Client) Option // the URL stays KeysURL
func WithLimits(l Limits) Option
func GitHubKeys(c *http.Client) KeySource
const KeysURL = "https://api.github.com/meta/public_keys/secret_scanning"
```

To mount the handler, put the client key in the context, as for every other endpoint:

```go
h, err := leakscan.New(svc)
if err != nil {
	return err
}
mux.Handle("POST /leakscan", withClientIP(h))
```

`RevokeLeaked` is in the root package because it needs the store. It is safe only for reports whose origin you verified, which is what `leakscan` does.

## Decisions

| Decision | Why | Rejected |
|---|---|---|
| Revoke the tree for any matching hash: current, rotated out, or retired, live or not | A rotated-out token in public means the session's tokens are exposed, and reuse detection already treats a retired token as theft. An expired or idle parent can still have live delegated sessions. Revocation is idempotent | Revoking only live, current tokens |
| `true_positive` means the token is one this service issued, in any state | The label is feedback on how well the pattern matches. It doesn't reveal whether the token still worked | `true_positive` only for live tokens, which would tell the scanner whether a session was live |
| False positives record nothing | Nothing changed. Malformed and unknown tokens come from a signed request, so they aren't failed attempts | A `token_leaked` event with Count 0 for unknown tokens |
| Replays are keyed on the SHA-256 of the key ID and the body, not on the signature | ECDSA signatures are malleable: (r, s) and (r, n − s) both verify, and so does a fresh signature of the same body | Keying on the signature bytes |
| Each token hash is handled once per replay window | A token that appears in many places is reported many times; the first report revokes it | Looking up and revoking on every report |
| A store outage returns `503` and forgets the request, so GitHub's retry isn't a replay | Revocation is idempotent, and a lost report leaves a leaked token live | Treating the retry as a replay |
| The key URL is a constant, and the default client follows no redirects | The handler can't be pointed at an internal host by configuration or by a redirect | A configurable key URL |
| Keys are cached for 1 hour; an unknown key ID fetches them again, at most once a minute | GitHub can rotate keys at any time, and an attacker can send made-up key IDs without limit | Fetching on every unknown key ID; fetching on every request |
| Keys must be ECDSA P-256 in a PEM `PUBLIC KEY` block, or the whole key document is rejected | A partially valid document is a sign of a broken or hostile response | Skipping invalid keys |
| `Event.Source` is part of the [audit chain](audit-chain.md) hash, after `Until` | A leak's source is evidence, so editing it must break the chain like any other field | Leaving it out of the hash |
| Bad signatures are `factor_rejected` events with reason `signature_invalid` | They are failed attempts, so they share the bounds of [`FailureLimits`](../../failures.go) and are counted by the limiter | A new event kind |
| Every rejected request gets the same plain `400 Bad Request`, except `405`, `413`, `429`, and `503` | Responses don't say which check failed. Logs do | Error messages in the body |

## Limits

| Limit | Default | Why |
|---|---|---|
| `MaxBody` | 1 MiB | About 4,000 matches; GitHub doesn't publish a maximum batch size |
| `MaxTokens` | 1,000 per request | Bounds store lookups and revocations per request. A larger batch is refused with `413` before any lookup |
| `KeyTTL` | 1 hour | GitHub's unauthenticated API allows 60 requests per hour for each IP address |
| `KeyRefetch` | 1 minute | Bounds fetches caused by made-up key IDs |
| `ReplayWindow` | 24 hours | GitHub sends no timestamp, so the window is the only replay bound |
| `MaxRemembered` | 100,000 bodies and 100,000 tokens | Bounds memory. Beyond it, the oldest entries are forgotten first |

## Security properties

| Property | Test |
|---|---|
| Unsigned, wrongly signed, tampered, or unpublished-key requests change nothing and are audited | `leakscan: TestBadSignaturesAreRejected` |
| A key ID that isn't cached fetches the keys again, at most once for each `KeyRefetch`; keys expire after `KeyTTL` | `leakscan: TestUnknownKeyIDsRefetchAtMostOncePerInterval`, `leakscan: TestKeysExpireAfterTheirTTL` |
| A replay, with the same, a fresh, or a malleated signature, is rejected within the window | `leakscan: TestReplaysAreRejected` |
| A leaked token revokes its session and every session delegated from it, in any state, and nothing else | `TestLeakedTokensRevokeTheirTree`, `TestLeakedTokensAreRevokedInAnyState`, `storetest: LeakRevocationKeepsItsSource` |
| False positives, mismatched hashes, and mismatched kinds change nothing | `TestLeakFalsePositivesChangeNothing`, `TestLeaksMustMatchTheSessionsHashAndKind` |
| Responses hold only token hashes, types, and labels | `leakscan: TestResponsesRevealOnlyHashesAndLabels` |
| Bodies and batches are bounded, and the limiter runs before any other work | `leakscan: TestOversizedRequestsAreRejected`, `leakscan: TestTheLimiterRunsBeforeAnyWork` |
| Keys come only from `KeysURL`, redirects aren't followed, and only P-256 keys are accepted | `leakscan: TestGitHubKeysReadsOnlyTheKeysURL`, `leakscan: TestGitHubKeysRejectsBadDocuments` |

`FuzzParseAlerts` sends signed, arbitrary bodies through the handler and checks that it answers only `200`, `400`, or `413`, and that a `200` has at most `MaxTokens` results.

Mutation checks, run by hand: each of these 16 changes makes a test fail. Skipping the signature check, hashing half the body, ignoring the key ID, removing the replay check, keying replays on the signature, letting one token past `MaxTokens`, keeping a failed request in the replay window, skipping the limiter, removing the refetch throttle, accepting other curves, skipping the revocation, revoking the parent instead, skipping the hash comparison, skipping the kind comparison, storing the source uncleaned, and dropping the count from the observer's event.

## Leaked claim codes

A leaked agent claim code (`tsk_…`) lets anyone who finds it claim the agent. The handler labels it `true_positive` and `RevokeLeaked` deletes the unclaimed agent that holds it, with every session of the agent, in one transaction (`SignupStore.DeleteSignup`). The agent has to sign up again. A code that was already used, or whose agent expired, is labeled `false_positive`.

## Limitations

- **The replay window is per process.** With several servers, a captured request can be replayed once on each. The effect is a second, idempotent revocation and a repeat of the labels the scanner already has. A shared window can use the same backends as `ratelimit`.
- **A lost response looks like a replay.** If GitHub doesn't receive the `200` and sends the same body again, it gets `400`. The tokens are already revoked.
- **`Event.Source` is reported by the scanner.** It's cleaned and cut to 512 bytes, but it can be any URL. Display it as text.
- **No notification.** The library records the event and the observer receives it. Emailing the user is the application's job.

## Register with GitHub

This is a future step for a self-hosting administrator. Nothing in this repository does it, and this project doesn't take part in the partner program.

1. To make the token pattern unique, choose a token brand with `auth.WithTokenBrand`, for example `ex`, so tokens look like `exs_…` and `exa_…`.
2. Mount the handler at a public HTTPS URL, for example `https://git.example.com/leakscan`.
3. Send GitHub, through the partner program's contact address, the token type names, for example `example_session` and `example_agent_session`; a regular expression for each, for example `\bexs_[0-9A-Za-z]{49}\b`; the endpoint URL; and a test token.
4. After GitHub confirms, test the endpoint with the token that GitHub commits to a test repository, and check the `token_leaked` event in the audit log.

To report a pattern that matches too much, send GitHub a JSON array of `token_hash`, `token_type`, and `label` entries by the same channel.
