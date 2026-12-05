# Design: agent self-signup

This is the design for agent self-signup: an agent registers itself with no human, works inside a sandbox, and becomes a normal agent when a human claims it. It is a library mechanism for any application that uses this library. The library provides registration, claiming, expiry, and hooks; each application sets the policy.

## Principles

- **Off by default.** Signup is off unless the application passes `auth.WithSignup`. With it off, the library rejects the tokens of any unclaimed agent that is still in the store.
- **The sandbox is enforced by the library, not by convention.** An unclaimed agent's sessions hold only scopes in the application's sandbox, checked on every `Authenticate`, and delegation from them can only narrow.
- **A claim is a step-up action.** Only a human session that is fresh and multi-factor can claim an agent, the same rule that guards adding a passkey.
- **Claiming rotates the agent's token.** The token the agent held in the sandbox never gains the claimer's scopes. The agent exchanges it once for a new token.
- **Unclaimed agents don't linger.** Each one has a claim deadline. After it, the agent and every session it holds are deleted in one transaction.
- **A self-reported agent type is a label, not an identity.** The library stores it as `ClaimedType`, with `TypeVerified` false until a `TypeVerifier` says otherwise.

## Lifecycle

1. The agent calls the application's signup endpoint. The application calls `Service.RegisterAgent`, which returns a `tsa_` token for the agent's signup session and a single-use claim code (`tsk_…`).
2. The agent uses its token inside the sandbox, and shows the claim code to its human, for example as a link to the application's claim page.
3. The human opens the claim page with a fresh, multi-factor session and chooses the agent's scopes. The application calls `Service.ClaimAgent`. In one transaction, the store consumes the claim code, sets the agent's owner and scopes, revokes every sandbox session, and creates the agent's new session, delegated from the claimer's session.
4. The agent calls the application's pickup endpoint with its old token. The application calls `Service.CollectClaim`, which returns the agent's new token, once. The claim revoked the old token's session, so the agent sends the old token in the request body, not in an `Authorization` header: as a credential it no longer authenticates, and the app's auth middleware refuses it with `unauthenticated` before the pickup handler runs. Serve the pickup route as `authhttp.Public`.
5. If nobody claims the agent before its deadline, `Service.ExpireUnclaimed` (which `Service.Run` calls once per minute) deletes the agent and every session it holds, and records `agent_expired`.

```
RegisterAgent ──► unclaimed ──ClaimAgent──► claimed ──CollectClaim──► new tsa_ token
                     │
                     └── deadline passes ──► ExpireUnclaimed deletes everything
```

## API

### Root package

```go
// WithSignup turns agent self-signup on. The store must implement SignupStore.
func WithSignup(p SignupPolicy) Option

type SignupPolicy struct {
	// Scopes is the sandbox: the most an unclaimed agent's sessions can hold.
	Scopes []string
	// ClaimWindow is how long an unclaimed agent lives. Default 7 days, at most 30.
	ClaimWindow time.Duration
	// SessionIdle ends a signup session after this long without use.
	// Default 24 hours, at most ClaimWindow.
	SessionIdle time.Duration
	// MaxUnclaimed caps the unclaimed agents in the store. Default 10,000.
	MaxUnclaimed int
	// AllowTypes, when set, admits only these types. DenyTypes rejects these.
	AllowTypes, DenyTypes []string
	// RequireVerifiedType rejects agents whose type isn't verified.
	RequireVerifiedType bool
	// Verifier checks vendor attestations of an agent's type.
	Verifier TypeVerifier
	// CheckWork verifies a proof of work, before the other policy checks.
	CheckWork func(ctx context.Context, r SignupRequest) error
	// Admit makes the final decision on each request, for example by type.
	Admit func(ctx context.Context, r SignupRequest) error
}

type SignupRequest struct {
	Name        string   // shown to humans
	Type        string   // self-reported, for example "claude-code"
	Attestation []byte   // optional, passed to the Verifier
	Work        string   // optional, passed to CheckWork
	Scopes      []string // optional; narrows the sandbox
}

type TypeVerifier interface {
	VerifyType(ctx context.Context, agentType string, attestation []byte) (bool, error)
}

type Registration struct {
	Agent     Agent
	Token     Token     // the agent's tsa_ token
	ClaimCode Token     // tsk_…, single use; redacts itself like Token
	Principal Principal // the signup session
}

func (s *Service) RegisterAgent(ctx context.Context, r SignupRequest) (Registration, error)

type ClaimSpec struct {
	Scopes []string      // the agent's scopes; must be held by the claimer
	TTL    time.Duration // of the new session; as in DelegateSpec
}

func (s *Service) ClaimAgent(ctx context.Context, claimer Principal, code string, spec ClaimSpec) (Agent, error)
func (s *Service) CollectClaim(ctx context.Context, signupToken string) (Token, Principal, error)
func (s *Service) ExpireUnclaimed(ctx context.Context) (int, error)

func (p Principal) Unclaimed() bool
func (a Agent) Unclaimed() bool
```

`Agent` gains these fields:

| Field | Meaning |
|---|---|
| `Owner` | Empty while the agent is unclaimed. |
| `ClaimedType` | The type the agent reported at signup. Unverified unless `TypeVerified` is true. |
| `TypeVerified` | True only when the `Verifier` accepted an attestation for `ClaimedType`. |
| `ClaimBy` | The claim deadline while unclaimed. Zero for agents created by `CreateAgent`. |
| `ClaimedAt` | When a human claimed the agent. Zero otherwise. |

New errors and reasons:

| Error | When | Reasons for `ReasonOf` |
|---|---|---|
| `ErrSignupRejected` | Signup is off, or a policy, hook, or quota rejected the request | `signup_disabled`, `type_denied`, `type_unverified`, `work_rejected`, `not_admitted`, `quota_exceeded` |
| `ErrClaimInvalid` | The claim code is unknown, used, or past its deadline | `claim_invalid` |
| `ErrNotClaimed` | `CollectClaim` was called before anyone claimed the agent | |
| `ErrStepUpRequired` (existing) | The claimer isn't a fresh, multi-factor human session | |

New events: `agent_registered`, `agent_claimed` (with `Count` set to the sandbox sessions revoked), and `agent_expired` (with `Count` set to the sessions deleted). Rejected signups and claims record `access_denied` events with the reasons above, within the existing failure bounds.

### Store

Signup is an optional interface, like `FactorStore`. `memstore`, `sqlitestore`, `pgstore`, and `cachestore` implement it, and `storetest.RunSignup` checks it.

```go
type SignupStore interface {
	// InsertSignup stores an unclaimed agent, its claim state, and its
	// signup session, but only while fewer than maxUnclaimed unclaimed
	// agents exist; otherwise it returns ErrQuotaExceeded.
	InsertSignup(ctx context.Context, a Agent, c SignupClaim, rec SessionRecord, maxUnclaimed int, ev Event) error
	// ClaimAgent consumes a claim code: it sets the owner and scopes,
	// revokes every session of the agent, and inserts rec as the agent's
	// new session, with its token hash set to the stored pickup hash. It
	// returns the agent and how many sessions it revoked.
	ClaimAgent(ctx context.Context, code [32]byte, c Claim, rec SessionRecord, ev Event) (Agent, int, error)
	// ExpireUnclaimed deletes up to limit agents whose deadline has passed,
	// with every session, recording one event per agent, and returns the
	// events.
	ExpireUnclaimed(ctx context.Context, now time.Time, limit int, ev Event) ([]Event, error)
}

type SignupClaim struct {
	CodeHash   [32]byte // SHA-256 of the claim code
	PickupHash [32]byte // the claimed session's token hash until pickup
}

type Claim struct {
	Owner  UserID
	Scopes []string
	At     time.Time
}
```

Postgres serializes the quota check with a transaction-level advisory lock, locks a claimed agent `FOR UPDATE`, and skips agents that another transaction holds during the sweep (`FOR UPDATE SKIP LOCKED`). SQLite runs each of these in one `BEGIN IMMEDIATE` transaction. `cachestore` passes the methods through and clears the cache after a claim or a sweep.

Migrations add these columns to `auth_agents`: `claimed_type`, `type_verified`, `claim_by`, `claimed_at`, `claim_code_hash` (unique), and `pickup_hash`. `owner_id` stays `NOT NULL`, with the empty string for unclaimed agents, which matches `user_id` on their sessions.

## How each rule is enforced

### The sandbox

- `RegisterAgent` sets the agent's `Scopes` to the sandbox (or the requested subset of it), and the signup session's scopes to the same set.
- `Authenticate` intersects an unclaimed session's scopes with the current `SignupPolicy.Scopes`. If the application narrows its sandbox, existing unclaimed agents lose the removed scopes at once. With signup off, it rejects the token with `ReasonSignupDisabled`.
- `Delegate` from an unclaimed session works as for any agent: it can only delegate to itself, with scopes held by both the parent and the agent. It also checks the current sandbox.
- An unclaimed principal can't create agents, step up, rotate, or claim, because every one of those already rejects agent sessions. `Principal.Fresh` is false for it.
- `Service.Sessions` rejects an empty `UserID`, so an unclaimed principal's `User` can't list every unclaimed session.

### Unclaimed principals have no user

`Principal.User` is empty for an unclaimed agent, and `Principal.Unclaimed` reports true. This changes invariant 3, which promised a responsible human for every principal: it now holds for every claimed principal. Applications that turn signup on must check `Unclaimed` before they use `User` as a key. In particular, `EventFilter{User: ""}` means every user, so never build a filter from an unclaimed principal's `User`.

The alternative, a synthetic user ID, was rejected: it would collide with application user IDs or look like a real account in every place that displays one.

### Claim codes

- A claim code is a token of kind `k`, for claim key (`tsk_…`), with about 256 bits of entropy and the same checksum as other tokens, so it can't be guessed and secret scanners can match it. Only its SHA-256 is stored.
- `ClaimAgent` consumes the code with one conditional update. The code works once, even under concurrency, and never after `ClaimBy`.
- A code that is unknown, used, or expired returns `ErrClaimInvalid` and records `access_denied` with the claimer's user. Claims go through the limiter as `agent.claim`.

### Who can claim

The claimer must be a human session (`!IsAgent()`), `Fresh` within 10 minutes, and `MultiFactor`: a passkey, or TOTP with another factor. Otherwise `ClaimAgent` returns `ErrStepUpRequired`, and the application sends the human through `StepUp`. The agent's scopes must be a subset of the claimer's; the new session follows the same rules as `Delegate`: depth, expiry no later than the claimer's session, and the parent must be live.

### Token rotation and pickup

The library stores only hashes, so it can't hand the agent a new token at claim time. Instead:

1. At signup, the service computes the pickup hash, `SHA-256("tensile-auth/claim-pickup" || 0x00 || SHA-256(signupToken))`, and stores it with the agent.
2. At claim, the store inserts the agent's new session with the pickup hash as its current token hash. No token string hashes to it: a token can't contain a NUL byte, and the prefix isn't base62.
3. At pickup, `CollectClaim` computes the pickup hash from the agent's old token, finds the new session, and swaps the pickup hash for the hash of a fresh token, with compare-and-swap and no grace.
4. A second pickup finds the session by its previous hash. That counts as token reuse, and revokes the session tree: if a thief collected first, the real agent's pickup cuts the thief off.

The pickup window is the new session's idle timeout, `Policy.AgentIdle` (15 minutes by default) from the claim. After it, the human delegates a new session the usual way. Someone with read access to the database learns `SHA-256(signupToken)`, and so the pickup hash, but can't collect: `CollectClaim` needs the token itself.

### Expiry

The signup session expires at `ClaimBy`, so it stops working at the deadline even before the sweep runs. `ExpireUnclaimed` deletes agents past their deadline in batches of 1,000, each agent with its sessions and claim state in one transaction, and records `agent_expired`. A claimed agent has no deadline and is never expired. `Service.Run` runs the sweep once per `FailureLimits.Window` (1 minute by default) when the store implements `SignupStore`, whether or not signup is on.

### Abuse limits

In order, before anything is stored:

1. The limiter, through `Runtime.Allow`, as `agent.register` keyed on the client only. Applications set per-IP caps there, for example with `ratelimit`.
2. `CheckWork`, an optional proof-of-work hook, after the request's name, type, and scopes are validated. The library ships no proof-of-work scheme and no CAPTCHA.
3. Type rules: `DenyTypes`, then `AllowTypes`, then `RequireVerifiedType`.
4. `Admit`, an optional per-request callback.
5. `MaxUnclaimed`, checked atomically with the insert.

### Agent types

`SignupRequest.Type` is lowercased and must be 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, and `-`, so case and spacing can't get around a deny list. When the request carries an attestation and the policy has a `Verifier`, the library asks it; `TypeVerified` is true only if it returns true. A verifier error fails the signup as a server error.

Allow and deny lists on an unverified type are only as strong as the proof behind them. Without a verifier, any agent can claim to be any type, so treat `AllowTypes` as a way to shape honest traffic, not as a security control. To make types a control, set a `Verifier` and `RequireVerifiedType`.

## Runtime overrides

The policy lives in code, so changing it means a deploy. An application can also let admins narrow it at runtime, without a deploy, by passing `auth.WithSignupOverrides()` with a store that implements `auth.SignupSettingsStore` (memstore, sqlitestore, and pgstore do).

- **Narrow only.** A `SignupOverride` can pause new signups, lower the quota, shorten the claim window, take scopes out of the sandbox, deny more agent types, and require verified types. It can't turn signup on, widen anything, or change the hooks. `SetSignupOverride` returns `ErrWidens` for any value past the code ceiling, so a compromised admin API can stop signups but never open them up.
- **Who.** A change needs a human who authenticated with more than one factor in the last 10 minutes. Agents are never fresh, so they can read the override but not change it.
- **Concurrent edits.** Each change names the version it replaces. A stale version returns `ErrConflict`.
- **Audit.** Each change records `signup_settings_changed`, with the new override as JSON in `Event.Detail` and the admin as the actor, in the same transaction as the change.
- **Several servers.** Each server reloads the override when its copy is 5 seconds old, and at once after a change made through it. A server that has never loaded the override refuses new signups and holds unclaimed agents to an empty sandbox, so a pause can't be missed.

## Invariants

| # | Invariant | Tests |
|---|---|---|
The invariants and their tests are listed in [the design and invariants page](../ARCHITECTURE.md#security-invariants-each-one-is-a-test), numbers 49 to 55. Invariant 3 changes as described above, and invariant 1 also covers signup secrets.

Each security rule was checked by mutation: for each one, a change to the code that breaks the rule must make a named test fail. 29 mutations were run against the root package and every store, and all 29 were caught. Two rules have two guards each, so the mutation removes both: a second pickup is detected both by its hash match and by the compare-and-swap, and memstore stops a reused claim code both by deleting the code and by checking that the agent is unclaimed.

## Out of scope

- A proof-of-work scheme, CAPTCHA, or vendor attestation formats. The hooks exist; schemes come later.
- Claim and pickup UI, and how the agent shows the claim code to its human.
- Quotas per client. The limiter caps rate per client; `MaxUnclaimed` caps the total.
