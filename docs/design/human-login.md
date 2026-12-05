# Design: human login

This is the design for passkeys, recovery codes, TOTP, and step-up.

## Principles

- **Factors produce proofs, not sessions.** Verifying a passkey, recovery code, or TOTP code returns an `auth.Proof`. The app passes proofs to `StartSession` or `StepUp`. The proof isn't a capability, because the app can always call `StartSession` itself. It's a typed record of how the user signed in, so sessions know their methods and step-up works the same way for every factor.
- **The library still owns no users.** Apps own accounts, emails, and screens. Factor packages identify users only by `UserID`.
- **Nothing before sign-in depends on the account.** The only passkey sign-in before identification is discoverable (usernameless). Every factor failure returns the same error.
- **Agents never use human factors**, and are never "fresh" for step-up.

## Scope

In scope:
- discoverable passkeys with user verification required, and PRF passthrough
- recovery codes
- `Service.StepUp`
- a rate-limit hook
- TOTP as a second factor
- an example app and a FIDO conformance server

Deferred:
- **Username-first passkey sign-in:** cut. Passkeys must be discoverable (`residentKey: required`).
- **Attestation:** stays `none`; metadata checks, conditional creation, and related origins come later.
- **Email codes and magic links:** the library owns no email. The library ships the atomic consume primitive, and the OAuth device flow reuses it for device codes.
- **App responsibilities:** QR rendering, and choosing a limiter backend (`ratelimit` ships memory, Redis or Valkey, and PostgreSQL).

TOTP is built last. With user verification required, a passkey already counts as two factors, so TOTP serves only apps with their own first factor.

## API

### Root package (standard library only)

```go
type Method string // "passkey", "totp", "recovery", "external"

type Proof struct {
	User         UserID
	Method       Method
	Factor       string // credential or factor ID
	At           time.Time
	UserVerified bool
}

// StartOptions gains Proofs. Each proof must match the user and be at
// most 5 minutes old; Methods and AuthenticatedAt derive from them.
// Setting both Proofs and AuthenticatedAt is an error.

func (s *Service) StepUp(ctx context.Context, raw string, proofs ...Proof) (Token, Principal, error)
func (p Principal) Fresh(now time.Time, maxAge time.Duration) bool // always false for agents
func (p Principal) MultiFactor() bool
```

- `SessionRecord` and `Principal` gain `Methods`.
- `authhttp.RequireFresh(maxAge)` rejects stale sessions with 403.
- A `Runtime` accessor gives factor packages the clock, the event emitter, the limiter, and the logger.

### `passkey` (go-webauthn v0.18.2 or later)

- **Ceremony settings:** both ceremony timeouts are enforced, and user verification is required.
- **No ceremony cookie:** a ceremony's key is the SHA-256 of its challenge, read back from `clientDataJSON`.
- **Binding:** a `binding` value (a session ID or app nonce) ties a first registration to the browser that began it.

```go
func New(svc *auth.Service, store auth.FactorStore, cfg Config) (*Passkeys, error)
func (p *Passkeys) BeginRegistration(ctx, who auth.Principal, u User) ([]byte, error)                 // fresh session
func (p *Passkeys) BeginFirstRegistration(ctx, id auth.UserID, u User, binding string) ([]byte, error) // no credentials yet
func (p *Passkeys) FinishRegistration(ctx, binding string, response []byte) (Credential, auth.Proof, error)
func (p *Passkeys) BeginLogin(ctx) ([]byte, error) // discoverable; supports conditional UI
func (p *Passkeys) BeginStepUp(ctx, who auth.Principal) ([]byte, error)
func (p *Passkeys) FinishLogin(ctx, response []byte) (auth.Proof, error)
func (p *Passkeys) FinishStepUp(ctx, who auth.Principal, response []byte) (auth.Proof, error)
func (p *Passkeys) List(ctx, id auth.UserID) ([]Credential, error)
func (p *Passkeys) Remove(ctx, who auth.Principal, credentialID []byte) error // ErrLastFactor if nothing else remains
```

### `recovery`

```go
func (r *Codes) Generate(ctx, who auth.Principal) ([]string, error)        // fresh session; replaces the set
func (r *Codes) Redeem(ctx, code string) (proof auth.Proof, remaining int, err error)
```

- **Format:** 10 codes, each 24 Crockford base32 characters (120 bits), shown in groups of 4.
- **Storage:** only SHA-256 hashes are stored.
- **Redeeming:** a redeemed code gives a single-factor session. The app should then ask the user to add a passkey, and offer "sign out everywhere".

### `totp`

- **Algorithm:** RFC 6238 on `crypto/hmac`, verified against the RFC test vectors.
- **Parameters:** SHA-1, 6 digits, 30-second steps, and a 160-bit secret.

```go
func New(svc *auth.Service, store auth.FactorStore, keys Keyring) (*TOTP, error)
func (t *TOTP) Enroll(ctx, who auth.Principal, issuer, account string) (otpauthURI string, err error)
func (t *TOTP) Confirm(ctx, who auth.Principal, code string) error
func (t *TOTP) Verify(ctx, first auth.Proof, code string) (auth.Proof, error)
func (t *TOTP) VerifySession(ctx, who auth.Principal, code string) (auth.Proof, error)
```

- **Second factor only:** there is no entry point without a prior proof or session.
- **Secrets:** sealed with AES-256-GCM, with associated data that binds each ciphertext to its user and factor.

## Store: `auth.FactorStore`

Factor storage is a separate interface, so services that only check tokens never need it, and `cachestore` can't silently hide its methods. `memstore`, `sqlitestore`, and `pgstore` implement it, and `storetest.RunFactors` checks it.

These operations must each be one atomic statement or transaction:

| Operation | Rule |
|---|---|
| `ConsumeCeremony` | Delete and return the ceremony only if it hasn't expired. It runs before signature checks, so a failed attempt uses up the challenge |
| `InsertCredential(first=true)` | Fails if the user already has a credential |
| `UpdateCredentialUse` | Compare-and-set on the previous sign count |
| `ConsumeRecoveryCode` | One conditional delete, plus its audit event |
| `ReplaceRecoveryCodes` | Delete the old set and insert the new one together |
| `AdvanceTOTP` | Set the last-used step only if the new step is larger |
| `FailTOTP` | Count a failure and disable the factor at the limit, together |

**Events:**
- **New kinds:** `passkey_added`, `passkey_removed`, `passkey_clone_suspected`, `passkey_backup_changed`, `totp_enrolled`, `totp_removed`, `totp_locked`, `recovery_codes_generated`, `recovery_code_used`, and `session_stepped_up`.
- **New fields:** `Event` gains `Factor` and `Methods`.
- **Not audited:** routine sign-count updates.
- **Failures:** recorded in the audit log as `factor_rejected`, `attempt_throttled`, `token_rejected`, and `access_denied`, bounded per client and minute, instead of a `totp_failed` kind. See the [self-assessment](../security/asvs-5.0.md#audit-of-failed-attempts).

## Policies

| Topic | Decision |
|---|---|
| Sign count goes backwards | **Device-bound credential, from a non-zero count:** reject the sign-in, keep the stored count, record `passkey_clone_suspected`. Don't disable the credential. **Synced credential:** 0 to 0 is ignored; any other regression is flagged only |
| Backup flags | A change in backup eligibility is rejected. A change in backup state is saved and audited |
| TOTP clock skew | Accept the current and previous step, never the next one. A code works for at most 60 seconds: a recorded deviation from ASVS 6.5.5's 30 seconds. A strict mode accepts only the current step |
| Failure limits | **TOTP:** disabled after 100 consecutive failures, reset on success. **Passkeys:** never disabled by failures, since signatures can't be guessed and the cap would become a lockout weapon. **Recovery codes:** at 120 bits, need no counter |
| Recovery-code use | **Sessions:** other sessions aren't revoked automatically; the event lets the app notify the user. **Factor:** the session records the `recovery` method, so `MultiFactor()` is false until a passkey is added |
| Step-up | **Applies to:** human sessions and their current token only. **Proofs:** must match the user and be at most 5 minutes old. **Effect:** rotates the token, refreshes `AuthenticatedAt`, and merges methods, all atomically. The rotated-out token keeps its old `AuthenticatedAt` during the grace window, and agent sessions are never elevated. **Factor changes:** require a session fresh within 10 minutes |
| Throttling | Never lock on signals seen before sign-in; the limiter only delays. Only the TOTP counter, which comes after a first factor, disables anything (ASVS 6.1.1) |

## Rate-limit hook

```go
type Limiter interface {
	Allow(ctx context.Context, a Attempt) (retryAfter time.Duration, err error)
	Report(ctx context.Context, a Attempt, ok bool)
}
type Attempt struct{ Action string; Client string; User UserID }
func WithLimiter(l Limiter) Option
func WithClient(ctx context.Context, key string) context.Context
```

- **When it runs:** `Allow` runs before any verification or store write in every sign-in and enrolment entry point.
- **Keys before sign-in:** attempts before identification key on the client only, so throttling can't reveal accounts.
- **Throttled requests:** a positive `retryAfter` returns `ErrThrottled`.
- **Limiter errors:** a limiter error is a server error, which fails closed.

## Changes to the existing API

1. `SwapToken` takes a struct, so step-up can set `AuthenticatedAt` and `Methods`.
2. `Principal.Fresh` exists because delegated sessions inherit `AuthenticatedAt`. Without it, a naive freshness check would pass for an agent delegated right after sign-in.
3. `EventFilter` gains `Kinds`, for pages such as "security events for this user".
4. `FactorStore` gains `DeleteUserFactors` for account erasure. `RevokeUser` leaves factors alone.

## Exit criteria

- **CI:** virtual-authenticator round trips and negative tests for every ceremony.
- **Before each release:** `cmd/fidoconformance` run by hand against the FIDO tool, with results committed.
- **Example app:** passkey sign-up, sign-in, step-up, and recovery.
- **Self-assessment:** OWASP ASVS 5.0 V6 (except 6.2) and V7, plus V11 and V16 where they apply, with deviations listed.
