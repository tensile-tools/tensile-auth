# Design: email and password sign-in

This is the design for signing humans in with an email address and a password. Until this design, the library had no passwords and stored no email addresses. Email and password are always available, because developers expect them. The design holds passwords to OWASP ASVS 5.0.0: Level 2 in full, and Level 3 where the library can own the requirement.

## Principles

- **A password is the weakest factor.** A password alone is one factor. It never counts as multi-factor, never approves an agent action, and never stands in for a stronger factor that the account has.
- **The library still owns no users.** The application creates the account in a hook, as it does for a federated sign-up. The library stores only which address signs in as which user, and that user's password hash.
- **An unverified address reserves nothing.** Anyone can type any address. Until the account's holder proves control of the mailbox, the address gives the account no password reset and no agents, and whoever proves control of the mailbox takes the address away.
- **A code from an email is never a factor.** A code confirms an address or resets a password. It never returns an `auth.Proof` and never starts a session.
- **Every answer before identification is the same.** Sign-up, sign-in, and forgot-password return the same result and do the same work for an address with an account and for one without. The address owner learns the difference by email.
- **Nothing locks an account.** Failed attempts only slow later attempts down. No count of failures disables a password or an account.
- **Reuse good libraries.** Hashing uses `golang.org/x/crypto/argon2`, and Unicode normalization uses `golang.org/x/text/unicode/norm`. Both modules are already in the module graph. The breached-password check uses `net/http` only.

## Scope

In this change:

- the `password` package: sign-up, address confirmation, sign-in, step-up, change, forgot and reset, administrator-started reset, address change, and adding and removing a password
- the `password/pwned` package: an opt-in breached-password check
- `internal/emailcode`: single-use codes sent by email
- `auth.MethodPassword`, and the rules that cap what a password proves
- `auth.EmailStore` in every store, with `storetest.RunEmails`
- per-target limits in `auth.Limiter` and `ratelimit`
- the verified-address gate on agents
- password routes in `authroutes`, on unless the application sets `PasskeyOnly`
- invariants 128 to 147
- typed codes in the same email as each link, confirmation that lasts 24 hours, and link pages that change nothing on `GET`: see [Typed codes and confirmation lifetimes](#typed-codes-and-confirmation-lifetimes), invariants 148 to 152

Deferred:

- **Sign-in by email code or magic link.** Not in this change. [Email codes](#email-codes) says what a later change reuses.
- **A pepper.** NIST SP 800-63B-4 recommends a keyed step with a separately stored key. The PHC format has an optional `keyid` parameter, so a later change can add one without a migration.
- **More than one address for each user.**
- **A link in the old mailbox that reverts an address change.** `ConfirmTTL` gives codes the lifetime it needs, but the revert flow, and what it may undo, needs its own design.
- **Revoking leaked email codes through `leakscan`.** A reset code expires within 10 minutes, before a scanner alert arrives. A confirmation code lives up to `ConfirmTTL`, but a leaked one confirms nothing alone: it also needs the account's session or password, the sign-up's browser, or, typed, the device that started.
- **Counting a password in `passkey.Passkeys.Remove`.** Removing the last passkey still requires recovery codes.
- **Removing an address** without erasing the user's factors with `FactorStore.DeleteUserFactors`.

## Requirements, and how the design meets them

| Requirement | Design |
|---|---|
| Passwords are on by default | `authroutes.Mount` panics unless `Config.Passwords` is set or `Config.PasskeyOnly` is true. The library has no other default to change: the root package stays free of password code and of the Argon2 dependency |
| Verification before the first sign-in | The strict mode is the default: `Config.Verification` defaults to `VerifyFirst`, so no path creates an account before the mailbox is confirmed and registration meets ASVS 6.3.8. `VerifyLater` is the opt-in mode, with the deviation in [Enumeration safety](#enumeration-safety) |
| A verified address before a reset by email | Kept. `Forgot` sends a reset code only to a verified address, and `EmailStore.SetPassword` checks it again in the transaction |
| A verified address before agents | Kept, with a narrower rule: see [The verified-address gate](#the-verified-address-gate) |
| A password can't approve an agent action | Approvals still need a passkey assertion (`passkey.Passkeys.FinishApproval`). A session with only a password is never `AssuranceMulti`, so it can't claim an agent either |
| No magic links or sign-in codes | No code returns a proof. `internal/emailcode` is separate from the password flows, so a later package can import it |
| Argon2id in a subpackage, PHC strings, rehash on sign-in | See [Hashing](#hashing) |

### What a password session can do

A federated session is never fresh, because the library can't see how the provider checked the person. A password is different: the library verifies it itself, at a time it knows. A password session that could never be fresh could never enroll TOTP, so the classic pair of a password and TOTP would be out of reach. So passwords don't follow the federated model in full. They follow one rule instead:

**A password counts as a fresh factor only while it is the strongest factor the account has.**

An account is *strong* when it has a passkey credential or a confirmed TOTP factor, even a locked one.

| Question | Account that isn't strong | Strong account |
|---|---|---|
| Is a session with only a password fresh? | Yes, for `Need.Within` after the password proof | Never, like a federated session |
| Does a password proof step a session up or elevate it? | Yes | No. `StepUp` and `Elevate` refuse with `stronger_factor_required` and list the stronger factors |
| Is it multi-factor? | No. `AssuranceSingle` | No. With a TOTP proof, the session is `AssuranceMulti`, as TOTP is with any other method |
| What can it reach? | Every need at `AssuranceSingle`: enroll TOTP, add a passkey, create a personal access token, approve an OAuth request, change the password or the address | Only needs without `Within`, such as ending its own session. Creating agents and delegating need no fresh session, as for a federated session |
| What can it never reach? | Claiming an agent, signup overrides, and admin routes, which need `AssuranceMulti`; approvals, which need a passkey | The same, and every need with `Within` |

Justification against ASVS 6.3.3:

- 6.3.3 requires multi-factor authentication to access the application at Level 2. A password alone can't meet it, so the library reports such a session as `AssuranceSingle`, and an application at Level 2 requires `AssuranceMulti` on its routes. A password session on an account that isn't strong can still reach TOTP enrollment and passkey registration, so the person can get there.
- A sign-in that starts with a password goes through `Service.BeginSignIn`, which requires TOTP when the account has it (invariant 106). An application that calls `StartSession` with the password proof alone gets a session that the rule above treats as never fresh.
- Without the rule, adding a password to a passkey account would lower the account to single-factor strength: a phished password could sign in, be fresh, and remove the passkeys. With it, a phished password gives a session that can't change a factor, create a token, or end other sessions.
- For Level 3, a password is neither hardware-based nor phishing-resistant. Only a passkey session can be, and the existing deviation stands: attestation is `none`, so the library can't prove a hardware authenticator.

## Root package changes

The root package stays free of dependencies. It gains these names:

```go
const MethodPassword Method = "password"

// Attempt gains a field.
type Attempt struct {
	Action string
	Client string
	User   UserID
	// Target names what an attempt before sign-in aims at, as an opaque key
	// that doesn't say whether an account exists: for example, a hash of a
	// normalized email address. It is empty for most attempts.
	Target string
}

func (r Runtime) AllowTarget(ctx context.Context, action, target string) error

const CodeEmailUnverified ProblemCode = "email_unverified"
const ReasonEmailUnverified Reason = "email_unverified"
var ErrEmailUnverified = errors.New("auth: a confirmed email address is required")

// UndoResult gains two fields.
type UndoResult struct {
	// ...
	Password bool `json:"password"` // a password set or changed since was deleted
	Email    bool `json:"email"`    // an address set or changed since was deleted
}
```

Behavior:

- **`Principal.MultiFactor`** is unchanged in code: a password alone is false, and TOTP with a password is true. `Principal.RecoveryOnly` lists `MethodPassword` with the methods that end recovery mode.
- **The password cap.** `Service.Require` and `Service.Meets` call `capPassword` on the principal, after `viewFor`. When the methods hold `MethodPassword` and none of `MethodPasskey`, `MethodTOTP`, or `MethodExternal`, and the account is strong, the check sees the principal without `MethodPassword`. If no `MethodRecovery` remains, it also sees a zero `AuthenticatedAt`, so the session is never fresh. A store error is a server error, which fails closed. The cap reads `FactorStore.ListCredentials` and `FactorStore.TOTP`, and only for a principal whose strongest method is a password.
- **`Service.StepUp` and `Service.Elevate`** refuse proofs that are all `MethodPassword` when the account is strong. They return a `*Refusal` with `CodeStrongerFactorRequired`, record `access_denied` with `ReasonWeakFactor`, and list the factors that work in `SatisfyWith`.
- **`satisfyWith`** lists `MethodPassword` after `MethodTOTP` when the account has a password, isn't strong, and the need is at most `AssuranceSingle`. `factorList` names it "your password".
- **`Runtime.AllowTarget`** calls the limiter with `Attempt{Action, Client, Target}` and records `attempt_throttled` as `Runtime.Allow` does.
- **`Service.UndoRecovery`** also deletes a password whose `ChangedAt` is at or after the recovery, and an address whose `CreatedAt` is, with `EmailStore.DeletePassword` and `EmailStore.DeleteEmail`. Otherwise an attacker who used a stolen recovery code could leave a password behind.
- **`internal/token`** gains `KindEmailCode` (`'e'`, for example `tse_…`) and `KindKnownDevice` (`'n'`, `tsn_…`). Neither is a session kind, so neither authenticates a request.

### The verified-address gate

The requirements ask for a verified address before an account can create agents or delegate to them. The gate conflicts with the existing agent design in three ways, so the design keeps it with a narrower rule:

1. **Accounts without an address exist.** A passkey-only account and a federated-only account have no row in `EmailStore`: the identity table stores no email address by design. A gate that needs "a verified address" would stop every such account from using agents. So the gate refuses only an account whose address is *unverified*. An account with no address passes.
2. **`CreateAgent` and `Delegate` check no `Need`.** They accept any human session, including a federated one. The gate therefore can't be a `Need` field that `WithNeeds` tightens. It's a check in the service: `CreateAgent`, `ClaimAgent`, and `Delegate` from a human parent call `EmailStore.EmailByUser`. `ErrNotFound`, a store that isn't an `EmailStore`, and an error matching `errors.ErrUnsupported` (from `cachestore` over a store without emails) all pass. Any other error is a server error. An unverified address returns a `*Refusal` with `CodeEmailUnverified`, which matches `ErrEmailUnverified`, and records `access_denied` with `ReasonEmailUnverified`.
3. **An agent delegates to itself without a human.** `Delegate` from an agent parent isn't checked. Its chain started at a human session that passed the gate, and an address never goes from verified back to unverified: an address change keeps the old address until the new one is confirmed.

The gate costs one indexed read for each delegation from a human session. Token exchange (RFC 8693) goes through `Delegate`, so it is covered. Claiming already needs `AssuranceMulti`; the gate applies to it as well.

The refusal's problem has status 403, the title "Confirm your email address", and the fix "Open the link in the confirmation message, or ask for another one, then try again."

## Store: `auth.EmailStore`

```go
type EmailStore interface {
	ClaimEmail(ctx context.Context, c EmailClaim) error
	EmailByUser(ctx context.Context, u UserID) (EmailRecord, error)
	PasswordByEmail(ctx context.Context, key string) (EmailRecord, PasswordRecord, error)
	Password(ctx context.Context, u UserID) (PasswordRecord, error)
	VerifyEmail(ctx context.Context, u UserID, key string, at time.Time, ev Event) error
	SetPassword(ctx context.Context, set PasswordSet, ev Event) error
	RehashPassword(ctx context.Context, u UserID, old, hash string) error
	DeletePassword(ctx context.Context, u UserID, ev Event) error
	DeleteEmail(ctx context.Context, u UserID, ev Event) error
}

type EmailRecord struct {
	Key        string    // the normalized address: unique
	Address    string    // the address as the person entered it, for delivery
	User       UserID    // unique: one address for each user
	CreatedAt  time.Time
	VerifiedAt time.Time // zero until the address is confirmed
}

type PasswordRecord struct {
	User      UserID
	Hash      string    // a PHC string, opaque to the store
	Version   int64     // 1 for the first password; each SetPassword adds 1
	ChangedAt time.Time
}

type EmailClaim struct {
	Record   EmailRecord
	Hash     string    // when not empty, becomes Record.User's password
	At       time.Time // ChangedAt of that password
	First    bool
	Replace  bool
	Events   []Event
	Released Event
}

type PasswordSet struct {
	User UserID
	Hash string
	Want int64  // the Version the stored password must have; 0 means none
	Key  string // when set, User must hold this address, verified
	At   time.Time
}
```

Every method is one atomic statement or transaction, appends its events in the same transaction, and appends nothing when it fails.

| Method | Contract |
|---|---|
| `ClaimEmail` | Gives `Record.Key` to `Record.User`. The checks run in this order. **First:** when `First` is set, it fails with `ErrFactorExists` if the user has an address, a password, an identity, a passkey credential, a recovery code, or a TOTP factor. **Holder:** when another user holds the key with `VerifiedAt` set, it fails with `ErrFactorExists`. When another user holds it unverified, it fails with `ErrFactorExists` if `Record.VerifiedAt` is zero; otherwise it deletes that user's address and password and appends `Released` with `User` set to that user. When `Record.User` holds the key already, it updates `Address`, and sets `VerifiedAt` if `Record.VerifiedAt` is set and the stored one is zero. **Own address:** when `Record.User` holds another address, it deletes it if `Replace` is set, and fails with `ErrFactorExists` otherwise. **Write:** it inserts the row; when `Hash` isn't empty, it sets the password to `Hash` with `Version` one more than before, or 1, and `ChangedAt` set to `At`; then it appends `Events` |
| `EmailByUser` | Returns the user's address, or `ErrNotFound` |
| `PasswordByEmail` | Returns the address with the given key and its user's password, in one statement. It returns `ErrNotFound` when no user holds the key, and a zero `PasswordRecord` when the user has no password |
| `Password` | Returns the user's password record, or `ErrNotFound` |
| `VerifyEmail` | Sets `VerifiedAt` to `at` and appends `ev`, only when the user holds the key unverified. It returns nil without an event when the address is verified already, and `ErrNotFound` when the user doesn't hold the key. No method clears `VerifiedAt` |
| `SetPassword` | Compare-and-set on `Version`. When `Want` is 0, the user must have an address and no password, and the password gets `Version` 1. Otherwise the stored `Version` must equal `Want`, and becomes `Want`+1. A mismatch returns `ErrConflict`. When `Key` is set and the user doesn't hold it with `VerifiedAt` set, or when the user has no address, it returns `ErrNotFound` |
| `RehashPassword` | Replaces `Hash` only when the stored hash equals `old`; otherwise `ErrConflict`, or `ErrNotFound` without a password. `Version` and `ChangedAt` don't change. It isn't audited: the password didn't change |
| `DeletePassword` | Deletes the user's password and keeps the address. `ErrNotFound` when there is none |
| `DeleteEmail` | Deletes the user's address and password. `ErrNotFound` when there is no address |

Other store changes:

- `FactorStore.DeleteUserFactors` also deletes the user's address and password.
- `IdentityStore.InsertIdentity` with `first` set also fails when the user has an address. The federation sign-up hook can then no longer attach an identity to an account found by its email address.
- `FactorStore.InsertCredential` with `first` set doesn't count an address or a password, for the same reason that it doesn't count an identity: an account that signs in only by password can add its first passkey.
- A password row exists only for a user with an address row. `ClaimEmail`, `SetPassword`, and `DeleteEmail` keep that true.
- In Postgres, `ClaimEmail` with `First` takes the same per-user advisory lock as a first passkey.
- `cachestore` passes every method through. Addresses and passwords change no session, so no method clears the cache.

Migrations, `sqlitestore/migrations/0017_emails.sql`:

```sql
-- The address each user signs in with, and password hashes. An address
-- belongs to at most one user, and a user has at most one address. The
-- hash is a PHC string; the library never stores a password.
CREATE TABLE auth_emails (
  email       TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL UNIQUE,
  address     TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  verified_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE auth_passwords (
  user_id    TEXT PRIMARY KEY,
  hash       TEXT NOT NULL,
  version    INTEGER NOT NULL,
  changed_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
```

`pgstore/migrations/0018_emails.sql` has the same tables with `text`, `bigint` for `version`, and `timestamptz` for the three times.

`storetest.RunEmails(t, newStore)` takes a factory for a store that is an `auth.Store`, an `auth.FactorStore`, an `auth.IdentityStore`, and an `auth.EmailStore`. Its cases:

| Case | Checks |
|---|---|
| `EmailRoundTrip` | `ClaimEmail`, `EmailByUser`, `PasswordByEmail`, and `Password` return what was stored; an unknown key or user is `ErrNotFound`; a user without a password has a zero `PasswordRecord` |
| `EmailIsUnique` | A second claim of a verified key fails with `ErrFactorExists`, for the same user without `Replace` and for another user |
| `ConcurrentClaimHasOneWinner` | Eight users claim one key, verified: one wins |
| `UnverifiedClaimNeverEvicts` | An unverified claim of a held key fails, whether the holder is verified or not |
| `VerifiedClaimEvictsUnverified` | A verified claim deletes the unverified holder's address and password and records `Released` with the holder as `User`; it never evicts a verified holder |
| `FirstEmailIsFirst` | `First` fails for a user with an address, a password, an identity, a credential, a recovery code, or a TOTP factor |
| `ConcurrentFirstEmail` | A first claim racing a first passkey for one user: exactly one succeeds |
| `ReplaceKeepsThePassword` | `Replace` swaps the address and keeps the password and its `Version` |
| `VerifyEmailIsMonotonic` | `VerifyEmail` sets the time once, never moves or clears it, and fails for a key the user doesn't hold |
| `SetPasswordIsCompareAndSet` | A wrong `Want` is `ErrConflict`; `Want` 0 needs an address and no password; `Key` must be held and verified |
| `ConcurrentSetPasswordHasOneWinner` | Eight calls with the same `Want`: one wins, and `Version` rises by 1 |
| `RehashIsCompareAndSet` | A stale `old` is `ErrConflict`; `Version` and `ChangedAt` stay |
| `DeletePasswordKeepsTheEmail` | The address stays, and `DeleteEmail` removes both |
| `EmailEventsAreRecorded` | Every event of every method is stored with all its fields |
| `FailedEmailOperationsRecordNoEvent` | A failed claim, set, verify, or delete appends nothing |
| `DeleteUserFactorsDeletesEmails` | Erasure removes the address and the password and keeps the events |

`storetest: FirstIdentityIsFirst` gains a user with an address.

## The `password` package

```go
func New(svc *auth.Service, store Store, cfg Config) (*Passwords, error)

type Store interface {
	auth.FactorStore
	auth.EmailStore
}

type Config struct {
	Mailer       Mailer        // required
	NewUser      NewUserFunc   // nil: sign-up is closed
	Verification Verification  // VerifyFirst (the default) or VerifyLater
	MinLength    int           // default 15; New refuses less than 8
	MaxLength    int           // default 256; New refuses less than 64 or more than 1024
	ContextWords []string      // words that don't count toward MinLength
	Context      ContextFunc   // more such words for one person
	Breached     BreachChecker // nil: no breached-password check
	BreachOutage BreachOutage  // AcceptOnOutage (the default) or RefuseOnOutage
	Params       Params        // zero: DefaultParams()
	MaxHashes    int           // Argon2 computations at once; default GOMAXPROCS, at least 2
	ConfirmTTL   time.Duration // default 24 hours; New refuses less than 1 minute or more than 72 hours
	ResetTTL     time.Duration // default 10 minutes; New refuses less than 1 or more than 10
	Links        Links         // pages for links in email; zero: Message.Link is empty
}

type Verification uint8
const (
	VerifyFirst Verification = iota // the zero value, so the default is strict
	VerifyLater
)

type NewUserFunc func(ctx context.Context, n NewUser) (auth.UserID, error)
type NewUser struct {
	Address  string // as the person entered it
	Key      string // normalized
	Verified bool
	State    []byte // SignUpInput.State
}

type ContextFunc func(ctx context.Context, address string, u auth.UserID) ([]string, error)
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

func (p *Passwords) SignUp(ctx context.Context, in SignUpInput) error
func (p *Passwords) Confirm(ctx context.Context, code string, by Confirmer) (Confirmation, error)
func (p *Passwords) ResendVerification(ctx context.Context, who auth.Principal) error
func (p *Passwords) SignIn(ctx context.Context, address, password string, o SignInOptions) (SignedIn, error)
func (p *Passwords) Verify(ctx context.Context, who auth.Principal, password string) (auth.Proof, error)
func (p *Passwords) Change(ctx context.Context, who auth.Principal, current, next string, o ChangeOptions) (Changed, error)
func (p *Passwords) Forgot(ctx context.Context, address string, o ForgotOptions) error

// ForgotOptions ties a typed reset code to a browser the account trusts.
type ForgotOptions struct {
	Binding     string // this browser's reset binding
	KnownDevice string // this browser's known-device token
}
func (p *Passwords) Reset(ctx context.Context, code, next string, o ResetOptions) (auth.UserID, error)

// ResetOptions changes what a reset ends. The zero value ends everything.
type ResetOptions struct {
	// KeepTokens keeps personal access tokens, OAuth grants, and agent
	// sessions, and ends only human sessions. Show it unchecked.
	KeepTokens bool
	// Binding is ForgotOptions.Binding; a typed code needs it.
	Binding string
}
func (p *Passwords) StartReset(ctx context.Context, u auth.UserID, o StartResetOptions) error
func (p *Passwords) Add(ctx context.Context, who auth.Principal, in AddInput) (Added, error)
func (p *Passwords) Remove(ctx context.Context, who auth.Principal, o RemoveOptions) (Changed, error)
func (p *Passwords) ChangeEmail(ctx context.Context, who auth.Principal, address string) error
func (p *Passwords) Status(ctx context.Context, u auth.UserID) (Status, error)
func NormalizeEmail(address string) (key string, err error)

type SignUpInput struct {
	Address  string
	Password string
	Binding  string // ties the confirmation to this browser; required
	State    []byte // passed to NewUser; at most 4,096 bytes
}
type Confirmer struct {
	Principal auth.Principal // the session of the request, or zero
	Binding   string         // the browser binding of the request, or empty
	Password  string         // typed on the confirmation page, or empty
}
type Confirmation struct {
	Kind    string      // KindVerify, KindSignUp, KindAdd, or KindChangeEmail
	User    auth.UserID
	Address string
	Created bool        // the NewUser hook created the account in this call
}
type SignInOptions struct{ Device string }
type SignedIn struct {
	Proof    auth.Proof // pass it to authhttp.SignIn or auth.Service.BeginSignIn
	Verified bool       // the address is confirmed
	Device   Secret     // when set, store it as the known-device cookie
}
type ChangeOptions struct{ EndOtherSessions bool }
type RemoveOptions struct{ EndOtherSessions bool }
type Changed struct{ SessionsEnded int }
type StartResetOptions struct{ Invalidate bool }
type AddInput struct {
	Address  string // required when the account has no address
	Password string
}
type Added struct{ Set bool } // false: confirm the address by email first
type Status struct {
	Address   string
	Verified  bool
	Password  bool // the account has a usable password
	ChangedAt time.Time
}
```

`New` returns `ErrConfig` for a nil service, store, or mailer; for settings outside the ranges above; for `Params` below the OWASP minimum; for a service without a limiter (`Runtime.HasLimiter`); and for `DevMailer` on a service without `auth.WithDevTools`. It hashes 32 random bytes with `Params` to make the dummy hash.

Needs, which `auth.WithNeeds` tightens by `Action`. `FreshFor` is 10 minutes:

```go
var (
	NeedChange      = auth.Need{Action: "password.change", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedAdd         = auth.Need{Action: "password.add", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedRemove      = auth.Need{Action: "password.remove", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
	NeedChangeEmail = auth.Need{Action: "password.change_email", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedResend      = auth.Need{Action: "password.resend", Assurance: auth.AssuranceRecovering, Human: true}
)
```

Limiter actions: `ActionSignUp` (`password.sign_up`), `ActionConfirm`, `ActionSignIn`, `ActionVerify`, `ActionChange`, `ActionForgot`, `ActionReset`, `ActionAdd`, `ActionChangeEmail`, and `ActionResend`, each named `password.` and the flow in snake case.

### Password policy

The policy runs when a password is set: in `SignUp`, `Change`, `Reset`, and `Add`. It never runs at sign-in, so a password set under an earlier policy keeps working (ASVS 6.2.10).

| Rule | Decision |
|---|---|
| Encoding | The password must be valid UTF-8. The library never trims, case-maps, or truncates it |
| Normalization | NFC, applied before counting and before hashing, at set time and at every check. NIST SP 800-63B-4, section 3.1.1.2, recommends NFC, so the same password typed on two keyboards matches. This is the one change the library makes to a password: see the 6.2.8 row |
| Length unit | Unicode code points after NFC, as NIST requires |
| Minimum | `MinLength`, 15 by default, as ASVS strongly recommends and NIST requires for a password that can be the only factor. An application can lower it, but never below 8 |
| Maximum | `MaxLength`, 256 by default, and never less than 64. Input longer than 4 × `MaxLength` bytes is refused before normalization, so a huge input costs no normalization or hashing time. A password that is too long is refused with `ErrTooLong`, never cut |
| Composition | None. Any code points count, including spaces |
| Common passwords | The password, lowercased, must not be in the embedded list |
| Context words | The password must still have `MinLength` code points after every context word is removed from it, ignoring case. The context words are `ContextWords`, the words `Context` returns, the address, and the local part of the address. Words shorter than 3 code points are ignored. So "acme-2026" fails for the word "acme", and a long passphrase that mentions it passes |
| Breached passwords | When `Breached` is set, a password it reports is refused. When the check fails, `AcceptOnOutage` accepts the password and logs a warning, and `RefuseOnOutage` returns a server error |
| Expiry | None. Only `StartReset` with `Invalidate` ends a password, for a suspected compromise |

**The embedded list** is `password/common.txt`, loaded with `go:embed`: the first 10,000 entries of at least 8 characters from `Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt` in the SecLists repository, lowercased and without duplicates. The file is ordered by frequency. It comes from the 10 million passwords that Mark Burnett released to the public domain in 2015, and SecLists distributes it under the MIT license. `password/common.LICENSE` records the source, the commit, and both statements, and `tools/commonpasswords` regenerates the file. Entries shorter than 8 characters can never pass the minimum, so they are left out; 10,000 entries that match the policy exceed the 3,000 that ASVS 6.2.4 requires.

A policy failure returns a `*PolicyError`, which says why, as NIST requires:

```go
type PolicyError struct {
	Rule      string // "too_short", "too_long", "common", "context", "breached", or "not_text"
	MinLength int
	MaxLength int
}
var ErrTooShort, ErrTooLong, ErrCommon, ErrContext, ErrBreached, ErrNotText error // PolicyError.Is matches these
```

### Hashing

- **Algorithm:** Argon2id, version 19, through `argon2.IDKey`.
- **Default parameters:** `DefaultParams()` is 19,456 KiB of memory, 2 iterations, and 1 thread: the configuration that the OWASP Password Storage Cheat Sheet names as its minimum. The salt is 16 bytes from `crypto/rand`, and the output is 32 bytes.
- **Accepted parameters:** `New` refuses `Params` below every row of the cheat sheet's table of equal settings: at least 47,104 KiB with 1 iteration, 19,456 with 2, 12,288 with 3, 9,216 with 4, or 7,168 with 5. It also refuses more than 1 GiB, more than 16 iterations, and more than 16 threads.

```go
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}
func DefaultParams() Params
```

- **Stored form:** a PHC string, `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`, with the salt and hash in standard base64 without padding. The parameters travel with the hash.
- **Verification:** parse the PHC string, compute with its parameters, and compare with `subtle.ConstantTimeCompare`. A stored string that doesn't parse, or whose parameters exceed the limits above, is a server error and is logged, never a rejection and never computed, so a tampered row can't make the server allocate without bound. The one exception is the marker `"!"`, which `StartReset` with `Invalidate` stores: it matches no password.
- **Rehash on sign-in:** after a successful `SignIn` or `Verify`, when the stored parameters, salt length, or output length differ from `Params`, the library hashes the password again and calls `RehashPassword`. A failed rehash is logged and doesn't fail the sign-in.
- **Bounded work:** a semaphore lets `MaxHashes` computations run at once, so memory use is at most `MaxHashes` × `Params.Memory`. A caller waits for a slot until its context ends. The limiter runs before the wait.
- **The dummy hash** is a real hash, made at `New` with `Params`. An attempt for an address without a usable password verifies against it, so it costs the same computation.

The library derives no key from a password, so ASVS 11.4.4 doesn't apply.

### Addresses

`NormalizeEmail` decides which addresses are the same account:

1. Trim leading and trailing white space.
2. Refuse, with `ErrEmailInvalid`, an address that isn't valid UTF-8, is longer than 254 bytes, or contains white space, a control character, or any of `"(),:;<>[\]`. Split at the last `@`: the local part must be 1 to 64 bytes, and the domain 1 to 253 bytes with at least one dot and no empty label. Display names, quoted local parts, and comments are refused, so an address can't inject a mail header or a second recipient.
3. The key is the address in NFKC, lowercased with `strings.ToLower`, then in NFKC again. `FuzzNormalizeEmail` checks that normalizing a key returns it unchanged.

The library applies no provider rules, such as removing dots or `+` tags, and doesn't convert internationalized domains to their ASCII form: both would join addresses that some providers deliver to different people. Two spellings that reach one mailbox can therefore hold two accounts. That is safe, because each must be confirmed through that mailbox.

`EmailRecord.Address` keeps the trimmed address as entered, and mail goes to it. The audit log names an address as `email:` followed by 32 hexadecimal digits, the first 16 bytes of an HMAC-SHA256 of the key under the service's audit key (`Service.EmailLabel`), so events carry no address.

### Email codes

`internal/emailcode` issues and redeems the codes that the mailer sends. It knows nothing about passwords.

```go
const (
	MaxTTL      = 72 * time.Hour   // a code that only confirms an address
	MaxProofTTL = 10 * time.Minute // a code that proves possession, such as a reset
	MaxTries    = 5                // wrong guesses a typed code survives
	TypedLen    = 8
)

type Spec struct {
	Kind    string
	User    auth.UserID
	Binding string
	Data    []byte
	TTL     time.Duration
	Proves  bool   // caps TTL at MaxProofTTL
	Device  string // when set, adds a typed code that works only with this device secret
	Params  Params // the typed code's Argon2id parameters; zero: DefaultParams
}
type Issued struct {
	Token     string // the link code
	Code      string // the typed code, ABCD-EFGH, or empty without Spec.Device
	ExpiresAt time.Time
}
var ErrInvalid = errors.New("emailcode: invalid code")

func Issue(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, s Spec) (Issued, error)
func Peek(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, raw string, kinds ...string) (Code, error)
func PeekTyped(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, typed, device string, kinds ...string) (Code, error)
func Spend(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, c Code, kinds ...string) (Code, error)
func Redeem(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, raw string, kinds ...string) (Code, error)
func RedeemTyped(ctx context.Context, rt auth.Runtime, fs auth.FactorStore, typed, device string, kinds ...string) (Code, error)
func ParseTyped(raw string) (string, bool)
```

**The link code.**

- **Format:** a token of kind `KindEmailCode` in the existing token format: the brand, `e_`, 43 base62 characters from `crypto/rand` (about 256 bits), and the 6-character checksum. `token.Parse` rejects a mistyped code before any store read.
- **At rest:** an `auth.Ceremony` whose `ID` is the SHA-256 of the token. With 256 bits, a plain hash meets ASVS 6.5.2.
- **Single use:** `Spend` and `Redeem` call `FactorStore.ConsumeCeremony`, which deletes and returns the ceremony in one operation, only for one of `kinds`, and only before it expires (invariants 22 and 122). `Peek` calls `CeremonyByID` and consumes nothing.

**The typed code.** When the flow started on a device that can prove it started, the same email carries a typed code (invariants 148 and 149):

- **Format:** 8 characters of Crockford base32 from 5 bytes of `crypto/rand`, 40 bits, shown as `ABCD-EFGH`. `ParseTyped` ignores case, spaces, and dashes, and reads O as 0 and I and L as 1. `FuzzParseTyped` checks that every accepted input gives 8 characters of the alphabet that parse to themselves.
- **At rest:** a second ceremony, of kind `emailcode.typed`, whose `ID` is the SHA-256 of `"emailcode typed"`, NUL, and the device secret. It holds the code's kind, the link ceremony's ID, a 16-byte random salt, the Argon2id hash, the parameters, and the count of wrong guesses. A later typed code for the same device replaces it; the earlier link keeps working.
- **Hash:** Argon2id with `DefaultParams`: 7,168 KiB, 5 iterations, and 1 thread, the lightest row of the OWASP Password Storage Cheat Sheet's table of equal settings, with a 32-byte output. See [Why Argon2id, and not HMAC](#why-argon2id-and-not-hmac).
- **Single use:** `PeekTyped` finds the link ceremony through the typed one, and `Spend` consumes the link. So the link and the typed code together work once: either one spends the other.
- **Failures:** each guess takes the typed ceremony out with `ConsumeCeremony` and puts it back with the count raised, so concurrent guesses can't exceed `MaxTries`: a guess that finds nothing fails. The fifth wrong guess doesn't put it back (ASVS 6.6.3). The link in the email keeps working. A guess of another kind is put back unchanged.
- **Device:** the device secret is what only the starting device holds. The `password` package uses the sign-up's browser binding, the reset's browser binding when the browser is trusted (see [Typed reset codes](#typed-reset-codes)), or the ID of the session that asked.

**Lifetime:** `Issue` refuses a `TTL` of zero, more than `MaxTTL`, or, with `Proves`, more than `MaxProofTTL`.

**Binding:** the ceremony's `Kind` binds the code to its purpose, `User` to its user, and `Data` to the rest. Every failure is `ErrInvalid`.

The `password` package uses these kinds. `Data` is JSON:

| Kind | `User` | `Data` | Lifetime | Typed code works on | Redeemed by |
|---|---|---|---|---|---|
| `password.verify` (`KindVerify`) | The account | The key | `ConfirmTTL` | The browser that signed up, or the session that asked | `Confirm` |
| `password.sign_up` (`KindSignUp`) | Empty | The key, the address, the PHC hash, and `State`; `Binding` is `SignUpInput.Binding` | `ConfirmTTL` | The browser that signed up | `Confirm` |
| `password.add` (`KindAdd`) | The account | The key, the address, and the PHC hash | `ConfirmTTL` | The session that asked | `Confirm` |
| `password.change_email` (`KindChangeEmail`) | The account | The new key and address, and the old key | `ConfirmTTL` | The session that asked | `Confirm` |
| `password.reset` | The account | The key and the password `Version` | `ResetTTL` | The browser that asked, only when it holds a known-device token for the account | `Reset` |
| `password.decoy` | Empty | Empty | At most 10 minutes | The same device as the code it stands in for | Nothing |
| `password.device` | The account | The password `Version`; isn't sent by email | 90 days | Not sent | `SignIn` and `Forgot`, with `CeremonyByID` |

A reset code carries the password `Version`, and `SetPassword` compares it in the transaction that sets the password. So every password change voids every reset code issued before it, without an index of codes by user. Every code carries its key, so an address change voids the codes for the old address.

**Reuse for sign-in by email code.** A later package issues a code of its own kind with `emailcode.Issue` and returns a proof from `emailcode.Spend`. It must set `Proves`, because such a code authenticates.

### Mailer

The library sends no mail. It calls the application's mailer, which queues the message.

```go
type Mailer interface {
	Send(ctx context.Context, m Message) error
}
type MailerFunc func(context.Context, Message) error

type Message struct {
	Kind      MessageKind
	To        string      // the address as the person entered it
	User      auth.UserID // empty when To has no account
	Link      Secret      // Config.Links' page + "#code=" + Token; zero for a notice or without Links
	Token     Secret      // the link code; zero for a notice
	Code      Secret      // the typed code, ABCD-EFGH; zero when no device can finish the flow
	ExpiresAt time.Time   // when Link, Token, and Code stop working
	Other     string      // the other address of an address change
}

func (m Message) ValidFor() string    // "24 hours", "10 minutes"; empty for a notice
func (m Message) CodePurpose() string // "This code resets your password."; empty without a typed code
const NeverShare = "Never share this code. We will never ask you for it."

func DevMailer(w io.Writer) Mailer // prints messages and codes; development only
```

`Secret` redacts itself under every fmt verb, `slog`, JSON, and text, as `auth.Token` does; `Reveal` returns the code.

**What a good email shows.** A message with a code reaches people whose mail scanner opened the link first, whose mail arrived late, or who read it on another device. So it shows, in this order:

1. The typed code, in large type, with `CodePurpose()` and `NeverShare` next to it.
2. How long it works, in plain words, from `ValidFor()`: "This code works for 24 hours."
3. The link, `Link`, with one sentence: "Or open this link on any device."

The library renders no mail; the application's templates follow this order.

- **`Send` must return without waiting for delivery.** Every flow before identification calls it exactly once, so a mailer that blocks on one kind of message leaks which path ran.
- **A `Send` error never changes the answer.** The library logs it and returns what it would have returned. Otherwise a mail outage would reveal which addresses get mail.
- **Notices to strangers.** `no_account`, `sign_up_closed`, and `address_in_use` go to an address without an account in this flow. The application may drop them, in the same time.

| `MessageKind` | To | Code | Sent when |
|---|---|---|---|
| `verify` | The account's address | `password.verify` | A `VerifyLater` sign-up created an account; `ResendVerification` |
| `confirm_sign_up` | The address | `password.sign_up` | A sign-up needs the address confirmed before the account exists |
| `account_exists` | The verified holder | None | Someone signed up with an address that has an account |
| `sign_up_closed` | The address | None | The `NewUser` hook is nil or refused |
| `reset` | The verified address | `password.reset` | `Forgot`, or `StartReset` |
| `reset_unverified` | The unverified address | None | `Forgot` for an address that was never confirmed |
| `reset_no_password` | The verified address | None | `Forgot` for an account without a password |
| `no_account` | The address | None | `Forgot` for an address without an account |
| `confirm_add` | The address | `password.add` | `Add` with an address |
| `confirm_change` | The new address | `password.change_email` | `ChangeEmail` |
| `address_in_use` | The verified holder | None | `Add` or `ChangeEmail` named an address that another account holds verified |
| `change_requested` | The old verified address; `Other` is the new one | None | `ChangeEmail` |
| `email_changed` | The old verified address; `Other` is the new one | None | `Confirm` changed the address |
| `password_changed`, `password_reset_done`, `password_added`, `password_removed` | The verified address | None | The change happened |

A notice about a change goes only to a verified address. An unverified address was never proved to belong to the account's holder.

### Flows

Every flow starts with `Runtime.Allow` for the client, before any other work.

**Sign up.** `SignUp` returns nil for every address, or an error that depends only on the input: a `*PolicyError`, `ErrEmailInvalid`, or `auth.ErrThrottled`.

1. Check the limiter for the client, then the policy, then the address format, then the limiter for the target.
2. Hash the password.
3. Read the address with `PasswordByEmail`, then take one path:

| The address is | `VerifyLater` | `VerifyFirst` |
|---|---|---|
| Free | Call `NewUser` with `Verified` false. Claim the address, unverified, with `First` set and the hash. Issue a `password.verify` code and send `verify` | Issue a `password.sign_up` code and send `confirm_sign_up` |
| Held, unverified | Issue a `password.sign_up` code and send `confirm_sign_up` | The same |
| Held, verified | Store a decoy and send `account_exists` | The same |

When `NewUser` is nil or returns an empty user, the path stores a decoy and sends `sign_up_closed`. When the claim fails with `ErrFactorExists`, because of a race or because the hook returned an existing account, the library logs a warning and takes the "held, verified" path.

The application calls `SignIn` next, with the same address and password. In `VerifyLater`, a person with a free address is then signed in without opening their mail.

**Confirm.** `Confirm` redeems a code from a `verify`, `confirm_sign_up`, `confirm_add`, or `confirm_change` message: the link code, or the typed code. A code alone never confirms anything: the caller must also be the party that holds the account's password or session. Otherwise an attacker could sign up with a victim's address and wait for the victim to open the link, which would mark the attacker's account as the victim's verified address.

| Kind | The caller must show | Effect |
|---|---|---|
| `password.verify` | A human session of the code's user, or the account's password | `VerifyEmail`, with `email_verified` |
| `password.sign_up` | The `Binding` the sign-up began with, compared in constant time, or the password the sign-up chose | Call `NewUser` with `Verified` true. Claim the address, verified, with `First` set and the hash. The claim evicts an unverified holder |
| `password.add` | A human session of the code's user | Claim the address, verified, with the hash. The claim evicts an unverified holder |
| `password.change_email` | A human session of the code's user, or the account's password | Claim the new address, verified, with `Replace`. Send `email_changed` to the old address if it was verified |

`Confirm` reads the code with `Peek` first. When the caller shows none of what the kind needs, it returns `ErrSignInToConfirm` and keeps the code, so the page can ask the person to sign in or to type the password. A wrong password spends the code. When the check passes, `Redeem` consumes the code, and then the effect runs. Every other failure, including a claim that fails because a verified account took the address in the meantime, is `ErrCodeInvalid`. `Confirm` never returns a proof.

A typed code skips the table above: it works only on the device that started the flow, which is what the kind needs. `Confirm` tries the request's binding, for `password.sign_up` and `password.verify`, then the request's session, for `password.verify`, `password.add`, and `password.change_email`, and requires that the session's user is the code's user. A typed code anywhere else, including with a password and no device, is `ErrCodeInvalid`. Every guess passes `Runtime.AllowTarget` with a key derived from the device.

**Confirming an address never starts a session or returns a proof.** `Confirm` returns a `Confirmation` and nothing that authenticates. Under `VerifyFirst`, the person signs in with their password after confirming. That is why a confirmation code may live `ConfirmTTL`, 24 hours by default, beyond the 10-minute limit of ASVS 6.5.5, which covers codes that authenticate (invariant 150).

`ResendVerification` issues a fresh `password.verify` code for the session's user, and does nothing for a verified address.

**Sign in.** `SignIn` does the same work for every input:

1. Check the limiter for the client.
2. Normalize the address. An address that doesn't normalize, and a password that fails the encoding or length bound, continue as an unknown address, so one path serves every failure.
3. Check the limiter for the target: see [Throttling](#throttling).
4. Read with `PasswordByEmail`: one statement, whether the address exists or not.
5. Verify the password against the stored hash, or against the dummy hash when there is no address, no password, or the marker `"!"`. A password that failed the encoding or length bound is replaced by an empty one first, so its size costs nothing. Exactly one Argon2 computation runs.
6. On failure, call `Runtime.Report` with the user when the address has an account, and `auth.ReasonFactorUnknown` or `auth.ReasonFactorInvalid`. Return `auth.ErrFactorRejected`.
7. On success, rehash if the parameters changed, issue a known-device token when the caller presented none that works, and return a proof with `MethodPassword`, the factor `password`, and the current time.

The application passes the proof to `authhttp.SignIn` or `Service.BeginSignIn`. Factors the account has become `Pending.Needs`: that is, TOTP when it is confirmed. `SignedIn.Verified` lets the page ask an unverified person to confirm their address.

**Step up.** `Verify` checks the password of the session's user and returns a proof for `Service.StepUp` or `Service.Elevate`. It checks the limiter for the user, and reports failures with the user. The service refuses the proof for a strong account.

**Change the password.** `Change` requires `NeedChange`, the current password, and a new password that passes the policy (ASVS 6.2.3). A wrong current password returns `auth.HintFactor` with the code `password_wrong`, because the person is identified. `SetPassword` runs with `Want` set to the version that was verified, so a concurrent change returns `auth.ErrConflict`. With `EndOtherSessions`, `Change` then calls `Service.RevokeOthers`. It sends `password_changed`.

**Forgot and reset.** `Forgot` returns nil for every address, or `auth.ErrThrottled`. It reads with `PasswordByEmail`, checks a presented known-device token with one `CeremonyByID`, and takes one path: a verified address with a password gets a `password.reset` code and the `reset` message; every other state gets a decoy and its notice. Every path does one read, writes one ceremony, and sends one message.

`Reset` takes the code and the new password:

1. Check the limiter, and `Peek` the link code, or `PeekTyped` the typed code with `ResetOptions.Binding`.
2. Run the policy, then the breached-password check. A policy failure keeps the code, so the person can choose again.
3. `Spend` the code.
4. Call `Service.RevokeUser`.
5. Call `SetPassword` with the code's key and version.
6. Call `Service.RevokeUser` again, to end a session that started in between. Send `password_reset_done`.

`Reset` returns the user and no proof. The person signs in with the new password, and `BeginSignIn` still requires TOTP, and the password cap still applies to a strong account, so a reset never bypasses another factor (ASVS 6.4.3). A reset changes no other factor. It works only for an account that has a password: removing a password is honored.

**Reset started by an administrator.** `StartReset` sends the `reset` message to the user's verified address. The administrator never sees the code and never chooses the password (ASVS 6.4.6). With `Invalidate`, it first stores the marker `"!"` with `SetPassword` and calls `Service.RevokeUser`, for a suspected compromise. It records `password_reset_requested` with the actor from `auth.WithActor`. It returns `ErrNoVerifiedEmail` when the user has no verified address. The application authorizes the caller, for example with an `authadmin` route.

**Change the address.** `ChangeEmail` requires `NeedChangeEmail` (ASVS 7.5.1), and returns nil for every well-formed address. The account keeps its address until the new one is confirmed. A free address, or one held unverified, gets a `password.change_email` code and the `confirm_change` message; an address that another account holds verified gets a decoy and `address_in_use`. When the old address is verified, it gets `change_requested`. `Confirm` then swaps the address, and the old address gets `email_changed` (ASVS 6.3.7). Offer `Service.RevokeOthers` after the change.

**Add a password.** `Add` requires `NeedAdd`, and returns `auth.ErrFactorExists` when the account has a password. When the account has a verified address, `Add` sets the password at once, sends `password_added`, and returns `Set` true. Otherwise it needs `AddInput.Address`, and follows the address-change paths with a `password.add` code. An existing account never holds an unverified address this way. A federated-only session is never fresh, so such an account adds a passkey first.

**Remove the password.** `Remove` requires `NeedRemove`. It returns `ErrLastSignInMethod` unless the user has a passkey or, when the store is an `auth.IdentityStore`, a linked identity. It deletes the password, keeps the address, sends `password_removed`, and ends other sessions when asked. `federation.Federation.Unlink` counts a password as another sign-in method.

### Errors

Each error has a problem through `auth.NewError`, so `auth.Describe` and `authhttp.Error` handle it:

| Error | Code | Status | Title |
|---|---|---|---|
| `*PolicyError` | `password_too_short`, `password_too_long`, `password_common`, `password_context`, `password_breached`, `password_invalid` | 400 | "Choose a different password"; the fix names the rule and the lengths |
| `ErrEmailInvalid` | `email_invalid` | 400 | "Check the email address" |
| `ErrCodeInvalid` | `code_invalid` | 401 | "That link doesn't work" |
| `ErrSignInToConfirm` | `confirm_sign_in` | 401 | "Sign in to confirm" |
| `ErrLastSignInMethod` | `last_sign_in_method` | 409 | "Add another way to sign in first" |
| `ErrNoPassword` | `no_password` | 409 | "This account has no password" |
| `ErrNoVerifiedEmail` | `no_verified_email` | 409 | "No confirmed email address" |
| `auth.HintFactor`, from `Change` and `Verify` | `password_wrong` | 401 | "That password isn't right" |
| `ErrConfig` | None: a startup error | | |

Before identification, a failed sign-in is `auth.ErrFactorRejected` and nothing else. `docs/errors.md` gains these rows and `email_unverified`.

### Events

New kinds, in `email.go` in the root package. Stores append them in the same transaction as the change:

| Kind | Recorded by | Fields |
|---|---|---|
| `email_added` | `ClaimEmail` for an address the user didn't have | User, the address label as `Factor` |
| `email_verified` | `VerifyEmail`, or a verified claim | User, the label |
| `email_changed` | `ClaimEmail` with `Replace` | User, session when known, the new label |
| `email_released` | `ClaimEmail` that evicts an unverified holder | The evicted user, the label |
| `email_removed` | `DeleteEmail` | User |
| `password_set` | The first password: a sign-up or `Add` | User, `Factor` `password` |
| `password_changed` | `Change` | User, session |
| `password_reset` | `Reset` | User |
| `password_invalidated` | `StartReset` with `Invalidate` | User, actor |
| `password_removed` | `Remove`, and `UndoRecovery` | User, session |

Two kinds describe no change to a row, so the service records them with `Store.RecordEvent`: `password_reset_requested`, for a known account only, with the actor for `StartReset`; and `email_change_requested`. The per-target and per-user limits bound how many of them an attacker can cause.

Failures use the existing kinds: `factor_rejected` with the action, the reason, the client, and the user when known; `attempt_throttled`; and `access_denied`. A successful sign-in records `session_started` with the method `password`. No event, log line, or error holds a password, a hash, a code, or an address.

## Enumeration safety

What each flow before identification returns, and the work it does:

| Flow | Answer | Work on every path |
|---|---|---|
| `SignIn` | `auth.ErrFactorRejected` for every failure | One read, one Argon2 verification |
| `Forgot` | nil | One read, one ceremony write, one message; one more read when a known-device token is presented |
| `SignUp` | nil | One Argon2 hash of the password, one read, and one message; with a binding, two ceremony writes, one ceremony delete, and one Argon2 hash of the typed code, on the decoy paths too |
| `ChangeEmail` and `Add` with an address | nil | One read, two ceremony writes, one ceremony delete, one Argon2 hash of the typed code, and one message to the address |

Tests check this by counting, not by timing: a recording store and mailer assert the same calls on every path.

What the design can't hide:

- **A `VerifyLater` sign-up reveals whether it created the account.** The response is the same, but signing in afterward with the chosen password succeeds only when the address was free. This follows from letting an unverified address sign in: any design in which an unverified sign-up is usable at once tells the caller that it was created. The free path also takes longer, by the `NewUser` hook and one claim. The limits on sign-up bound the rate, and every probe sends a message to the address. `VerifyFirst` closes both: no path creates an account before the mailbox is confirmed.
- **Old parameters show in timing.** After `Params` change, an account that hasn't signed in since verifies with its old parameters, and the dummy hash uses the current ones.
- **A typed reset code shows to its own account.** A reset path with a trusted browser does the typed code's work, which no other path does. Only the holder of that account's known-device token can cause it, and that holder knows the account exists.
- **Per-target throttling is shared.** An attacker sees the same throttling for an address with an account and for one without.

## Throttling

`password.New` refuses to start without a limiter, so no deployment has unthrottled password guessing. Every entry point calls the limiter before any other work, and a limiter error is a server error.

A password can be guessed, unlike a passkey, and one client key isn't one attacker. So flows before identification take a second limit, on the target: `Runtime.AllowTarget` with the first 32 hexadecimal digits of the SHA-256 of `"password\x00"` and the key. The limit counts for an address whether or not it has an account, so it reveals nothing.

`ratelimit.Rule` gains `PerTarget Limit`, and every backend keys it under a `target` scope. An attempt with a `Target` counts against `PerTarget` only, so the two calls of a flow don't count the client twice. `ratelimit.DefaultRules()` gains these actions:

| Action | Per client | Per target | Per user |
|---|---|---|---|
| `password.sign_in` | 10 a minute | A burst of 10, then 20 an hour | None |
| `password.sign_up`, `password.forgot` | A burst of 5, then 5 an hour | A burst of 3, then 3 an hour | None |
| `password.add`, `password.change_email`, `password.resend` | 10 a minute | A burst of 3, then 3 an hour | A burst of 5, then 5 an hour |
| `password.verify`, `password.change` | 10 a minute | None | 10 a minute |
| `password.reset`, `password.confirm` | 10 a minute | For each device that types a code: a burst of 10, then 10 an hour | None: the caller isn't identified. A link code has about 256 bits, and a typed code dies after 5 wrong guesses |

**No lockout.** Nothing counts failures on an account, and no state disables a password. The limiter only delays, and its counters decay on their own. This is a recorded deviation from NIST SP 800-63B-4, section 3.2.2, which disables an authenticator after 100 consecutive failures: that rule lets anyone disable a person's password.

**Known devices.** A shared limit for a target has one weakness: an attacker who keeps it full delays the account's holder too. So a successful `SignIn` returns a known-device token, which `authroutes` keeps in the `__Host-known` cookie. A later attempt that presents a token for the account it targets, with the current password version, counts against its own budget: the target key also covers the token's hash. An attacker can then slow down sign-in only from devices that never signed in to the account. A token gives no access; it is checked with one `CeremonyByID` read on every attempt that presents one, for any address.

**Mail.** The per-target limits on sign-up, forgot, add, and address change stop anyone from filling a mailbox.

## Sessions

| Change | Sessions |
|---|---|
| `Change` and `Remove` | With `EndOtherSessions`, `Service.RevokeOthers` ends every other human session, personal access token, and OAuth grant of the account (ASVS 7.4.3). The caller's session meets `NeedRevokeOthers`, because it met the flow's need |
| `Reset`, and `StartReset` with `Invalidate` | `Service.RevokeUser` ends every session of every kind, and everything delegated from them. `Reset` starts no session |
| `Confirm` of an address change | None ends. Offer `Service.RevokeOthers` |
| A sign-in | `StartSession` issues a fresh token. A step-up rotates it |

## The `password/pwned` package

The breached-password check is its own package, so an application chooses to make network calls by importing it.

```go
const DefaultURL = "https://api.pwnedpasswords.com/range/"

type Options struct {
	Client    *http.Client // default: a 2-second timeout, and no redirects
	URL       string       // default DefaultURL
	UserAgent string       // default "password-range-check"
	MinCount  int          // refuse a password seen this many times; default 1
}

func New(o Options) (*Checker, error)
func (c *Checker) Breached(ctx context.Context, password string) (bool, error)
```

`Breached` computes the SHA-1 of the password after NFC, sends only the first 5 hexadecimal characters to the Have I Been Pwned range API, with `Add-Padding: true`, and looks for the other 35 in the response. Padding entries have a count of 0 and are ignored. It reads at most 1 MiB, and any status but 200 is an error. SHA-1 is the lookup key that the service defines, not a storage hash. The service needs no key and has no rate limit. The default user agent names no product.

## HTTP routes

`authroutes.Config` gains `Passwords *password.Passwords` and `PasskeyOnly bool`. `Mount` panics when both are zero, with a message that names both. That makes passwords the default for every application that mounts the routes, and makes turning them off a visible choice. Routes, under `Config.Prefix`:

| Route | Rule | Calls |
|---|---|---|
| `POST /password/sign-up` | Public | `SignUp`; sets the `__Host-signup` binding cookie for `ConfirmTTL`; answers 202 |
| `POST /password/sign-in` | Public | `SignIn`, then `authhttp.SignIn`; reads and sets `__Host-known` |
| `POST /password/confirm` | Public | `Confirm`, with the request's session, binding cookie, and optional password |
| `POST /password/forgot` | Public | `Forgot` with `__Host-known`; sets the `__Host-reset` binding cookie for `ResetTTL`; answers 202 |
| `POST /password/reset` | Public | `Reset`, with the `__Host-reset` binding |
| `GET /password/confirm`, `GET /password/reset` | Public | A page that changes nothing: it posts the code from the URL fragment to the route above only when the person presses its button |
| `GET /password/link.js` | Public | The pages' script |
| `POST /password/step-up` | Signed in | `Verify`, then `authhttp.StepUp` |
| `POST /password/change` | Signed in | `Change` |
| `POST /password/add`, `POST /password/remove` | Signed in | `Add`, `Remove` |
| `POST /email/change`, `POST /email/resend` | Signed in | `ChangeEmail`, `ResendVerification` |
| `GET /password/status` | Signed in | `Status` |

**Links never change state on `GET`.** Mail scanners open links before people do, and some run scripts. So each link opens a page that keeps the code in memory, removes it from the address bar, and posts it only on a click. The pages send `Content-Security-Policy` with `script-src 'self'`, `connect-src 'self'`, and `frame-ancestors 'none'`, so no other site can frame the page and trick a person into pressing its button, and `Cache-Control: no-store`. No other `GET` route changes state (invariant 151). `authroutes.Links(origin, prefix)` returns the pages for `Config.Links`.

The browser client gains a method for each route. It reads a code from the URL fragment, which browsers don't send to servers or in `Referer`, posts it once, and removes it from the address bar. The application builds the link, for example `https://app.example/confirm#code=…`, and owns the pages. Password fields on those pages use `type="password"` and allow paste (ASVS 6.2.6 and 6.2.7).

## Integration

The service needs an audit key from `auth.WithAuditKey`: `New` refuses a service without one. Address labels in the audit log and per-address rate-limit keys are HMAC-SHA256 pseudonyms under that key, so neither names an address to anyone without it.

```go
pw, err := password.New(svc, store, password.Config{
	Mailer: password.MailerFunc(func(ctx context.Context, m password.Message) error {
		return queue.Enqueue(ctx, m.Kind, m.To, m.Code.Reveal(), m.ExpiresAt) // returns at once
	}),
	NewUser: func(ctx context.Context, n password.NewUser) (auth.UserID, error) {
		return accounts.Create(ctx, n.Address) // a new account, never an existing one
	},
	ContextWords: []string{"acme", "acmecloud"},
	Breached:     checker, // from pwned.New; leave nil to make no network calls
})

// Sign in.
res, err := pw.SignIn(ctx, form.Email, form.Password, password.SignInOptions{Device: cookie(r, "__Host-known")})
if errors.Is(err, auth.ErrFactorRejected) {
	// Show one message: "That email address or password isn't right."
}
out, err := authhttp.SignIn(w, r, svc, res.Proof, auth.StartOptions{})
// When out.Needs lists totp, ask for the code, then call authhttp.CompleteSignIn.
```

`NewUser` has the contract of `federation.SignUpFunc`: return only an account created in this call, and return an empty user to refuse, for example without an invitation. When the claim fails after the hook ran, the application is left with an account that has no sign-in method; create accounts so that such a row is harmless, or remove it.

## Threats

| Threat | Defense |
|---|---|
| A stolen database | Argon2id with a random salt for each password, at or above the OWASP minimum (invariant 128); codes and tokens stored as SHA-256 of 256-bit values |
| Online guessing and credential stuffing | Limits for each client and each target; the common-password list, the context words, and the optional breached-password check; the limiter is required (invariants 130 and 143) |
| An attacker locks a person out by failing on purpose | No failure count disables anything; known devices keep their own budget (invariant 143) |
| Finding out which addresses have accounts | The same answer and the same work on every path; differences go by email (invariants 131 and 132) |
| An attacker signs up with a victim's address and waits for the victim to confirm it | A code alone confirms nothing: the confirmation needs the account's session or password, or the browser that signed up (invariant 134) |
| An attacker holds a victim's address, unverified | An unverified address gets no reset and no agents, and the mailbox owner's confirmed sign-up takes the address into a separate account. Nothing of the attacker's account carries over (invariant 135) |
| A person signs up with a typo, and the mailbox owner asks for a reset | No reset goes to an unverified address (invariant 140) |
| A phished password on an account with a passkey or TOTP | The session is never fresh and can't step up with the password, so it can't change a factor, create a token, or end other sessions (invariant 137) |
| A stolen session cookie changes the password or the address | Both need a fresh session, and a change also needs the current password; the old address is told (invariant 141) |
| A reset link from a read mailbox, used later | Reset codes live at most 10 minutes, work once, and die with any password change (invariants 133 and 150) |
| A mail scanner opens the link before the person | Opening a link changes nothing; the page posts only on a click (invariant 151) |
| Someone guesses a typed code | It works only on the device that started, which already holds the flow; 5 wrong guesses delete it, and the limiter counts guesses per client and per device (invariants 148 and 149) |
| A stolen database is searched for typed codes | Each is an Argon2id hash with its own salt and lives at most `ConfirmTTL` (invariant 148) |
| A reset skips the second factor | A reset starts no session, and sign-in still needs TOTP (invariant 140) |
| An attacker asks for a reset of someone else's address from their own browser, then poses as support and asks the owner to read out the code | A reset email carries a typed code only when the browser that asked holds a known-device token for that account and its current password version; every other reset email carries the link only, which posts only from the page it opens. A typed code works only in the browser that asked, so a code read out to the attacker redeems nothing (invariant 152) |
| An attacker relays a typed confirmation code | Confirming never starts a session or returns a proof. A sign-up code confirms an address for an account whose password the person at the starting browser chose, which gives an attacker the same as a phished link; an address-change or add code works only in the session that asked, together with that session, so another account's session can't confirm it (invariant 152) |
| A huge password, or many sign-ins at once, exhausts the server | The byte bound before normalization, and the bound on concurrent hashing (invariants 128 and 129) |
| A stolen recovery code leaves a password behind | The recovery hold covers adding and changing a password and an address, and `UndoRecovery` deletes those set since (invariant 141) |
| Mail header injection through an address | The address format refuses control characters and separators |

## Limits

- **A mailbox is an account.** For an account whose strongest factor is a password, whoever reads the verified mailbox can reset the password and sign in. That is what a reset by email means. A passkey or TOTP on the account ends it.
- **A lost passkey with a password.** A person who loses every passkey, has no recovery codes, and signs in by password gets a session that is never fresh. They can't add a passkey or remove the lost one. The application's support process decides, as ASVS 6.4.4 expects.
- **Eviction can cost a careless person their sign-in.** A person who never confirms their address loses the address, and the password with it, when someone else confirms it. Their account and its sessions stay. Ask unverified people to confirm.
- **The sign-up hook can leave an account without a sign-in method**, as described under [Integration](#integration).
- **`VerifyLater` leaks whether a sign-up created an account**, as described under [Enumeration safety](#enumeration-safety).
- **A pending sign-up keeps a password hash in the ceremony table** for up to `ConfirmTTL`, 24 hours by default.
- **A typed code is replaced by the next one for the same device.** A person who asks for two emails can type only the newer code; both links work.
- **Go can't erase a string.** A password stays in memory until the garbage collector frees it.
- **A custom `auth.Limiter` that ignores `Attempt.Target`** counts a targeted attempt as a second attempt by the client.
- **A reset ends personal access tokens and OAuth grants too.** A person who only forgot their password signs their tools in again.
- **Switching from `VerifyLater` to `VerifyFirst`** leaves earlier unverified accounts able to sign in.

## Invariants

These rows continue the table in `docs/ARCHITECTURE.md`. Tests are in the `password` package unless a prefix says otherwise.

| # | Invariant | Test |
|---|---|---|
| 128 | A password is stored only as an Argon2id PHC string with a 16-byte random salt and parameters at or above the OWASP minimum; a sign-in with other stored parameters rehashes; a stored hash that doesn't parse or exceeds the limits is a server error and is never computed; at most `MaxHashes` computations run at once | `TestHashIsArgon2idPHC`, `TestWeakParamsAreRefused`, `TestSignInRehashesOldParams`, `TestBadStoredHashesAreServerErrors`, `TestHashingIsBounded`, `FuzzParsePHC`, `storetest: RehashIsCompareAndSet` |
| 129 | Password length counts code points after NFC; the minimum can't be set below 8 or the maximum below 64; a password that is too long is refused, never cut; no rule limits which characters a password holds; a password is checked as received, without trimming or case mapping, and never expires | `TestLengthCountsCodePointsAfterNFC`, `TestLengthBoundsCantBeWeakened`, `TestLongPasswordsAreRefusedNotCut`, `TestAnyCompositionIsAccepted`, `TestPasswordIsCheckedAsReceived`, `TestPasswordsNeverExpire`, `FuzzPolicy` |
| 130 | A password in the embedded list of at least 3,000 common passwords of 8 or more characters is refused; context words don't count toward the minimum length; a breached password is refused when the check is on, and only 5 characters of its SHA-1 leave the process | `TestCommonPasswordsAreRefused`, `TestEmbeddedListMeetsThePolicy`, `TestContextWordsDontCount`, `TestBreachedPasswordsAreRefused`, `TestBreachOutageFollowsTheSetting`, `pwned: TestOnlyTheHashPrefixLeaves`, `pwned: TestPaddingAndBoundsAreHandled` |
| 131 | Every failed password sign-in returns the same error and does the same work: one read and one Argon2 verification, for a known address, an unknown one, an address without a password, and a malformed input | `TestSignInFailuresLookTheSame`, `TestSignInDoesTheSameWorkForEveryAddress`, `TestFactorErrorsAreIndistinguishable` |
| 132 | Sign-up, forgot-password, adding an address, and changing an address return the same answer for every address, with one read, one ceremony write, and one message on every path; a mailer error never changes the answer; with `VerifyFirst`, no account exists before its address is confirmed | `TestSignUpAnswersTheSameForEveryAddress`, `TestForgotAnswersTheSameForEveryAddress`, `TestAddressChangesAnswerTheSame`, `TestEveryPathSendsOneMessage`, `TestMailerOutageDoesntChangeTheAnswer`, `TestVerifyFirstCreatesNothingBeforeConfirmation` |
| 133 | An email code works once, even under concurrency, until it expires (invariant 150), only for its purpose, its user, and its address, and is stored only as a hash; a reset code dies with any password change | `emailcode: TestCodesWorkOnce`, `emailcode: TestCodesLiveWithinTheirCeiling`, `emailcode: TestCodesAreBoundToTheirKind`, `emailcode: TestCodesAreStoredHashed`, `TestCodesAreBoundToUserAndAddress`, `TestAPasswordChangeVoidsResetCodes`, `storetest: CeremonyIsConsumedOnce`, `storetest: ConcurrentCeremonyConsume` |
| 134 | A code alone never confirms an address or creates an account: confirming needs the account's session or password, or the browser that signed up; a wrong password spends the code; no code returns a proof or starts a session | `TestACodeAloneConfirmsNothing`, `TestSignUpConfirmNeedsItsBrowserOrItsPassword`, `TestAWrongPasswordSpendsTheCode`, `TestCodesNeverSignIn` |
| 135 | An address belongs to at most one user and a user has at most one address, even under concurrency; an unverified address never evicts, and is evicted only by a verified claim; a verified address is never evicted or unverified | `TestAnUnverifiedAddressReservesNothing`, `storetest: EmailIsUnique`, `storetest: ConcurrentClaimHasOneWinner`, `storetest: UnverifiedClaimNeverEvicts`, `storetest: VerifiedClaimEvictsUnverified`, `storetest: VerifyEmailIsMonotonic` |
| 136 | The library never creates accounts: a sign-up reaches only the application's hook, and only onto an account without an address, a password, an identity, a passkey, recovery codes, or a TOTP factor, checked atomically; a federated sign-up can't attach to an account with an address | `TestSignUpNeedsTheHook`, `TestSignUpHookCantAttachToAnExistingAccount`, `storetest: FirstEmailIsFirst`, `storetest: ConcurrentFirstEmail`, `storetest: FirstIdentityIsFirst` |
| 137 | A password alone is single-factor; on an account with a passkey or confirmed TOTP, even a locked one, a session whose strongest method is a password is never fresh, and a password proof can't step up or elevate; a store error in that check refuses; a password sign-in needs TOTP when the account has it | `TestPasswordAloneIsSingleFactor`, `TestPasswordNeverStandsInForAStrongerFactor`, `TestPasswordCantStepUpAStrongAccount`, `TestPasswordStepsUpAnAccountThatIsntStrong`, `TestPasswordCapFailsClosed`, `TestPasswordWithTOTPIsMultiFactor`, `TestChallengeListsOnlyFactorsTheAccountHas`, `TestPasswordSignInNeedsTOTP` |
| 138 | A password session can't claim an agent, change signup overrides, or reach an admin route, and a password can't approve an agent's action | `TestPasswordCantClaimOrApprove`, `passkey: TestApprovalBindsOneTapToOneAction`, `authhttp: TestAdminPrefixHoldsWhicheverRouteMatches` |
| 139 | An account whose address is unverified can't create an agent, claim one, or delegate from a human session, and each refusal is recorded; an account without an address is unaffected; token exchange holds the same rule | `TestUnverifiedAddressCantUseAgents`, `TestAccountsWithoutAnAddressAreUnaffected`, `oauth: TestTokenExchangeHonorsTheAddressGate` |
| 140 | A reset code goes only to a verified address of an account with a password; a reset sets the password by compare-and-set, ends every session, starts none, and changes no other factor, so sign-in still needs the second factor | `TestResetNeedsAVerifiedAddress`, `TestResetEndsEverySession`, `TestResetNeverBypassesSecondFactors`, `TestResetHonorsARemovedPassword`, `storetest: SetPasswordIsCompareAndSet`, `storetest: ConcurrentSetPasswordHasOneWinner` |
| 141 | Changing a password needs a fresh human session and the current password, and can end every other session; adding or removing a password and changing the address need a fresh human session; removing refuses the last sign-in method; an address changes only when the new one is confirmed, and the old one is told; the recovery hold covers these changes, and undoing a recovery deletes a password or address set since | `TestChangeNeedsAFreshSessionAndTheCurrentPassword`, `TestChangeCanEndOtherSessions`, `TestFactorChangesNeedAFreshHumanSession`, `TestRemoveKeepsTheLastSignInMethod`, `TestAddressChangeConfirmsTheNewAndTellsTheOld`, `TestRecoveryHoldCoversPasswordChanges`, `TestUndoRecoveryRemovesPasswordAndAddressSetSince`, `federation: TestUnlinkRules` |
| 142 | An administrator can start a reset and invalidate a password, but never sees a code or sets a password; the request records the administrator | `TestAdminResetNeverRevealsOrSetsAPassword` |
| 143 | Every password entry point passes the limiter before any other work, and the package refuses to start without one; limits on a target don't depend on whether it has an account; a known device keeps its own budget; no number of failures disables a password or an account | `TestLimiterRunsBeforeAnyWork`, `TestNewNeedsALimiter`, `TestTargetLimitsDontRevealAccounts`, `TestKnownDevicesKeepTheirOwnBudget`, `TestFailuresNeverLockAnAccount`, `ratelimit: TestTargetLimitsApplyAcrossClients`, `ratelimit: TestDefaultRulesCoverPasswordActions`, `limittest.Run` |
| 144 | No password, hash, code, or address reaches an event, a log line, or an error; a code redacts itself under every fmt verb, `slog`, JSON, and text | `TestSecretsNeverReachEventsLogsOrErrors`, `TestSecretRedactsItself`, `TestRawTokensNeverLeaveTheService` |
| 145 | Every address and password change records its event in the same transaction and sends its notice; every failed and throttled attempt is recorded with its action and client, and its user when known | `TestEveryChangeIsAuditedAndNotified`, `TestFailedPasswordAttemptsAreAudited`, `storetest: EmailEventsAreRecorded`, `storetest: FailedEmailOperationsRecordNoEvent` |
| 146 | Erasing a user's factors deletes the address and the password and keeps the events | `storetest: DeleteUserFactorsDeletesEmails` |
| 147 | `authroutes.Mount` serves the password routes unless the application sets `PasskeyOnly`, and each declares its rule and holds it; an address can't carry a control character or a separator | `authroutes: TestPasswordsAreOnUnlessPasskeyOnly`, `authroutes: TestEveryMountedRouteHoldsItsRule`, `authroutes: TestPasswordsThroughTheRoutes`, `TestAddressesCantInjectHeaders`, `FuzzNormalizeEmail` |
| 148 | A typed email code has 40 bits from `crypto/rand`, is stored only as an Argon2id hash with a 16-byte random salt, works once and spends its link, works only on the device that started the flow, and dies after 5 wrong guesses even under concurrency; a code lives at most 72 hours, and at most 10 minutes when it proves possession | `emailcode: TestTypedCodesWorkOnce`, `emailcode: TestTypedCodesDieAfterFiveWrongTries`, `emailcode: TestTypedCodesAreBoundToTheirDevice`, `emailcode: TestTypedCodesAreStoredWithASaltedHash`, `emailcode: TestTypedCodesParseLeniently`, `emailcode: TestCodesLiveWithinTheirCeiling`, `emailcode: FuzzParseTyped` |
| 149 | A typed code works only on the device that started its flow: the browser binding of a sign-up or a reset, or the session that asked; never with a password instead, and never in another session or browser; every guess passes the limiter for the client and for the device; a link opened on another device still confirms only with the account's session or password, or the sign-up's browser | `password: TestTypedCodesFinishOnTheStartingDevice`, `password: TestTypedCodesDieAfterFiveWrongGuesses`, `password: TestALinkOnAnotherDeviceStillNeedsTheDesignsRule`, `password: TestACodeAloneConfirmsNothing`, `ratelimit: TestDefaultRulesCoverPasswordActions` |
| 150 | A code that confirms an address lives `ConfirmTTL`, 24 hours by default and at most 72; a reset code lives `ResetTTL`, at most 10 minutes; confirming an address never starts a session or returns a proof; every message with a code carries the link code, the typed code when a device started the flow, and how long they work, and a reset an administrator started carries no typed code | `password: TestCodeLifetimesFollowTheirKind`, `password: TestConfirmingNeverStartsASession`, `password: TestCodesNeverSignIn`, `password: TestMessagesCarryTheLinkAndTheCode`, `password: TestLengthBoundsCantBeWeakened` |
| 151 | Opening a link from an email changes nothing: `authroutes` serves each link as a page that posts the code only when the person presses its button, never holds the code in its HTML, can't be framed, and isn't cached; no `GET` route changes state; the typed code works through the routes only in the browser that started | `authroutes: TestEmailLinksChangeNothingOnGet`, `authroutes: TestTypedCodesThroughTheRoutes`, `authroutes: TestEveryMountedRouteHoldsItsRule` |
| 152 | A reset email carries a typed code only when the browser that asked holds a known-device token for the account and its current password version; a code relayed to any other browser redeems nothing; the reset link works on any device but only by a post from its page; an address-change code confirms only in the session that asked; every email with a typed code says what it does and never to share it | `password: TestResetCodesAreTypedOnlyForTrustedDevices`, `password: TestAddressChangeNeedsItsSessionAndTheCode`, `password: TestMessagesCarryTheLinkAndTheCode`, `password: TestResetNeverBypassesSecondFactors`, `password: TestForgotAnswersTheSameForEveryAddress`, `authroutes: TestTypedCodesThroughTheRoutes`, `authroutes: TestEmailLinksChangeNothingOnGet` |

New fuzz targets: `password: FuzzParsePHC`, `password: FuzzPolicy`, `password: FuzzNormalizeEmail`, and `emailcode: FuzzParseTyped`.

## Decisions

1. **`VerifyFirst` is the default.** A sign-up creates no account until the mailbox is confirmed. `VerifyLater` stays available, with its recorded deviation from 6.3.8.
2. **Passwords follow the cap in [What a password session can do](#what-a-password-session-can-do)**, not the simpler federated model.
3. **The minimum length defaults to 15**, and an application can lower it to no less than 8.
4. **A reset ends everything by default:** every session, personal access token, OAuth grant, and agent session. `ResetOptions.KeepTokens` keeps personal access tokens, OAuth grants, and agent sessions, and ends only browser sessions. The default is the safe choice, and applications show it as the checked option.
5. **The common-password list is SecLists' `xato-net-10-million-passwords-100000.txt`**, under the MIT license (checked on 27 November 2026), with attribution in `password/common.LICENSE`.
6. **No account lockout**, a recorded deviation from NIST SP 800-63B-4, section 3.2.2, so nobody can lock a person out by failing on purpose.
7. **`authroutes.Mount` panics** for an application that sets neither `Passwords` nor `PasskeyOnly`. This is a behavior change, so it ships in a minor version with a changelog entry.
8. **An account without an address can use agents.** The gate refuses only an unverified address.

## Typed codes and confirmation lifetimes

Links alone fail in practice: mail scanners open links before people do, mail arrives late, and people open mail on another device. People ask most for a code in the same email as the link. These decisions follow:

1. **Every email with a code carries a link and, when a device started the flow, a typed code.** The typed code works only on that device, which gives "finish on the device that started it". The link keeps working on any device, through the rules in [Flows](#flows): a link alone never confirms an address.
2. **Address confirmation lasts 24 hours by default, and at most 72; a reset lasts at most 10 minutes.** Confirming never starts a session or returns a proof, so its code doesn't authenticate and isn't an out-of-band authentication code under 6.5.5. A reset proves possession of the mailbox to set a credential, so it keeps the 10-minute ceiling.
3. **Links open a page that posts on a click.** See [HTTP routes](#http-routes).

### Why Argon2id, and not HMAC

ASVS 6.5.2 requires a salted hash from an approved password-hashing algorithm for a code below 112 bits. The two candidates were Argon2id with light parameters, and HMAC-SHA-256 with a per-code salt and a server key. The design uses Argon2id:

- **No new secret.** HMAC needs a server key that every deployment generates, stores apart from the database, and rotates. The service has no such key, and a key kept next to the database adds nothing against its theft.
- **It is a password-hashing algorithm**, which is what 6.5.2 names, and the module already depends on `golang.org/x/crypto/argon2`.
- **The cost fits.** With 7,168 KiB and 5 iterations, a search of all 2^40 codes for one stolen row costs about 10^12 Argon2id computations, far more than the code's lifetime allows. Issuing a code costs one computation within the `MaxHashes` bound, on every path, so the work stays equal.

### Typed reset codes

A reset email carries a typed code only when the browser that asked holds a known-device token for the account and its current password version (invariant 152). Otherwise an attacker could ask for a reset of someone else's address from their own browser, which binds the code to the attacker's browser, and then pose as support and ask the owner to read the code out. A trusted browser is one that signed in to the account with the current password, so a code bound to it helps only its owner. Every other reset email carries the link only.

A typed confirmation code keeps its place. Relaying one gains an attacker no more than a phished link does: confirming never starts a session, a sign-up code confirms an address for an account whose password the person at the starting browser chose, and an address-change or add code confirms only in the session that asked, so another account's session can't use it.

## ASVS 5.0.0

Each row says how the library meets the requirement ("Met"), why it's the application's job and what the library provides, or why it doesn't apply, and names the test. Tests are in the `password` package unless a prefix says otherwise.

### V7, V11, and V16

| ID | Level | Status | How, and the test |
|---|---|---|---|
| 7.4.3 | 2 | Met | `Change` and `Remove` take `EndOtherSessions`, which calls `Service.RevokeOthers`; a reset ends every session. `TestChangeCanEndOtherSessions`, `TestResetEndsEverySession`. The row's earlier deviation, no call for "all sessions except this one", is closed by `RevokeOthers` (`TestRevokeOthersKeepsTheCallerAndRefusesRecovery`) |
| 7.5.1 | 2 | Met with deviation | Password, address, and factor changes need a session that authenticated within 10 minutes, and the password cap keeps a password from standing in for a stronger factor. `TestFactorChangesNeedAFreshHumanSession`, `TestPasswordNeverStandsInForAStrongerFactor`, `TestAddressChangeConfirmsTheNewAndTellsTheOld`. Deviation, as before: a 10-minute window instead of an authentication for each change. Address changes are no longer the application's |
| 7.5.2 | 2 | Met | Unchanged. A password proof from `Verify` is the reauthentication for an account that isn't strong: `TestPasswordStepsUpAnAccountThatIsntStrong` |
| 11.4.2 | 2 | Met | Argon2id with parameters at or above the OWASP Password Storage Cheat Sheet's minimum, stored with the hash and upgraded at sign-in. `TestHashIsArgon2idPHC`, `TestWeakParamsAreRefused`, `TestSignInRehashesOldParams` |
| 11.4.4 | 2 | Not applicable | The library derives no key from a password. Passkey PRF outputs never reach the server (`passkey: TestPRFOutputsNeverReachTheServer`) |
| 16.1.1 | 2 | Application's responsibility | The application decides storage, access, and retention. The library documents the event kinds in [Events](#events) and writes only to the store, the observer, and the logger |
| 16.2.1 | 2 | Met | Every event has the kind, time, user, session, factor, action, reason, client, and actor. `TestEveryChangeIsAuditedAndNotified`, `storetest: EmailEventsAreRecorded` |
| 16.2.2 | 2 | Application's responsibility | Unchanged: clock synchronization is the deployment's. The two tables store times as the other tables do |
| 16.2.3 | 2 | Met | The package writes to the store, the observer, the logger, and the mailer, and nowhere else. `pwned` sends 5 characters of a hash to one configured URL (`pwned: TestOnlyTheHashPrefixLeaves`) |
| 16.2.4 | 2 | Application's responsibility | Unchanged: events are structured values, and logs use `slog` attributes |
| 16.2.5 | 2 | Met | No password, hash, code, or address reaches an event, a log line, or an error; events name an address by a hashed label. `TestSecretsNeverReachEventsLogsOrErrors`, `TestSecretRedactsItself` |
| 16.3.1 | 2 | Met | A password sign-in records `session_started` with the method `password`; every failure records `factor_rejected` with the action, reason, client, and user when known. `TestFailedPasswordAttemptsAreAudited`, `TestSessionsRecordHowTheyStarted` |
| 16.3.2 | 2 | Met | Refusals of the needs, of the password cap, and of the address gate record `access_denied`. `TestUnverifiedAddressCantUseAgents`, `TestPasswordCantStepUpAStrongAccount` |
| 16.3.3 | 2 | Met | The events in [Events](#events) are recorded, and so are throttled attempts and reset requests. `TestEveryChangeIsAuditedAndNotified`, `TestLimiterRunsBeforeAnyWork` |
| 16.3.4 | 2 | Met with deviation | The package logs a failed rehash, a mailer error, a breached-password check outage, a stored hash that doesn't parse, and a hook that returned an existing account. `TestMailerOutageDoesntChangeTheAnswer`, `TestBadStoredHashesAreServerErrors`. Deviation, as before: other server errors return wrapped, for the caller to log |
| 16.4.1 | 2 | Met | Structured attributes only; an address is never logged; actions are constants. `TestSecretsNeverReachEventsLogsOrErrors` |
| 16.4.2 | 2 | Application's responsibility | Unchanged: the audit hash chain covers the new events, because it covers every field of every event (`TestChainHashCoversEveryField`) |
| 16.4.3 | 2 | Application's responsibility | Unchanged: the observer receives the new events |
| 16.5.1 | 2 | Met | Before identification, every failure is `factor_rejected` or nil; every error has a problem, and unknown errors hide their message. `TestSignInFailuresLookTheSame`, `TestDescribeCoversEveryError` |
| 16.5.2 | 2 | Met | A limiter outage is a server error; a mailer outage changes no answer; a breached-password check outage follows `BreachOutage`. `TestLimiterOutageIsNotRejection`, `TestMailerOutageDoesntChangeTheAnswer`, `TestBreachOutageFollowsTheSetting` |
| 16.5.3 | 2 | Met | A store error in the password cap or the address gate refuses; a stored hash that doesn't parse is an error, never a match. `TestPasswordCapFailsClosed`, `TestBadStoredHashesAreServerErrors` |
| 16.5.4 | 3 | Application's responsibility | Unchanged: the application owns the process |

### V6

| ID | Level | Status | How, and the test |
|---|---|---|---|
| 6.1.1 | 1 | Met | [Throttling](#throttling) documents the limits for each client, target, and user, their defaults, and why nothing locks an account. `TestLimiterRunsBeforeAnyWork`, `TestFailuresNeverLockAnAccount`, `TestKnownDevicesKeepTheirOwnBudget` |
| 6.1.2 | 2 | Application's responsibility | The application lists its words in `Config.ContextWords` and `Config.Context`, and documents them. The library adds the address and its local part. `TestContextWordsDontCount` |
| 6.1.3 | 2 | Met | The pathway table gains "Email and password" (`SignIn`, then `BeginSignIn`; single-factor, multi-factor with TOTP) and "Password step-up" (`Verify`; refused for a strong account). Email codes aren't a pathway: `TestCodesNeverSignIn` |
| 6.2.1 | 1 | Met | `MinLength` is 15 by default and can't be lower than 8. `TestLengthBoundsCantBeWeakened` |
| 6.2.2 | 1 | Met | `Change`. `TestChangeNeedsAFreshSessionAndTheCurrentPassword` |
| 6.2.3 | 1 | Met | `Change` takes the current and the new password and verifies the current one. `TestChangeNeedsAFreshSessionAndTheCurrentPassword` |
| 6.2.4 | 1 | Met | 10,000 common passwords of 8 or more characters are embedded and checked at sign-up, change, reset, and add. `TestCommonPasswordsAreRefused`, `TestEmbeddedListMeetsThePolicy` |
| 6.2.5 | 1 | Met | No composition rule exists. `TestAnyCompositionIsAccepted` |
| 6.2.6 | 1 | Application's responsibility | The application owns the pages. The guide says to use `type="password"`; the browser client renders no fields |
| 6.2.7 | 1 | Application's responsibility | The application owns the pages. The library never sees how a password was entered, and the routes accept any client |
| 6.2.8 | 1 | Met with deviation | No truncation, trimming, or case mapping. `TestPasswordIsCheckedAsReceived`, `TestLongPasswordsAreRefusedNotCut`. Deviation: NFC normalization, which NIST SP 800-63B-4 recommends, so equivalent Unicode sequences match. It never changes an ASCII password |
| 6.2.9 | 2 | Met | `MaxLength` is 256 by default and can't be below 64. `TestLengthBoundsCantBeWeakened` |
| 6.2.10 | 2 | Met | No expiry and no forced rotation; the policy doesn't run at sign-in. Only `StartReset` with `Invalidate` ends a password, for a suspected compromise. `TestPasswordsNeverExpire` |
| 6.2.11 | 2 | Met | Context words don't count toward the minimum length. `TestContextWordsDontCount` |
| 6.2.12 | 2 | Met with deviation | `password/pwned` checks the Have I Been Pwned range API at sign-up, change, reset, and add. `TestBreachedPasswordsAreRefused`, `pwned: TestOnlyTheHashPrefixLeaves`. Deviation: the check is off until the application sets `Config.Breached`, because it makes network calls |
| 6.3.1 | 1 | Met with deviation | For passwords the limiter is required: `TestNewNeedsALimiter`, `TestLimiterRunsBeforeAnyWork`, `ratelimit: TestTargetLimitsApplyAcrossClients`. Deviation, as before: the other packages only warn without a limiter. No failure count disables a password, a recorded deviation from NIST's limit of 100 |
| 6.3.2 | 1 | Application's responsibility | Unchanged. A password sign-up goes through the application's hook: `TestSignUpNeedsTheHook` |
| 6.3.3 | 2 | Met with deviation | A password alone is `AssuranceSingle`; with TOTP it is multi-factor; a password never stands in for a passkey or TOTP that the account has. `TestPasswordAloneIsSingleFactor`, `TestPasswordWithTOTPIsMultiFactor`, `TestPasswordNeverStandsInForAStrongerFactor`, `TestPasswordSignInNeedsTOTP`. Deviation, as before: single-factor sessions exist, so the application requires `AssuranceMulti`; for Level 3, the library can't prove a hardware authenticator |
| 6.3.4 | 2 | Met | The password pathway goes through the same limiter, failure audit, and `BeginSignIn` as every other. `TestPasswordSignInNeedsTOTP`, `TestLimiterRunsBeforeAnyWork` |
| 6.3.5 | 3 | Application's responsibility | The library records every failed password attempt with its user and passes it to the observer; the application decides what is suspicious and sends the notice. `TestFailedPasswordAttemptsAreAudited` |
| 6.3.6 | 3 | Met | No email code returns a proof or starts a session, and `MethodExternal` still forbids email links. `TestCodesNeverSignIn`. A reset by email is recovery, not authentication: it starts no session and leaves every other factor required |
| 6.3.7 | 3 | Application's responsibility | The library calls the mailer after every password and address change and for an address change request, to the verified address, and the application sends the mail. `TestEveryChangeIsAuditedAndNotified`, `TestAddressChangeConfirmsTheNewAndTellsTheOld` |
| 6.3.8 | 3 | Met with deviation | The same answer and the same work for sign-in, forgot-password, and sign-up. `TestSignInFailuresLookTheSame`, `TestSignInDoesTheSameWorkForEveryAddress`, `TestForgotAnswersTheSameForEveryAddress`, `TestSignUpAnswersTheSameForEveryAddress`. Deviations: with `VerifyLater`, signing in after a sign-up shows whether it created the account, and that path runs the hook; an account with old hash parameters differs in timing. `VerifyFirst` closes the first: `TestVerifyFirstCreatesNothingBeforeConfirmation` |
| 6.4.1 | 1 | Met with deviation | The library issues no initial passwords. Email codes are random and single-use; reset codes live at most 10 minutes and confirmation codes `ConfirmTTL`, 24 hours by default and at most 72, because confirming starts no session: `emailcode: TestCodesLiveWithinTheirCeiling`, `TestCodeLifetimesFollowTheirKind`. Deviation, unchanged: agent claim codes live up to 30 days |
| 6.4.2 | 1 | Met | Unchanged: no hints or secret questions |
| 6.4.3 | 2 | Met | A reset starts no session and changes no other factor; sign-in still needs TOTP, and the password cap still holds. `TestResetNeverBypassesSecondFactors`, `TestResetNeedsAVerifiedAddress`. A reset email carries a typed code only when a browser the account already trusts asked for it, so an attacker can't ask for a reset from their own browser and talk the owner into reading out a code: `TestResetCodesAreTypedOnlyForTrustedDevices` |
| 6.4.4 | 2 | Application's responsibility | Unchanged. A person without their passkeys who signs in by password gets a session that can't change factors: `TestPasswordNeverStandsInForAStrongerFactor` |
| 6.4.5 | 3 | Not applicable | Unchanged: no factor expires, and passwords don't either |
| 6.4.6 | 3 | Met | `StartReset` sends the code to the user and never returns it or accepts a password. `TestAdminResetNeverRevealsOrSetsAPassword` |
| 6.5.1 | 2 | Met | Unchanged for TOTP and recovery codes. Email codes work once, and a link and its typed code spend each other: `emailcode: TestCodesWorkOnce`, `emailcode: TestTypedCodesWorkOnce`, `emailcode: TestPeekedCodesSpendOnce` |
| 6.5.2 | 2 | Met | Unchanged for other secrets. Link codes have about 256 bits and are stored as SHA-256: `emailcode: TestCodesAreStoredHashed`. Typed codes have 40 bits, so each is stored as Argon2id (7,168 KiB, 5 iterations) with its own 16-byte random salt: `emailcode: TestTypedCodesAreStoredWithASaltedHash`. See [Why Argon2id, and not HMAC](#why-argon2id-and-not-hmac) |
| 6.5.3 | 2 | Met | Unchanged. Email codes and salts come from `crypto/rand` |
| 6.5.4 | 2 | Met | Unchanged for other secrets. Link codes have about 256 bits, and typed codes 40 bits from `crypto/rand`, above the 20-bit minimum: `emailcode: TestTypedCodesParseLeniently` |
| 6.5.5 | 2 | Met with deviation | Reset codes, which prove possession to set a credential, live at most 10 minutes (`ResetTTL`, and `emailcode.MaxProofTTL` with `Spec.Proves`): `emailcode: TestCodesLiveWithinTheirCeiling`, `TestCodeLifetimesFollowTheirKind`. Codes that only confirm an address live `ConfirmTTL`, 24 hours by default and at most 72: confirming never starts a session or returns a proof, so they aren't out-of-band authentication codes (`TestConfirmingNeverStartsASession`, `TestCodesNeverSignIn`). Deviation, unchanged: a TOTP code works for up to 60 seconds |
| 6.5.6 | 3 | Met | Unchanged, and `Remove` deletes a password, `Reset` replaces one, and `StartReset` invalidates one. `TestRemoveKeepsTheLastSignInMethod` |
| 6.5.7 | 3 | Met | Unchanged |
| 6.5.8 | 3 | Met | Unchanged |
| 6.6.1 | 2 | Not applicable | Unchanged: no phone factor |
| 6.6.2 | 2 | Met | Email codes aren't an authentication factor, but the library holds them to this rule: each is bound to its purpose, user, address, and, for a reset, password version. `emailcode: TestCodesAreBoundToTheirKind`, `TestCodesAreBoundToUserAndAddress`, `TestAPasswordChangeVoidsResetCodes`. A typed code is also bound to the device that started its flow, and a typed reset code only to a browser that holds a known-device token for the account and its current password version: `TestTypedCodesFinishOnTheStartingDevice`, `TestResetCodesAreTypedOnlyForTrustedDevices`, `TestAddressChangeNeedsItsSessionAndTheCode` |
| 6.6.3 | 2 | Met | Redeeming a code passes the limiter for the client, and a typed code also for the device that types it; a typed code dies after 5 wrong guesses, even under concurrency, and a link code has about 256 bits. `TestLimiterRunsBeforeAnyWork`, `TestTypedCodesDieAfterFiveWrongGuesses`, `emailcode: TestTypedCodesDieAfterFiveWrongTries`, `ratelimit: TestDefaultRulesCoverPasswordActions` |
| 6.6.4 | 3 | Not applicable | Unchanged: no push factor |
| 6.7.1 | 3 | Application's responsibility | Unchanged |
| 6.7.2 | 3 | Met | Unchanged |
| 6.8.1 | 2 | Met | Unchanged. An identity still never attaches by email address, and a federated sign-up can't attach to an account with an address: `storetest: FirstIdentityIsFirst` |
| 6.8.2 | 2 | Met | Unchanged |
| 6.8.3 | 2 | Not applicable | Unchanged: no SAML |
| 6.8.4 | 2 | Met | Unchanged |
