# Design: versioned presets

A preset is one line of configuration that gives a developer a safe, complete setup:

```go
p := preset.MustGet(preset.Standard) // "standard@1"
svc, err := auth.New(store, p.ServiceOptions(auth.WithLimiter(limiter), auth.WithAuditKey(auditKey))...)
pw, err := password.New(svc, store, p.PasswordConfig(password.Config{Mailer: mailer, NewUser: newUser}))
authroutes.Mount(mux, authroutes.Config{Passkeys: pk, Passwords: pw, Recovery: codes, Preset: &p})
```

This design freezes and versions presets, prints what each one expands to, and says honestly which OWASP ASVS 5.0 level each one reaches.

## Principles

- **A preset is frozen once released.** `standard@1` expands to the same explicit configuration forever. A later change ships as `standard@2`, and `standard@1` stays. A golden test fails if any `@1` expansion changes.
- **A preset is data, not magic.** Every setting it implies is a field of `preset.Preset` that an application can read, print, and pass on. `Describe()` prints the expansion in plain words, and `cmd/tensile-auth-preset` prints it from a shell.
- **Honest levels.** Each preset carries the ASVS level it meets, the Level 2 requirements it misses, and the library's recorded deviations that apply to it, as data.
- **Few presets, no knobs.** Four presets, named by what they protect. A preset has no per-preset overrides: an application that needs another setting builds its own configuration from the expansion.
- **The library renders nothing.** Nudges are answers to "should the application offer a passkey now?"; the application draws the prompt.
- **Enforced, not documented.** The strict recovery gate is a check in `auth.Service.Require`, not advice.

## The presets

| Setting | `consumer@1` | `standard@1` (default) | `strict@1` | `passkey-only@1` |
|---|---|---|---|---|
| Passwords | Yes | Yes | Yes | No |
| Verification | `VerifyLater` | `VerifyFirst` | `VerifyFirst` | Not applicable |
| Minimum length | 8 | 15 | 15 | Not applicable |
| Breached-password check | Strongly recommended | Recommended | Required: `PasswordConfig` refuses a configuration without `Breached` | Not applicable |
| Second factor | Optional | Offered | Required before a full session | The passkey |
| Recovery gate | No | No | A second factor and a confirmed recovery path before a full session | Confirmed recovery codes before a full session |
| Nudge | A passkey, after sign-in, at most once every 7 days | A passkey, right after the first sign-in, then at most once every 3 days, always with "Skip for now" | Recovery codes, then a second factor, until done; not skippable | Recovery codes until confirmed, not skippable; then a second passkey at most once every 7 days |
| Human sessions | 30 days idle, 30 days at most | 14 days idle, 14 days at most | 1 hour idle, 24 hours at most | 14 days idle, 14 days at most |
| Agent sessions | 15 minutes idle, 8 hours at most | The same | The same | The same |
| `ConfirmTTL` | 24 hours | 24 hours | 24 hours | Not applicable |
| `ResetTTL` | 10 minutes | 10 minutes | 10 minutes | Not applicable |
| A full session needs | `AssuranceSingle` | `AssuranceSingle` | `AssuranceMulti` | `AssuranceMulti` |
| ASVS | Level 1 | Level 1; Level 2 except 6.3.3 | Level 2 | Level 2 |

Agent sessions, delegation depth (4), rotation grace (10 seconds), personal access tokens (30 days by default, 366 at most, 90 idle), and OAuth grants (366 days at most, 90 idle) are the library defaults in every preset, written out explicitly.

Choices where a looser option was possible, and the safer option taken:

- **`strict@1` idles out after 1 hour.** Its sessions last at most 24 hours. ASVS 7.3.1 asks for an inactivity timeout that the application documents; NIST SP 800-63B-4 sets AAL2 reauthentication at 24 hours and 1 hour of inactivity, so `strict@1` uses both.
- **`strict@1` and `consumer@1` require the breached-password check.** ASVS 6.2.12 is a Level 2 requirement, and the check lives in `password/pwned` because it makes network calls. A preset can't import it without making every application call the network, so `PasswordConfig` refuses a `strict@1` or `consumer@1` configuration whose `Breached` is nil. `consumer@1` requires it because its 8-character minimum allows the short passwords that breach lists hold most. `standard@1`, with a 15-character minimum, records 6.2.12 as a requirement it misses until the application sets `Breached`. The `pwned` checker sends only the first 5 characters of the password's SHA-1 to the Have I Been Pwned range API, never the password.
- **`standard@1` nudges at most once every 3 days after the first offer.** The first offer comes right after the first successful sign-in, no offer has a permanent opt-out, and the cap keeps the prompt from repeating on every sign-in.

### Turning on the breached-password check

```go
checker, err := pwned.New(pwned.Options{})
cfg := p.PasswordConfig(password.Config{Mailer: mailer, NewUser: newUser, Breached: checker})
```

`pwned` sends 5 hexadecimal characters of a SHA-1 to the Have I Been Pwned range API, with padding.

## API

```go
package preset

type Name string

const (
	Consumer    Name = "consumer@1"
	Standard    Name = "standard@1"
	Strict      Name = "strict@1"
	PasskeyOnly Name = "passkey-only@1"
	Default          = Standard
)

func Names() []Name
func Get(name Name) (Preset, error) // ErrUnknown for anything else
func MustGet(name Name) Preset

type Preset struct {
	Name         Name
	Passwords    bool
	Verification password.Verification
	MinLength    int
	Breached     Breached // BreachedRecommended, BreachedStronglyRecommended, or BreachedRequired
	SecondFactor SecondFactor
	Recovery     Recovery // the recovery gate, if any
	Nudge        Nudge
	Policy       auth.Policy
	ConfirmTTL   time.Duration
	ResetTTL     time.Duration
	FullSession  auth.Assurance // what the application's routes need
	ASVS         ASVS
}

func (p Preset) ServiceOptions(more ...auth.Option) []auth.Option
func (p Preset) PasswordConfig(base password.Config) (password.Config, error)
func (p Preset) Need(action string) auth.Need
func (p Preset) Describe() string
func (p Preset) ShouldOffer(s auth.Setup, lastOffered, now time.Time) Offer
```

- `ServiceOptions` returns `auth.WithPolicy(p.Policy)`, the recovery gate when the preset has one, and `more`.
- `PasswordConfig` copies `base` and sets `Verification`, `MinLength`, `ConfirmTTL`, and `ResetTTL`. It returns `password.ErrConfig` for `passkey-only@1`, and for `strict@1` without `Breached`.
- `Need(action)` returns a need for the application's own routes: `FullSession` assurance, a human session.
- `Get` returns a copy, so changing it changes no other caller's preset.

### ASVS as data

```go
type ASVS struct {
	Level      int           // the level met in full, with the deviations below
	Misses     []Requirement // Level 2 requirements not met; empty at Level 2
	Deviations []Requirement // requirements met with a recorded deviation
}
type Requirement struct {
	ID    string // for example "6.3.3"
	Level int
	Note  string
}
```

| Preset | Misses at Level 2 |
|---|---|
| `consumer@1` | 6.3.3 (multi-factor isn't required) |
| `standard@1` | 6.3.3, 6.2.12 (until `Breached` is set) |
| `strict@1` | None |
| `passkey-only@1` | None |

Deviations are the library's recorded deviations in `docs/security/asvs-5.0.md` that apply to the preset: for every preset 6.4.1 (agent claim codes), 6.5.5 (TOTP accepts the previous step), 7.2.4 (rotation grace), 7.5.1 (a 10-minute window instead of an authentication for each change), 11.4.1 (TOTP uses HMAC-SHA-1), and 11.5.1 (recovery codes have 120 bits); with passwords also 6.2.8 (NFC) and 6.3.1 (no lockout); for every preset but `strict@1` 7.3.1 and 7.3.2 (sessions longer than NIST AAL2); and for `consumer@1` 6.3.8 (with `VerifyLater`, signing in after a sign-up shows whether it created the account). None of them fails a requirement.

`consumer@1` and `standard@1` miss the same Level 2 requirements. They differ in what Level 3 and NIST ask beyond them: `consumer@1` accepts 8-character passwords, lets an unconfirmed sign-up sign in, and keeps sessions for 30 days.

## Nudges

```go
type OfferKind string // "", "passkey", "second_passkey", "second_factor", or "recovery_codes"

type Offer struct {
	Kind     OfferKind
	Required bool // the person can't skip it: a full session waits for it
}

func (p Preset) ShouldOffer(s auth.Setup, lastOffered, now time.Time) Offer
```

`auth.Service.Setup(ctx, u)` reads what the account has: passkeys, a confirmed TOTP factor that isn't locked, unused recovery codes, and whether they were confirmed. The application keeps `lastOffered`, when it last showed a skippable offer, for example in its users table, and passes the zero time when it never did. `ShouldOffer` returns:

- a required offer whenever the recovery gate isn't met, with no cap: recovery codes first, then a second factor;
- otherwise the preset's skippable offer, when the account lacks it and `now` is at least `Nudge.Every` after `lastOffered`;
- otherwise no offer.

A required offer never asks for "don't ask again", and no skippable offer has one either.

## The recovery gate

Forced multi-factor authentication without a recovery path locks people out. So under `strict@1` and `passkey-only@1`, the library refuses a full session until the account has both:

- **a second factor:** a passkey, or a confirmed TOTP factor that isn't locked;
- **a confirmed recovery path:** unused recovery codes that the person typed back with `recovery.Codes.Confirm` after they were generated, or, under `strict@1` only, two such factors.

The root package enforces it:

```go
type RecoveryGate struct{ RequireCodes bool }
func WithRecoveryGate(g RecoveryGate) Option

type Setup struct {
	Passkeys          int
	TOTP              bool
	RecoveryCodes     int
	RecoveryConfirmed bool
}
func (s Setup) SecondFactor() bool
func (s Setup) RecoveryPath(requireCodes bool) bool
func (s *Service) Setup(ctx context.Context, u UserID) (Setup, error)

const CodeSetupIncomplete ProblemCode = "setup_incomplete"
const ReasonSetupIncomplete Reason = "setup_incomplete"
const EventRecoveryCodesConfirmed EventKind = "recovery_codes_confirmed"
```

- `Service.Require` and `Service.Meets`, with a gate, check every need at `AssuranceMulti` for a human principal that meets it otherwise. When the setup is incomplete, `Require` returns a `*Refusal` with `CodeSetupIncomplete` and records `access_denied` with `ReasonSetupIncomplete`. A store error refuses. So a session that a passkey made multi-factor can enroll factors and generate recovery codes, which need less, but can't claim an agent, change signup overrides, reach an admin route, or reach an application route that needs `FullSession`.
- `recovery.Codes.Confirm(ctx, who, code)` checks that `code` is an unused code of `who`'s account without spending it, and records `recovery_codes_confirmed`. Generating a new set records `recovery_codes_generated`, which voids the confirmation: `Setup` reads the newer of the two events.
- The refusal's problem has status 403, the title "Finish setting up your account", and the fix "Save your recovery codes and type one back, and add a passkey or an authenticator app, then try again."

The gate reads the store only for a need at `AssuranceMulti` from a principal that meets it, so other requests cost nothing.

## Wiring

- `authroutes.Config.Preset`, when set, makes `Mount` check that the configuration matches: `passkey-only@1` needs `PasskeyOnly`, the others need `Passwords`, and a preset with a recovery gate needs `Recovery`. It adds `POST /recovery/confirm`, and `GET /setup`, which returns `Service.Setup` and the preset's `ShouldOffer` for a `lastOffered` the client passes as a query parameter.
- `README.md`'s quickstart uses `standard@1`.
- `cmd/tensile-auth-preset` prints `Describe()` for a name, or every name with `-all`, and the expansion as JSON with `-json`.

## Invariants

| # | Invariant | Test |
|---|---|---|
| 153 | A released preset's expansion never changes: every `@1` preset matches its golden file, field by field, and `Get` returns a copy | `preset: TestReleasedPresetsNeverChange`, `preset: TestGetReturnsACopy` |
| 154 | Each preset states its ASVS level, the Level 2 requirements it misses, and its deviations as data, each deviation recorded in `docs/security/asvs-5.0.md`; a single-factor full session always lists 6.3.3, a breached-password check that isn't required always lists 6.2.12, and a preset that claims Level 2 has the recovery gate, multi-factor full sessions, and 15 characters; `strict@1` refuses a configuration without the breached-password check; every expansion is accepted by `auth.New` and `password.New` | `preset: TestPresetsStateTheirLevelHonestly`, `preset: TestStrictNeedsTheBreachCheck` |
| 155 | Under a recovery gate, no need at `AssuranceMulti` passes until the account has a second factor and a confirmed recovery path; generating new codes voids the confirmation; a store error refuses; each refusal is recorded | `TestRecoveryGateHoldsFullSessions`, `TestNewRecoveryCodesNeedConfirming`, `TestRecoveryGateFailsClosed`, `recovery: TestConfirmChecksWithoutSpending`, `preset: TestStrictHoldsFullSessionsUntilRecovery` |
| 156 | A nudge is required while the recovery gate is unmet, and otherwise offered at most once per the preset's interval; no offer has a permanent opt-out | `preset: TestNudgesFollowThePreset` |
