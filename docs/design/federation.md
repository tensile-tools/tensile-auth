# Design: social login with safe account linking

This is the design for signing humans in through external identity providers, such as Google, GitHub, and any other OpenID Connect issuer, without letting a provider account take over an account in the application.

## Principles

- **An identity is an issuer and a subject.** The library keys every external identity on the provider's issuer and its stable subject identifier, never on an email address. A provider's email address proves only that someone controls an account at that provider with that address.
- **Never link automatically.** An identity that no account holds never attaches to an existing account because an email address, a name, or anything else matches. Linking happens only when a signed-in human asks for it from a fresh session.
- **The library never creates accounts.** A sign-in with an unknown identity goes to the application's sign-up hook, and the application decides whether to create an account, for example only for an invited address.
- **A federated sign-in is one opaque factor.** The library can't see how the provider checked the person, so the session it starts is single-factor and never fresh.
- **Every failure looks the same.** A sign-in that fails for any reason, including an email address that belongs to another account, returns `auth.ErrFactorRejected`. `auth.ReasonOf` gives the reason to logs only.
- **Reuse good libraries.** OpenID Connect uses `zitadel/oidc` v3's relying party (`pkg/client/rp`), which this module already depends on for the OAuth provider. GitHub isn't an OpenID Connect provider, so it uses `golang.org/x/oauth2` and GitHub's REST API. `markbates/goth`, which the plan named earlier, isn't used: it keeps OAuth state in its own cookie session store instead of the library's single-use ceremonies, and it brings provider packages that this design doesn't need.

## Scope

In this change:

- the `federation` package, with `NewOIDC` for Google and any OpenID Connect issuer, and `NewGitHub` for GitHub and GitHub Enterprise Server
- `auth.MethodFederated`, and the rules that keep it from making a session fresh
- `auth.IdentityStore` in every store, with `storetest.RunIdentities`
- invariants 90 to 96

Deferred:

- **Provider tokens.** The library discards the provider's access and refresh tokens after the sign-in. An application that wants to call the provider's API needs its own OAuth flow.
- **Other non-OIDC providers**, such as older OAuth 2 APIs. Each needs code like the GitHub provider's.
- **An example in `examples/passkeyapp`.** A working example needs a registered OAuth client at a real provider, so it isn't trivial; the integration section shows the routes instead.
- **Counting identities in `passkey.Passkeys.Remove`.** Removing a user's last passkey still requires recovery codes, even when the user has a linked identity.

## Root package changes

- `auth.MethodFederated` (`"federated"`) is the method of every proof from the `federation` package.
- `Principal.Fresh` is false for a session whose only method is `MethodFederated`. Because every freshness check in the library goes through `Fresh`, a federated session can't add a passkey with `BeginRegistration`, create a personal access token, approve an OAuth grant, change signup overrides, make admin changes, or link and unlink identities.
- `Principal.MultiFactor` is false for `MethodFederated` alone, so a federated session can't claim an agent. TOTP together with a federated sign-in counts as multi-factor, as TOTP does with any other method.
- `Service.StepUp` rejects a federated proof with `ErrInvalidInput`. Otherwise a federated sign-in could refresh a passkey session's freshness.
- When a session starts with a federated proof and another proof, `AuthenticatedAt` comes from the other proof, so the federated proof can't extend how long the session stays fresh.
- A session that the application starts without proofs keeps its earlier behaviour: it is fresh by `AuthenticatedAt` alone.

A user who signed up through a provider and has no other factor reaches a fresh session this way:

1. Sign in through the provider.
2. Register a first passkey with `passkey.Passkeys.BeginFirstRegistration`, which needs no fresh session, only that the user has no passkey yet.
3. Step the session up with the passkey proof, or sign in with the passkey.

`BeginFirstRegistration` refuses a user who has a passkey, recovery codes, or a TOTP factor, and the store checks again atomically when the registration finishes. Otherwise anyone who controls the linked provider account of a user who removed their last passkey and kept TOTP could register a passkey, step up with it, and get a fresh, multi-factor session without the TOTP code. For such a user, ask for a step-up with an existing factor and add the passkey with `BeginRegistration`.

## Store: `auth.IdentityStore`

```go
type IdentityStore interface {
	InsertIdentity(ctx context.Context, r IdentityRecord, first bool, ev Event) error
	IdentityByKey(ctx context.Context, issuer, subject string) (IdentityRecord, error)
	ListIdentities(ctx context.Context, u UserID) ([]IdentityRecord, error)
	TouchIdentity(ctx context.Context, issuer, subject string, at time.Time) error
	DeleteIdentity(ctx context.Context, u UserID, issuer, subject string, ev Event) error
}

type IdentityRecord struct {
	Issuer, Subject string
	User            UserID
	CreatedAt       time.Time
	LastUsedAt      time.Time
}
```

- The table `auth_identities` has the primary key `(issuer, subject)`, so an identity belongs to at most one user, even under concurrency. A duplicate fails with `ErrFactorExists`.
- `InsertIdentity` with `first` set succeeds only while the user has no identity, passkey credential, recovery code, or TOTP factor, checked atomically with the insert. An account keeps its recovery codes and TOTP factor after it removes its last passkey, so they mark an existing account too. In Postgres, it takes the same per-user advisory lock as a first passkey. The sign-up path always sets it.
- `InsertIdentity` and `DeleteIdentity` append their event in the same transaction. `TouchIdentity` isn't audited, because the session that the sign-in starts is.
- The table stores no email address, name, or provider token.
- `FactorStore.DeleteUserFactors` also deletes the user's identities, for account erasure.
- `memstore`, `sqlitestore` (migration `0015_identities.sql`), and `pgstore` (migration `0016_identities.sql`) implement it, and `cachestore` passes it through. Identities change no session, so no method clears the cache.

## The `federation` package

```go
func NewOIDC(ctx context.Context, cfg OIDCConfig) (Provider, error)
func NewGitHub(cfg GitHubConfig) (Provider, error)
func New(svc *auth.Service, store Store, cfg Config) (*Federation, error)

type Config struct {
	Providers   []Provider
	SignUp      SignUpFunc      // nil: unknown identities always fail
	OtherSignIn OtherSignInFunc // nil: the application manages no sign-in method
	CeremonyTTL time.Duration   // default 10 minutes, at most 30
}

func (f *Federation) BeginSignIn(ctx context.Context, provider, binding string) (string, error)
func (f *Federation) FinishSignIn(ctx context.Context, binding string, callback url.Values) (SignIn, error)
func (f *Federation) BeginLink(ctx context.Context, who auth.Principal, provider string) (string, error)
func (f *Federation) FinishLink(ctx context.Context, who auth.Principal, callback url.Values) (Identity, error)
func (f *Federation) Unlink(ctx context.Context, who auth.Principal, issuer, subject string) error
func (f *Federation) List(ctx context.Context, u auth.UserID) ([]Identity, error)
```

### Ceremonies

Each begin step stores an `auth.Ceremony` in the `FactorStore`, the same store that passkey ceremonies use:

| Field | Sign-in | Link |
|---|---|---|
| `ID` | SHA-256 of `state` | SHA-256 of `state` |
| `Kind` | `federation.sign_in` | `federation.link` |
| `User` | empty | the signed-in user |
| `Binding` | the application's browser binding | the session ID |
| `Data` | provider name, nonce, PKCE verifier | provider name, nonce, PKCE verifier |

`state` and the nonce are 256-bit random values, and the PKCE verifier comes from `oauth2.GenerateVerifier`. The callback consumes the ceremony with `ConsumeCeremony` before anything else, so a state works at most once, even when the rest of the callback fails or the provider sent an error. The finish step then checks the kind, the binding in constant time, and, for a link, the user.

The browser binding defends against login cross-site request forgery: without it, an attacker could start a sign-in, stop at the callback, and send the callback URL to a victim, who would end up signed in to the attacker's account.

### Token validation

For OpenID Connect, `rp.CodeExchange` redeems the code with the PKCE verifier and verifies the ID token: the signature, with a key from the issuer's key set and an algorithm that discovery lists; the issuer; the audience and authorized party; expiry and issue time; and the nonce, which the library passes through the context to the verifier. For GitHub, the token endpoint checks the verifier, and the library reads `GET /user` for the numeric account ID, which is the subject, and `GET /user/emails` for the primary verified address.

A callback with an `iss` parameter that differs from the provider's issuer fails, which defends against mix-up attacks (RFC 9207). Subjects must be 1 to 255 bytes of valid UTF-8.

### Sign-in and sign-up

1. `FinishSignIn` passes the limiter, consumes the ceremony, and exchanges the code.
2. A known identity records its use and returns a proof for its user.
3. An unknown identity goes to `Config.SignUp`. Without a hook, the sign-in fails with `ReasonFactorUnknown`. A hook that returns an empty user refuses, and the sign-in fails with `ReasonSignUpDeclined`.
4. A hook that returns a user makes the library link the identity with `first` set, and record `identity_linked`. If the user already has an identity, a passkey, recovery codes, or a TOTP factor, the link fails with `ReasonSignUpDeclined`, and the library logs a warning, because the hook returned an existing account.
5. The application passes `SignIn.Proof` to `Service.StartSession`.

Every failure returns `auth.ErrFactorRejected` and reports to the limiter, which records `factor_rejected` with the reason. A hook error that isn't a refusal, such as a database outage, returns as a server error.

### Linking and unlinking

- `BeginLink` and `FinishLink` need a human session (`SessionHuman`) that is fresh within `federation.FreshFor` (10 minutes). `FinishLink` checks freshness again. The link records `identity_linked` with the session.
- `FinishLink` returns `auth.ErrFactorExists` when the identity is linked to any account. That tells the person who just proved control of the identity only what signing in with it would tell them.
- `Unlink` needs the same fresh session. It refuses with `ErrLastSignInMethod` to remove the last identity of a user without a passkey or recovery codes, unless `Config.OtherSignIn` reports another sign-in method that the application manages. It records `identity_unlinked` with the session, and revokes the user's live human sessions that signed in through an external identity, except the session that unlinked. It revokes them before deleting the identity, so a failed delete leaves them ended and a retry finds the identity again, and once more after the delete, to catch a session started in between. Sessions don't record which identity started them, so unlinking one identity ends the sessions of every identity the user has linked.
- The audit log names an identity as `federated:<provider>:<32 hex digits>`, the first 16 bytes of an HMAC-SHA256 of the issuer and subject under the service's audit key (`auth.WithAuditKey`, through `Service.Pseudonym` with the purpose `federated-factor`). Some subjects are public, such as a GitHub user ID, so an unkeyed hash would let anyone with a copy of the log hash every candidate and name each sign-in. A service without an audit key labels every identity `federated:<provider>`, which names no identity. The label is for the audit log only: identities are looked up by issuer and subject, so a change of key gives each identity a new label but leaves it linked.

## Integration

An application mounts three routes per provider and two for linking. The following example assumes the application's own `setCookie`, `cookie`, `principal`, and `startSession` helpers.

```go
// GET /signin/{provider}: start a sign-in.
binding := randomValue()
setCookie(w, "fed_binding", binding, 10*time.Minute) // __Host-, Secure, HttpOnly, SameSite=Lax
u, err := fed.BeginSignIn(ctx, r.PathValue("provider"), binding)
http.Redirect(w, r, u, http.StatusFound)

// GET /callback/{provider}: finish it.
res, err := fed.FinishSignIn(ctx, cookie(r, "fed_binding"), r.URL.Query())
if errors.Is(err, auth.ErrFactorRejected) {
	// Show one generic "couldn't sign you in" page.
}
tok, _, err := svc.StartSession(ctx, res.Proof.User, auth.StartOptions{Proofs: []auth.Proof{res.Proof}})

// POST /settings/identities/{provider}: link, from a fresh session.
u, err := fed.BeginLink(ctx, principal(r), r.PathValue("provider"))
// Redirect, then on the link callback:
id, err := fed.FinishLink(ctx, principal(r), r.URL.Query())
```

The redirect URL registered at the provider must be the callback route. Use one callback route for sign-in and another for linking, or tell them apart with a cookie, because the finish step needs to know which one to call.

An invite-gated sign-up hook looks like this:

```go
SignUp: func(ctx context.Context, ext federation.External) (auth.UserID, error) {
	if !ext.EmailVerified {
		return "", nil
	}
	invite, err := invites.Take(ctx, ext.Email) // single use
	if errors.Is(err, errNoInvite) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return accounts.Create(ctx, invite) // a new account, never an existing one
},
```

## Threats

| Threat | Defense |
|---|---|
| An attacker registers a provider account with the victim's email address and signs in, expecting the library to link it to the victim's account | Identities are keyed by issuer and subject; an unknown identity goes only to the sign-up hook; a hook that returns an account with an identity, a passkey, recovery codes, or a TOTP factor is refused; the failure looks like any other (invariants 90 and 95) |
| A provider reports an unverified email address | The library never uses email addresses; `External.EmailVerified` lets the hook ignore them |
| Login cross-site request forgery | The sign-in ceremony is bound to the browser that began it (invariant 91) |
| A stolen or replayed callback, authorization code, or ID token | The state works once; PKCE binds the code to the ceremony's verifier; the nonce binds the ID token to the ceremony (invariant 91) |
| An ID token for another client, from another issuer, expired, or signed with another key | zitadel/oidc's verifier rejects it (invariant 91) |
| A mix-up attack with two providers | The ceremony names its provider, and an `iss` callback parameter must match it (invariant 91) |
| A compromised provider account takes over an account and escalates | A federated session is never fresh and never multi-factor alone, so it can't link identities, add factors with a fresh session, create tokens, or claim agents (invariant 92); the application offers a first passkey only to a user with no other factor |
| An attacker with a victim's stale session, or a session from another browser, links their own provider account to it | Linking needs a fresh session and is bound to that session (invariant 93) |
| One provider account linked to two application accounts | The `(issuer, subject)` primary key (invariant 94) |
| A user removes their only way to sign in | `ErrLastSignInMethod` unless another method exists (invariant 96) |

## Limits

- **The sign-up hook is trusted.** The library refuses an account that has an identity, a passkey, recovery codes, or a TOTP factor, but it can't see sign-in methods that the application manages, such as passwords. A hook that returns such an account by email address links the identity to it. The documentation of `SignUpFunc` says so.
- **Provider compromise.** Anyone who controls a linked provider account can sign in to the application account. That is the purpose of linking. The single-factor rule limits what such a session can do without another factor.
- **A sign-in that finishes during an unlink can outlive it.** `FinishSignIn` checks the identity, but the application starts the session afterwards. A session started from a proof issued just before the unlink isn't revoked. Keep the time between `FinishSignIn` and `StartSession` short.
- **The unlink check isn't atomic.** Two concurrent unlinks of a user's last two identities can both pass the check. It guards against mistakes, not against the account holder, as `passkey.Passkeys.Remove` does.
- **Provider outages look like failed sign-ins.** A failed code exchange returns `ReasonProviderError` and counts against the limiter, because the library can't always tell an outage from a forged callback. The logger records the underlying error.
- **Subjects are per issuer.** Moving from one issuer URL to another, such as from GitHub to a GitHub Enterprise Server, creates new identities.
- **Clock skew.** ID token expiry is checked against the system clock, with zitadel/oidc's 1-second leeway for the issue time, not against the service's clock.

## Invariants

| # | Invariant | Test |
|---|---|---|
| 90 | External identities are keyed by issuer and subject, never by email address: an identity that no account holds never attaches to an existing account, and an email collision fails like any other sign-in failure | `federation: TestEmailCollisionNeverLinks`, `storetest: IdentityRoundTrip` |
| 91 | A sign-in callback works once, only in the browser that began it, before it expires, and only with that ceremony's PKCE verifier and nonce; ID tokens with the wrong audience, issuer, expiry, or key, and callbacks from another issuer, are rejected | `federation: TestStateIsSingleUseAndBound`, `federation: TestNonceAndPKCEAreEnforced`, `federation: TestIDTokenValidation`, `federation: TestIssuerMixUpIsRejected`, `federation: TestGitHubSignIn` |
| 92 | A federated sign-in is single-factor and never fresh: it can't step a session up, extend another factor's freshness, create a PAT, or claim an agent | `TestFederatedSessionsAreNeverFresh`, `TestClaimNeedsAFreshMultiFactorHuman` |
| 93 | Linking an identity needs a fresh human session, finishes only in the session that began it, and is audited in the same transaction | `federation: TestLinkNeedsAFreshHumanSession`, `federation: TestLinkIsBoundToItsSession`, `federation: TestLinkIsAudited`, `storetest: IdentityEventsAreRecorded` |
| 94 | An identity belongs to at most one account, even under concurrency | `federation: TestIdentityCantLinkToTwoAccounts`, `storetest: IdentityIsUnique`, `storetest: ConcurrentLinkHasOneWinner` |
| 95 | The library never creates accounts: an unknown identity signs up only through the application's hook, and only onto an account without an identity, a passkey, recovery codes, or a TOTP factor, checked atomically | `federation: TestSignUpNeedsTheHook`, `federation: TestSignUpHookCantAttachToAnExistingAccount`, `storetest: FirstIdentityIsFirst`, `storetest: ConcurrentFirstIdentity` |
| 96 | Unlinking needs a fresh human session, is audited, and refuses to remove the last sign-in method unless the application reports another | `federation: TestUnlinkRules`, `storetest: DeleteIdentity` |
