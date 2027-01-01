# Design: OAuth 2, OIDC, and personal access tokens

This is the design for personal access tokens, an OAuth 2 and OpenID Connect provider, the device flow, and token exchange.

## Principles

- **Every credential is a session.** Personal access tokens, OAuth access tokens, and OAuth refresh tokens are rows in the existing sessions table, with new session kinds. They get cascade revocation, `RevokeUser`, the audit log in the same transaction, the cache, `LISTEN/NOTIFY` fan-out, reuse detection, and `storetest` coverage without new machinery.
- **New kinds fail closed.** Every existing check that compares a kind with `SessionHuman` keeps excluding the new kinds: they can't rotate, step up, or be fresh.
- **Grants only narrow.** A token issued to a client holds at most the scopes of the human session that approved it and of the client. Token exchange is `Service.Delegate`, so it narrows scopes, expiry, and depth by construction.
- **The library owns no screens.** The provider exposes the pending authorization and device requests; the application renders sign-in, consent, and the device page, and calls the provider to approve or deny.
- **gh compatibility is the default.** The default endpoint paths are GitHub's, and `oauth.GitHubCLI()` describes the `gh` client.

## Scope

In scope:

- personal access tokens (`tsp_`)
- OAuth access tokens (`tso_`) and rotating refresh tokens (`tsr_`)
- the authorization code flow with PKCE, and OpenID Connect ID tokens, userinfo, and discovery
- the device authorization grant (RFC 8628), compatible with `gh auth login`
- token exchange (RFC 8693) onto `Delegate`
- revocation (RFC 7009) and introspection (RFC 7662)
- `X-OAuth-Scopes` in `authhttp`
- an example server (`examples/ghserver`) that `gh` can sign in to

Deferred:

- **Dynamic client registration and stored clients.** Clients are configuration. A `Clients` interface lets an application look them up elsewhere later.
- **Consent records.** The provider doesn't remember consent; first-party clients can skip the consent screen.
- **JWT access tokens and DPoP.** Access tokens stay opaque; proof of possession comes with per-agent keys (see [the DPoP design](dpop.md)).
- **RP-initiated logout, the `claims` request parameter, and request objects.**

## Tokens and session kinds

| Token | Prefix | Session kind | Can authenticate requests | Rotates |
|---|---|---|---|---|
| Human session | `tss_` | `SessionHuman` | yes | yes, `Rotate` and `StepUp` |
| Agent session | `tsa_` | `SessionAgent` | yes | no |
| Personal access token | `tsp_` | `SessionPAT` | yes | no |
| OAuth access token | `tso_` | `SessionOAuth` | yes | no |
| OAuth refresh token | `tsr_` | `SessionRefresh` | no | yes, on every refresh, with reuse detection |
| Authorization code | `tsc_` | none (a ceremony) | no | single-use |
| Device code | `tsd_` | none (a device record) | no | single-use |

All use the existing format: brand, kind letter, underscore, 43 random base62 characters, and a 6-character CRC32 checksum. Only SHA-256 hashes are stored. `Parse` accepts the new kind letters; a token whose kind letter doesn't match its session's kind fails with `ReasonKindMismatch`.

`Principal` gains `Kind` and `Client` (the OAuth client ID). `Principal.Fresh` is false for every kind other than `SessionHuman`, so no token issued to an app or a script passes a step-up check. A `Principal` built by hand with a zero `Kind` keeps its earlier behaviour. `authhttp.Middleware` accepts only human session tokens from cookies.

### Lifetimes

`Policy` gains the following fields. A zero value means the default, so existing policies stay valid.

| Field | Default | Applies to |
|---|---|---|
| `PATDefault` | 30 days | a PAT created with a zero TTL |
| `PATMax` | 366 days | the longest a PAT may live |
| `PATIdle` | 90 days | a PAT that is never used |
| `OAuthMax` | 366 days | an OAuth grant: the refresh token, or the access token when the client gets no refresh token |
| `OAuthIdle` | 90 days | an OAuth grant that is never used or refreshed |

Access tokens under a refresh token default to 1 hour and idle out with their lifetime. A client that can't refresh, such as `gh`, gets one long-lived access token instead, bounded by `OAuthMax` and `OAuthIdle`, which mirrors GitHub's own policy of revoking OAuth tokens unused for a year with a shorter idle limit.

## Root package API

```go
// Personal access tokens.
type PATSpec struct {
	Name   string        // shown on the "tokens" page, 1 to 100 bytes
	Scopes []string      // a subset of the owner's scopes
	TTL    time.Duration // zero means Policy.PATDefault; at most Policy.PATMax
}
func (s *Service) CreatePAT(ctx context.Context, owner Principal, spec PATSpec) (Token, SessionInfo, error)

// OAuth grants. The oauth package calls these; applications rarely do.
type GrantSpec struct {
	Client    string        // the OAuth client ID
	Scopes    []string      // a subset of the owner's scopes
	AccessTTL time.Duration // zero means 1 hour with Refresh, else Policy.OAuthMax
	Refresh   bool          // also issue a rotating refresh token
}
type Grant struct {
	Access          Token
	Refresh         Token // zero without GrantSpec.Refresh
	Principal       Principal
}
func (s *Service) Grant(ctx context.Context, owner Principal, spec GrantSpec) (Grant, error)
func (s *Service) RefreshGrant(ctx context.Context, refresh string, spec GrantSpec) (Grant, error)

// Inspect authenticates any token, refresh tokens included, without
// using it, for introspection and revocation.
func (s *Service) Inspect(ctx context.Context, raw string) (Principal, error)
```

- `CreatePAT` requires a human session that authenticated within 10 minutes, so a stolen session cookie, PAT, or OAuth token can't mint a long-lived credential. Otherwise it returns `ErrStepUpRequired`.
- `Grant` requires a human principal (the session that approved the request). The grant is its own root: it outlives the browser session that approved it, but `RevokeUser` and `Revoke` on the grant end it.
- With `Refresh`, `Grant` creates the refresh session first and the access session as its child, so revoking the refresh token revokes every access token under it.
- `RefreshGrant` creates the new access token as a child of the grant, then swaps the refresh hash with compare-and-swap. A losing concurrent refresh gets `ErrRotateConflict`; the access token it created is never revealed and is revoked. A refresh token presented after the 10-second grace window revokes the grant and every access token under it, as a reused session token does.
- PATs, grants, and access tokens appear in `Service.Sessions` with their kind, name, and client, and are revoked with `Service.Revoke`.

### Store changes

`SessionRecord` and `SessionInfo` gain `Name` and `Client`. The SQL stores add two columns and widen the `kind` check to 1 to 5. On SQLite, a `CHECK` constraint can only change by rebuilding the table, so its migration follows SQLite's 12-step procedure, and `sqlitestore.Migrate` runs migrations with foreign keys off and checks them with `PRAGMA foreign_key_check` before it commits.

Device codes need state that changes between polls, so they get their own optional interface, like `FactorStore`:

```go
type DeviceStore interface {
	InsertDeviceCode(ctx context.Context, d DeviceCode) error
	DeviceByUserCode(ctx context.Context, userHash [32]byte, now time.Time) (DeviceCode, error)
	// DecideDeviceCode moves a pending, unexpired code to approved or
	// denied (compare-and-set) and records ev in the same transaction.
	DecideDeviceCode(ctx context.Context, userHash [32]byte, d DeviceDecision, ev Event) error
	// PollDeviceCode records a poll and returns the code with the time of
	// the previous poll. An approved or denied code is deleted by the
	// poll that returns it, so it yields at most one token.
	PollDeviceCode(ctx context.Context, deviceHash [32]byte, now time.Time) (DeviceCode, error)
	DeleteExpiredDeviceCodes(ctx context.Context, before time.Time) (int, error)
}
```

Authorization codes and pending authorization requests reuse `FactorStore` ceremonies, which are already consumed atomically.

## The oauth package

```go
type Client struct {
	ID           string
	Name         string     // shown on consent and device pages
	SecretHashes [][32]byte // SHA-256 of each valid secret; none means a public client
	RedirectURIs []string   // exact match; loopback URIs match any port
	Grants       []GrantType
	Scopes       []string      // the most the client may get; empty means any
	AccessTTL    time.Duration // see GrantSpec
	Refresh      bool
	FirstParty   bool // skips the consent page when the user is signed in
}

func GitHubCLI() Client // gh: public, device flow and loopback code flow, no refresh, long-lived tokens

type Config struct {
	Issuer     string        // https://tensile.example
	Clients    []Client      // or ClientSource
	SigningKey crypto.Signer // RSA 2048+ or ECDSA P-256, for ID tokens
	KeyID      string
	Interaction string // the app page that renders consent and sign-in, gets ?request=
	DevicePage  string // the app page that renders the device form, default /login/device
	Claims func(ctx context.Context, u auth.UserID, scopes []string) (map[string]any, error)
}

func New(svc *auth.Service, factors auth.FactorStore, devices auth.DeviceStore, cfg Config) (*Provider, error)
func (p *Provider) Handler() http.Handler // mounts the endpoints below

// For the application's screens.
func (p *Provider) Authorization(ctx context.Context, id string) (AuthorizationRequest, error)
func (p *Provider) Approve(ctx context.Context, who auth.Principal, id string) (redirect string, err error)
func (p *Provider) Deny(ctx context.Context, id string) (redirect string, err error)
func (p *Provider) DeviceRequest(ctx context.Context, userCode string) (DeviceRequest, error)
func (p *Provider) ApproveDevice(ctx context.Context, who auth.Principal, userCode string) error
func (p *Provider) DenyDevice(ctx context.Context, who auth.Principal, userCode string) error
```

### Endpoints

| Endpoint | Path |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| Authorization | `/login/oauth/authorize` |
| Token | `/login/oauth/access_token` |
| Device authorization | `/login/device/code` |
| Device verification (application page) | `/login/device` |
| JWKS | `/login/oauth/keys` |
| Userinfo | `/login/oauth/userinfo` |
| Revocation | `/login/oauth/revoke` |
| Introspection | `/login/oauth/introspect` |

### Flows

- **Authorization code.** The authorize endpoint validates the client, redirect URI, response type (`code` only), scopes, and PKCE method, and stores the request as a 10-minute ceremony. When the user is signed in, satisfies `max_age` and `prompt=login`, and the client is first-party, it returns the code at once. Otherwise it redirects to the application's interaction page, or returns `login_required` or `consent_required` for `prompt=none`. `Approve` checks that the principal is a human session, that it authenticated after the request began when `prompt=login` was sent and within `max_age`, and issues a single-use code bound to the client, redirect URI, PKCE challenge, nonce, and scopes, valid for 60 seconds. PKCE `S256` is required for public clients. The redirect carries `iss` (RFC 9207).
- **Device.** The device endpoint creates a `tsd_` device code and an 8-letter user code from `BCDFGHJKLMNPQRSTVWXZ`, shown as `XXXX-XXXX`, valid for 15 minutes, with a 5-second interval. The application's device page calls `DeviceRequest` to show the client and when the request was made, and `ApproveDevice` after the user confirms. Entering user codes is rate-limited through `Runtime.Allow` as `oauth.device_verify`. Polls faster than the interval get `slow_down`.
- **Refresh.** Rotates the refresh token; scopes can only narrow.
- **Token exchange.** `subject_token` is any token that authenticates. `audience` names the agent; for an agent subject it may be empty or the agent's own ID. `scope` narrows; without it the new session holds the scopes both the subject and the agent hold. The result is an agent session token (`tsa_`), with `issued_token_type` `urn:ietf:params:oauth:token-type:access_token`.
- **Errors and audit.** Invalid codes, refresh tokens, client secrets, and device codes all answer `invalid_grant` or `invalid_client` without saying why, are reported to the limiter as failed attempts, and are recorded as `factor_rejected` events with the reason. Changes write `pat_created`, `oauth_granted`, `oauth_token_issued`, `device_approved`, and `device_denied` events in the same transaction. Each event names the OAuth client in `Factor`.

### ID tokens

ID tokens are signed with the configured key (`RS256` or `ES256`), last 1 hour, and carry `iss`, `sub` (the user ID), `aud`, `azp`, `exp`, `iat`, `auth_time`, `nonce`, and `at_hash`. Scope claims such as `email` come from userinfo, which returns `sub` and the claims `Config.Claims` returns for the granted scopes, for access tokens that hold `openid`.

## The example server and the gh check

`examples/ghserver` serves the provider with `oauth.GitHubCLI()`, a device page, a demo sign-in, `X-OAuth-Scopes` through `authhttp`, and the four API endpoints `gh` needs: `GET /api/v3/meta`, `GET /api/v3/`, `GET /api/v3/user`, and `POST /api/graphql` for `viewer { login }`.

`TestRealGH` runs the real `gh` binary against it over HTTPS on port 443, with a throwaway `GH_CONFIG_DIR` and a test certificate in `SSL_CERT_FILE`: `gh auth login --hostname localhost --web` with the test approving the device code, `gh auth status`, `gh api user`, and `gh auth login --with-token` with a PAT. It runs only when `TENSILE_AUTH_GH_E2E=1`, because it needs port 443 and Linux certificate handling; CI runs it in the `gh-e2e` job.

## Conformance

The OpenID conformance suite needs a Maven build of a Java application, MongoDB, and a scripted browser that signs in. The `conformance` CI job starts the suite's prebuilt images at a pinned release and runs `oidcc-basic-certification-test-plan` against `examples/ghserver` with its demo sign-in. See `docs/security/oidc-conformance.md` for what runs on every pull request and what runs by hand.

## Invariants

Numbers 64 to 71 in docs/ARCHITECTURE.md.

| Invariant | Test |
|---|---|
| PATs, OAuth access tokens, and refresh tokens are never fresh; only a fresh human session creates a PAT | `TestAppTokensAreNeverFresh`, `TestCreatePATNeedsAFreshHumanSession` |
| A refresh token never authenticates a request; it rotates on use, and reuse after the grace window revokes the grant and its access tokens | `TestRefreshTokensDontAuthenticate`, `TestRefreshRotatesAndReuseRevokesTheGrant` |
| A grant, PAT, or exchanged token holds only scopes that both the approving principal and the client hold | `TestGrantsOnlyNarrow`, `TestTokenExchangeOnlyNarrows` |
| An authorization code works once, for its client, redirect URI, and PKCE verifier, within 60 seconds | `TestCodeIsSingleUseAndBound` |
| A device code yields at most one token, only after a human approves it and before it expires | `storetest: DeviceCodeYieldsOnce`, `TestDeviceFlow` |
| Only human session tokens are accepted from cookies | `TestOnlyHumanTokensFromCookies` |
| Revoking a user ends their PATs and OAuth grants | `storetest: RevokeUserEndsAppTokens` |
| OAuth failures look the same to clients, are rate-limited, and are audited | `TestOAuthFailuresLookTheSameAndAreAudited` |
