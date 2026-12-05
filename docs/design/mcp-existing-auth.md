# Design: MCP authorization for applications that already sign people in

This design extends [MCP authorization](mcp.md) to two kinds of application that the first design left out:

1. **Bring your own login.** The application has its own login and its own session cookie, but no OAuth server. It wants the `oauth` provider, its consent page, connections, and the audit log for MCP, with its own login as the gate. The bridge in `authhttp` turns the application's signed-in user into a short-lived tensile-auth session that the provider's handlers and the consent page use.
2. **Bring your own OAuth server.** The application runs an authorization server, such as Auth0, Okta, Keycloak, Clerk, or its own, that issues JWT access tokens. It wants only `mcpauth` in front of its MCP server. `mcpauth.JWT` verifies those tokens.

## Principles

- **The application's login is the root of trust, and nothing more.** A bridged session is exactly as strong as the application says. It keeps the application's sign-in time, records how it began, and can't do what a federated sign-in can't do, unless the application passes real proofs from the library's factor packages.
- **One person's application session never acts as another's.** The bridge compares the application's current user with its own session on every request, and revokes the session as soon as they differ.
- **Consent is never skipped because of the bridge.** The bridge only supplies the signed-in human. Every consent rule (invariants 157 to 166) applies unchanged.
- **A JWT is checked as strictly as an opaque token.** The JWT verifier accepts only asymmetric signatures from the configured issuer's keys, and requires the issuer, an expiry, and the MCP server as audience. Like the other verifiers, it fails closed: a key outage is 503.
- **The library still issues no JWT access tokens and builds no OAuth proxy.** `mcpauth.JWT` verifies tokens that another server issued; nothing more.

## Bring your own login: `authhttp.Bridge`

### API

```go
package auth

// MethodBridged is a sign-in that the application performed with its own
// login, which authhttp.Bridge turned into a session. The library can't
// inspect it.
const MethodBridged Method = "bridged"

type StartOptions struct {
	// ...
	// Bridged starts a session for a sign-in that the application
	// performed with its own login. The session's Methods hold
	// MethodBridged next to the methods of Proofs. Without Proofs,
	// AuthenticatedAt is required. authhttp.Bridge sets it.
	Bridged bool
	// MaxAge, when positive, ends the session MaxAge after it starts,
	// before Policy.HumanMax.
	MaxAge time.Duration
}

type Need struct {
	// ...
	// Bridged lets a bridged session (Principal.BridgedOnly) meet the
	// need. Only approving an OAuth grant sets it.
	Bridged bool
}

// BridgedOnly reports whether the session's only sign-in is the
// application's own login, alone or with a federated sign-in.
func (p Principal) BridgedOnly() bool

const ReasonBridged Reason = "bridged"
```

```go
package authhttp

// AppUser is the user that the application's own login signed in.
type AppUser struct {
	ID auth.UserID
	// AuthenticatedAt is when the person last signed in to the
	// application. Required. The bridge never replaces it with "now".
	AuthenticatedAt time.Time
	// Scopes the bridged session holds. Approval grants only scopes the
	// session holds.
	Scopes []string
	// Proofs are optional proofs from the library's factor packages, from
	// this sign-in. With them, the session is as strong as the proofs.
	Proofs []auth.Proof
}

type BridgeConfig struct {
	// User returns the application's signed-in user for r, or false.
	// Required. It runs on every request through the bridge.
	User func(*http.Request) (AppUser, bool)
	// MaxAge is the longest a bridged session lives. Zero means 1 hour.
	MaxAge time.Duration
	// CrossOrigin checks unsafe requests. Nil means
	// http.NewCrossOriginProtection().
	CrossOrigin *http.CrossOriginProtection
	Logger      *slog.Logger
}

// BridgeCookieName holds the bridged session's token.
const BridgeCookieName = "__Host-bridge"

func Bridge(svc *auth.Service, cfg BridgeConfig) (func(http.Handler) http.Handler, error)

// EndBridge revokes the bridged session in r's cookie and clears it.
// Call it from the application's sign-out handler.
func EndBridge(w http.ResponseWriter, r *http.Request, svc *auth.Service) error
```

An application mounts the provider and its consent page behind the bridge:

```go
bridge, err := authhttp.Bridge(svc, authhttp.BridgeConfig{
	User: func(r *http.Request) (authhttp.AppUser, bool) {
		s, ok := myapp.SessionFrom(r) // the application's own session
		if !ok {
			return authhttp.AppUser{}, false
		}
		return authhttp.AppUser{ID: auth.UserID(s.UserID), AuthenticatedAt: s.SignedInAt, Scopes: scopes}, true
	},
})
provider.Register(mux, bridge)
mux.Handle("/consent", bridge(consentPage))
```

### What the bridge does on each request

1. It calls `User`. Without a user, it revokes the session in the bridge cookie, if any, clears the cookie, and passes the request on without a principal.
2. An unsafe request (any method but `GET`, `HEAD`, and `OPTIONS`) must pass `http.CrossOriginProtection`, or it gets 403.
3. It reads the bridge cookie and authenticates its token. The session is reused only when all of these hold:
   - it is a human session whose methods include `MethodBridged`;
   - its user is the application's user;
   - its `AuthenticatedAt` isn't before the application's `AuthenticatedAt`, so a new sign-in to the application, even as the same person, starts a new session;
   - its scopes equal the application's current `Scopes` for the user, compared as sets, so a role the application removes never lingers in a held session, and a role it adds takes effect at once.

   A session that fails any check is revoked, and the cookie is cleared, before anything else happens. A store error is a 503, never "signed out" and never "reuse it anyway".
4. Without a session to reuse, it starts one with `StartOptions{Bridged: true, AuthenticatedAt, Proofs, Scopes, MaxAge}`, and sets the bridge cookie: `HttpOnly`, `Secure`, `SameSite=Lax`, host-only, and expiring with the session.
5. It puts the session's principal in the request context, replacing any other.

Times are compared at a precision of one second, because SQL stores keep microseconds and the application may report nanoseconds.

### How strong a bridged session is

A bridged session is a human session whose methods are `MethodBridged`, alone or with `MethodFederated`. Its strength follows the federated rules of invariants 92 and 100, with one difference: it can approve an OAuth grant.

| Operation | Bridged session | Why |
|---|---|---|
| Approve an authorization or device request (`oauth.NeedApprove`), and redeem its code (`auth.NeedGrant`) | Yes, when the application's sign-in is within `ApproveFreshFor` (10 minutes) and `GrantFreshFor` | This is the bridge's purpose. Freshness comes from the application's `AuthenticatedAt`, so a person who signed in to the application hours ago signs in again first |
| Create a PAT, claim an agent, create an agent, delegate, or exchange a token | No: `ErrStrongerFactorRequired`, recorded with `ReasonBridged` | These create credentials that outlive the application's session |
| Admin changes, linking or unlinking an identity, enrolling or removing TOTP, adding or removing a passkey, changing a password, generating recovery codes, deciding an agent's approval | No | Every need at `AssuranceRecovering` or above refuses a bridged session unless the need sets `Bridged`. The rule fails closed: a need added later refuses it too |
| Authenticate through `authhttp.Middleware`, as a cookie or a bearer token | No: 401, recorded with `ReasonBridged` | A bridged session works only through the bridge, which checks the application's user on every request. A copied bridge cookie can't call the application's API |
| Step up with a real factor (`Service.StepUp`) | Yes, and the restriction lifts | A passkey or TOTP proof is real proof. The session then holds `MethodBridged` and that method |

The session's methods hold `MethodBridged`, so the audit log shows it on `session_started`, and every refusal is an `access_denied` event with the reason `bridged`. A proof with `MethodBridged` is refused by `StartSession`, `StepUp`, and `Elevate`: only `StartOptions.Bridged` makes a bridged session.

Tokens that a bridged session approves carry its methods, as every grant does. They work at the MCP server like any other token for it. Token exchange refuses them, as it refuses a bridged session.

Decision: `TOTP` together with `MethodBridged` counts as multi-factor, as `TOTP` with `MethodFederated` does, because the application's login is a factor that the person passed.

### Threats

| Threat | Mitigation | Test |
|---|---|---|
| User confusion: after Alice signs out and Bob signs in on the same browser, Alice's bridged session approves Bob's request | The user is compared on every request; a mismatch revokes the old session before anything else | `authhttp: TestBridgeFollowsTheAppUser` |
| A stale privilege: the application narrows a user's scopes, but the held session keeps the wider ones until it expires | Scopes are compared on every request; any change revokes the session and starts one with the current scopes | `authhttp: TestBridgeFollowsTheAppScopes` |
| A stolen or replayed bridge cookie | Without an application session, the bridge revokes it; with another user's application session, it revokes it too; `authhttp.Middleware` never accepts it | `authhttp: TestBridgeFollowsTheAppUser`, `authhttp: TestMiddlewareRefusesBridgedSessions` |
| CSRF on the consent page | The bridge refuses unsafe cross-origin requests, as `authhttp.Middleware` does for its cookie | `authhttp: TestBridgeRefusesCrossOriginPosts` |
| A long-lived application cookie approving a grant | Freshness uses the application's `AuthenticatedAt`, which the bridge never replaces with "now" | `TestBridgedSessionsKeepTheAppsTime` |
| A bridged session minting credentials | Needs refuse it unless they set `Bridged`; `Delegate` and `CreateAgent` refuse it | `TestBridgedSessionsMeetOnlyBridgedNeeds` |
| Consent skipped for a bridged session | The provider treats it like any human session; consent rules are unchanged | `oauth: TestBridgeNeverSkipsConsent` |

## Bring your own OAuth server: `mcpauth.JWT`

### API

```go
package mcpauth

type JWTConfig struct {
	// Issuer is the authorization server's issuer URL, exactly as the
	// tokens' iss claim holds it: https, or http on a loopback host.
	// Required.
	Issuer string
	// Audience is the MCP server's resource URI, which every token's aud
	// must include. Required; give the Protector's Options.Resource.
	Audience string
	// JWKSURL is where the keys are. Empty means discovery: the issuer's
	// RFC 8414 metadata, then its OpenID Connect metadata.
	JWKSURL string
	// Algorithms is the allowlist. Nil means RS256, PS256, ES256, and
	// EdDSA. Only asymmetric algorithms are allowed.
	Algorithms []string
	// Skew is the clock skew allowed for exp, nbf, and iat. Zero means 30
	// seconds; at most 5 minutes.
	Skew time.Duration
	// RequireTyp requires the header typ "at+jwt" (RFC 9068). Without it,
	// a typ that is present must be "at+jwt", "application/at+jwt", or
	// "JWT".
	RequireTyp bool
	// MaxAge refuses a token more than MaxAge after its iat, and requires
	// iat. Zero means no cap.
	MaxAge time.Duration
	// MinRefetch is the shortest time between two fetches of the keys.
	// Zero means 1 minute; at least 10 seconds.
	MinRefetch time.Duration
}

func JWT(cfg JWTConfig) (Verifier, error)
```

```go
v, err := mcpauth.JWT(mcpauth.JWTConfig{
	Issuer:   "https://example.us.auth0.com/",
	Audience: "https://notes.example.com/mcp",
})
p, err := mcpauth.New(mcpauth.Options{
	Resource:             "https://notes.example.com/mcp",
	AuthorizationServers: []string{"https://example.us.auth0.com/"},
	Verifier:             v,
	Scopes:               []string{"notes:read"},
})
```

### Checks, in order

1. The raw token is at most 16 KiB and parses as a compact JWS with go-jose v4, whose `ParseSigned` refuses any algorithm outside the allowlist, so `none` and every HMAC algorithm never reach a key. A JWE, a JSON serialization, or a `crit` header is refused.
2. The header's `kid` is at most 256 bytes and is used only to look a key up in the cached set; `jku`, `x5u`, `jwk`, and `x5c` headers are ignored, so a token never names its own key or a URL. A token without a `kid` uses the only key in the set that fits its algorithm, and fails when there are none or several.
3. The key must fit the header's `alg`: RSA of at least 2,048 bits for `RS*` and `PS*`, the matching curve for `ES256`, `ES384`, and `ES512`, and Ed25519 for `EdDSA`. A key whose own `alg` differs from the header's, or whose `use` isn't `sig`, is never used. Private and symmetric keys in the set are ignored.
4. The signature verifies.
5. `iss` equals `Issuer` byte for byte; `exp` is present and not past, within `Skew`; `nbf` and `iat`, when present, aren't in the future beyond `Skew`; with `MaxAge`, `iat` is required and not older than `MaxAge`.
6. `aud`, a string or an array, includes `Audience`, compared in the canonical form the provider uses. The token's `Resource` is `Audience`, and the Protector checks it again, so a verifier configured for another audience refuses every token (invariant 164).
7. `typ` follows `RequireTyp`, and a token with `nonce`, `at_hash`, or `c_hash`, claims that only ID tokens carry, is refused, so an ID token from the same issuer, signed with the same keys, can't pass as an access token when `typ` can't tell them apart.
8. `sub` is required and becomes `Token.User`; `client_id`, or else `azp`, becomes `Token.Client`; scopes come from `scope`, or else `scp`, each a space-separated string or an array. `Token.ExpiresAt` is `exp`, or `iat` plus `MaxAge` when that is earlier.

### Fetching keys

- Keys and metadata are fetched with `internal/safefetch`: `https` on port 443 to a public address, checked at dial time, without a proxy or redirects; `http` and other ports only for a loopback issuer, for tests and local development. Each fetch is bounded to 64 KiB and 5 seconds.
- Discovery tries `/.well-known/oauth-authorization-server` (RFC 8414, inserted before the issuer's path), then `/.well-known/openid-configuration` (appended). The document's `issuer` must equal `Issuer`, and its `jwks_uri` must follow the fetch rules. The `jwks_uri` is kept for the verifier's life.
- The key set is cached for its `Cache-Control: max-age`, between 5 minutes and 24 hours, and 1 hour without one.
- An unknown `kid` refetches the set only when the last fetch is older than `MinRefetch`; otherwise it is `ErrInvalidToken`. A flood of tokens with made-up `kid` values costs the issuer at most one request per `MinRefetch`.
- A failed fetch is `ErrUnavailable`, so the request gets 503, and the next fetch waits `MinRefetch` too. An expired set isn't served after a failed refresh: the verifier fails closed.

### Revocation

A JWT can't be revoked before it expires: the verifier checks it without asking the issuer. Revoking a grant at the issuer stops new tokens, not the ones already issued. Keep access tokens short at the issuer, set `MaxAge` to cap how long any token works here, or use `Introspection` when the issuer supports it and revocation must take effect at once.

### Threats

| Threat | Mitigation | Test |
|---|---|---|
| Algorithm confusion: an HMAC token signed with the public key, or `alg: none` | Only asymmetric algorithms, at configuration and at parse time; the key must fit the header's algorithm | `mcpauth: TestJWTRejections`, `mcpauth: TestJWTRefusesBadConfig` |
| `kid` injection | `kid` is only a map key, bounded in length; no header names a key or URL | `mcpauth: TestJWTRejections` |
| Key fetch amplification | At most one refetch per `MinRefetch` | `mcpauth: TestJWTRefetchIsBounded` |
| Audience bypass: a token for another API at the same issuer | `aud` must include the resource; the Protector checks it again | `mcpauth: TestJWTRejections` |
| JWKS SSRF | Keys and metadata come only from configuration or the issuer's own metadata, through `safefetch`; the metadata's `issuer` must match | `mcpauth: TestJWTKeysAreFetchedSafely` |
| Issuer outage turning into sign-out | 503, never 401 | `mcpauth: TestJWTOutageIsUnavailable` |

The end-to-end test, `mcpauth: TestJWTFromAThirdPartyServer`, stands up zitadel/oidc v3's `op` provider in process, gets a JWT access token from its token endpoint, and calls a protected MCP server with it.

## Invariants

Numbers 167 to 174 in `docs/ARCHITECTURE.md`.
