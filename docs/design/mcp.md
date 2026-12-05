# Design: MCP authorization

This is the design for Model Context Protocol (MCP) authorization: the changes that make the `oauth` provider a correct MCP authorization server, and the `mcpauth` package, which makes a server built on the official Go SDK a correct MCP resource server.

## Principles

- **A token works at one place.** A token issued for an MCP server carries that server as its audience, and every verifier in the library refuses it anywhere else. A token issued without a resource carries no MCP audience, so a personal access token, a `gh` token, or an agent token never passes `mcpauth`.
- **Every connection is a grant.** An MCP client that connects gets an OAuth grant, which is already a revocable root session. The grant is the connection: it's listed, audited, and revoked on its own, never by client ID, because one client ID is shared by every install of a client.
- **Strangers always ask.** A client the application didn't configure, from a metadata document or from registration, never skips the consent page, and neither does any client that redirects to a loopback address.
- **Fetching is the dangerous part.** Fetching a client's metadata document is a request to a URL an attacker chose. The fetcher refuses every address that isn't public, after DNS resolution, at dial time, follows no redirects, and bounds size and time.
- **Fail closed.** A verifier that can't reach the authorization server answers 503, never 200, and never 401 that would send the client into a new sign-in.
- **One SDK, done correctly.** `mcpauth` targets `github.com/modelcontextprotocol/go-sdk` only.

## What checking the sources changed

The design was checked against the specification at revision 2026-07-28 (the current revision on 28 November 2026), draft-ietf-oauth-client-id-metadata-document-03, the go-sdk at its latest release, v1.8.0, and the two live client documents of Claude Code and ChatGPT. These differ from what earlier notes assumed:

| Topic | Assumed | Verified |
|---|---|---|
| CIMD draft | The spec pins draft-00; later revisions unverified | draft-03 (2 November 2026) is the latest. It adds rules this design follows: no redirects at all, at most about 5 KB, never cache errors or invalid documents, a minimum and a maximum cache lifetime, no shared-secret auth methods, `none` assumed when no method is given, and a transient fetch failure doesn't end trust that already exists. The spec still cites draft-00 |
| CIMD required fields | `client_id`, `client_name`, `redirect_uris` | The MCP spec requires all three; draft-03 requires only `client_id`. The provider follows the stricter MCP rule |
| ChatGPT's document | CIMD at `https://chatgpt.com/oauth/client.json` | The live document declares `token_endpoint_auth_method: private_key_jwt` and `token_endpoint_auth_methods_supported: ["none", "private_key_jwt"]`. Draft-03 says a declared `private_key_jwt` must be required. The provider reads the plural list first and treats the client as public when it offers `none`, which is the "RP metadata choices" reading Keycloak lacks; a document that offers only `private_key_jwt` is refused |
| Claude Code's document | Loopback redirects; the AS must ignore the port | Confirmed: `http://localhost/callback` and `http://127.0.0.1/callback`, with no port |
| go-sdk `ErrForbidden` and `error=` | `ErrForbidden` exists; the middleware sends `error="invalid_token"` | Neither is in v1.8.0. Both are in v1.9.0-pre.1 only. v1.8.0's `RequireBearerToken` sends a 401 or 403 without an `error` parameter. `mcpauth` writes its own challenges and uses `RequireBearerToken` only to put `TokenInfo` in the context |
| go-sdk per-method middleware | Unverified | `Server.AddReceivingMiddleware` takes `mcp.Middleware`, a wrapper around `MethodHandler(ctx, method, req)`. A `tools/call` request is `*mcp.CallToolRequest` with `Params.Name` and `Extra.TokenInfo`. It runs after the HTTP response status is chosen, so it can't answer 403 |
| Per-tool HTTP 403 | Unverified | Possible. 2026-07-28 clients mirror the tool name in `Mcp-Name`, and the SDK rejects a header that differs from the body, but older clients don't send it. `mcpauth` reads the JSON-RPC body itself, bounded, decides on the body, and replays it to the SDK. So scopes are per tool, enforced twice: at the HTTP layer with a 403 challenge, and in the method middleware as a backstop |
| Batches | Not covered | The SDK accepts JSON-RPC batches from clients of revisions before 2025-06-18. `mcpauth` requires the union of every element's scopes |
| Opaque tokens | Specification pull request 3537 open | Still open. It says an introspection failure, including a 401 from the introspection endpoint, is a 5xx at the resource server. `mcpauth` does that |
| Scope hierarchy | A MUST with no detail | The text says only that a broader scope implies narrower ones. `mcpauth` defines `a` implies `a:b` and `a:b:c`, and takes a function to replace the rule |
| HTTP and localhost | Whether Claude Code accepts `http://localhost` is open | Still unverified; see [Not verified](#not-verified-with-a-real-client) |

## Scope

In this design, in build order:

1. RFC 8707 resource indicators on the grant.
2. RFC 9207 `iss` on every authorization response, errors included.
3. Metadata: the RFC 8414 alias and the CIMD flag.
4. Client ID metadata documents (CIMD) with an SSRF-safe fetcher, in three modes.
5. Consent rules and consent records.
6. The loopback warning.
7. Dynamic client registration (RFC 7591), off by default. It's the cut line.
8. `mcpauth`, middleware for go-sdk servers.
9. Connections: listing and revoking MCP grants, in `auth.Service` and `authadmin`, and audited tool calls.
10. `examples/mcpserver`.

Deferred:

- ID-JAG (enterprise-managed authorization), accepting role only.
- Per-tool passkey approval (`mcpauth.RequireApproval`). `Service.RequestApproval` exists; the transport (URL elicitation or SEP-2848) isn't settled.
- Issuing JWT access tokens, DPoP for MCP, client credentials, and an OAuth proxy to upstream providers. The proxy is where confused-deputy bugs live, so the library doesn't build one. Verifying JWT access tokens that another authorization server issued is in scope: see [MCP authorization for applications that already sign people in](mcp-existing-auth.md), which also covers applications with their own login.
- `private_key_jwt` for CIMD clients.
- Remembered consent. Consents are recorded, never used to skip the page; see [Consent](#consent).

## Spec requirements and their implementation

Levels are from revision 2026-07-28. AS is the authorization server (`oauth`), RS the resource server (`mcpauth`).

| Requirement | Level | Role | Implementation | Test |
|---|---|---|---|---|
| OAuth 2.1 for public and confidential clients; PKCE `S256` | MUST | AS | Existing: S256 only, required for public clients | `oauth: TestCodeIsSingleUseAndBound` |
| RFC 8414 metadata or OIDC discovery; `code_challenge_methods_supported` in OIDC discovery | MUST | AS | Both served from one document: `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` | `oauth: TestMetadataForMCP` |
| CIMD | SHOULD | AS | `Config.CIMD`, modes off, allowlist (default), open | `oauth: TestCIMDModes` |
| Fetch the document for a URL `client_id` | SHOULD | AS | `cimdFetcher`, cached | `oauth: TestCIMDClientSignsIn` |
| Document `client_id` equals the URL exactly; valid JSON with required fields | MUST | AS | `parseClientMetadata` | `oauth: TestCIMDDocumentRules`, `oauth: FuzzParseClientMetadata` |
| Validate the request's redirect URI against the document | MUST | AS | Exact match; a loopback entry matches any port on the same host, path, and query | `oauth: TestCIMDRedirectsMatchExactly` |
| Cache by HTTP cache headers | SHOULD | AS | `Cache-Control: max-age`, `no-store`, `no-cache`, and `Expires`, bounded to 1 minute to 24 hours; 5 minutes when absent; errors never cached | `oauth: TestCIMDCacheFollowsHeaders` |
| Consider SSRF | SHOULD (MUST NOT fetch special-use addresses, draft-03 section 10.7) | AS | Dial-time address check, `https` on port 443, no proxy, no redirects, 5 KiB, 5 seconds | `oauth: TestCIMDFetchRefusesPrivateAddresses`, `oauth: TestCIMDFetchFollowsNoRedirects`, `oauth: TestCIMDFetchIsBounded` |
| Clearly display the redirect URI hostname | MUST | AS | `AuthorizationRequest.RedirectHost`, and `ClientHost` for the client ID host | `oauth: TestConsentRequestNamesEverything` |
| Warn for loopback-only redirect URIs | SHOULD | AS | `AuthorizationRequest.Warnings` holds `WarningLoopback` | `oauth: TestConsentRequestNamesEverything` |
| Domain trust policies | MAY | AS | The allowlist mode | `oauth: TestCIMDModes` |
| DCR | MAY (deprecated) | AS | `Config.Registration`, nil by default | `oauth: TestRegistrationIsOffByDefault` |
| `iss` in authorization responses, errors included | SHOULD | AS | Added by the provider and by a wrapper on every redirect from the authorization endpoint | `oauth: TestEveryAuthorizationResponseCarriesIss` |
| Advertise `authorization_response_iss_parameter_supported: true` when sending `iss` | MUST | AS | Set to `true` | `oauth: TestMetadataForMCP` |
| Short-lived access tokens; rotate refresh tokens of public clients | SHOULD / MUST | AS | Existing: 1-hour access tokens under a refresh token; rotation with reuse detection | `TestRefreshRotatesAndReuseRevokesTheGrant` |
| HTTPS endpoints; redirect URIs `localhost` or HTTPS | MUST | AS | Existing issuer rule; CIMD and DCR redirect URIs must be `https` or loopback `http` | `oauth: TestCIMDDocumentRules`, `oauth: TestRegistrationRules` |
| Exact redirect URI match | MUST | AS | zitadel/oidc for configured clients; the provider's own stricter check for CIMD and DCR clients, before zitadel/oidc's | `oauth: TestCIMDRedirectsMatchExactly` |
| Protected Resource Metadata with at least one authorization server | MUST | RS | `Protector.MetadataHandler` | `mcpauth: TestMetadata` |
| PRM through `resource_metadata` on 401, or a well-known URI | MUST (one) | RS | Both: the challenge and the path-inserted well-known URI | `mcpauth: TestChallengesFollowTheSpec` |
| `scope` in the 401 challenge | SHOULD | RS | `Options.Scopes` | `mcpauth: TestChallengesFollowTheSpec` |
| Validate tokens; check they were issued for this server | MUST | RS | `Local` or `Introspection` verifier, then an audience check that fails closed | `mcpauth: TestWrongAudienceIsRejected` |
| 401 for an invalid or expired token | MUST | RS | `error="invalid_token"` | `mcpauth: TestChallengesFollowTheSpec` |
| Accept no other tokens; never pass the token through | MUST NOT | RS | Only OAuth access tokens with this audience; the token reaches the handler as `mcpauth.Token`, which holds no raw token | `mcpauth: TestOtherTokenKindsAreRejected`, `mcpauth: TestTheRawTokenStaysInTheMiddleware` |
| 403 `insufficient_scope` with `scope` and `resource_metadata` | SHOULD | RS | Per tool, at the HTTP layer | `mcpauth: TestInsufficientScopeNamesEveryScope` |
| Every required scope in one challenge | SHOULD | RS | The challenge names the union of the base scopes and every called tool's scopes | `mcpauth: TestInsufficientScopeNamesEveryScope` |
| Scope hierarchies | MUST | RS | `a` implies `a:` followed by anything; `Options.Implies` replaces it | `mcpauth: TestScopeHierarchy` |
| No `offline_access` in the challenge or `scopes_supported` | SHOULD NOT | RS | `New` refuses it in `Options.Scopes` and `ToolScopes` | `mcpauth: TestNewRefusesBadOptions` |
| Validate `Origin` against DNS rebinding | MUST (transport) | RS | `mcpauth` accepts no cookies, so cross-site requests carry no credential; the example wraps the handler in `http.CrossOriginProtection` | `mcpauth: TestOnlyBearerHeaders` |

The client-side requirements (send `resource`, validate `iss`, bind credentials to the issuer) are the client's. The provider makes them possible: it accepts `resource` on both requests and sends `iss`.

## Threats

| Threat | Example | Mitigation | Test |
|---|---|---|---|
| **Audience bypass:** an RS accepts a token issued for another service | TypeScript SDK CVE-2026-111771, Python SDK CVE-2026-116684 | Every token carries the grant's resource. `mcpauth` requires an OAuth access token whose audience equals its resource; tokens without one, PATs, `gh` tokens, agent tokens, and refresh tokens get 401. In the other direction, `authhttp` refuses a token bound to a resource unless configured to accept it, and userinfo and token exchange refuse it, so an MCP token can't call the application's own API | invariant 158 |
| **Token passthrough:** an RS forwards the client's token upstream | MCP security best practices | `mcpauth.Token` holds no raw token, and the middleware removes the `Authorization` header before the SDK sees the request | `mcpauth: TestTheRawTokenStaysInTheMiddleware` |
| **Credential redirection by a hostile server (mix-up):** a malicious MCP server names an honest AS, and the client sends a code or verifier to the wrong token endpoint | CVE-2026-104850, CVE-2026-115563 | RFC 9207 `iss` on every authorization response, errors included, and `authorization_response_iss_parameter_supported: true`, so a client can tell which AS answered. The resource indicator binds the token to the server the user saw on the consent page | invariant 159 |
| **Confused deputy:** a proxy with a static upstream client ID skips consent because a cookie says the user consented to some other client | fastmcp GHSA-c2jp-c369-7pvx, CVE-2026-27124 | The library builds no proxy. Dynamic clients and loopback redirects never skip consent, and nothing remembers consent per client ID, so a consent can't be replayed onto another client or redirect | invariant 162 |
| **Consent replay and localhost impersonation:** a local attacker presents Claude Code's real CIMD URL with its own loopback port, and remembered consent hands it a token silently | MCP security best practices, "Localhost Redirect URI Impersonation" | Loopback redirects always show consent, with `WarningLoopback`; the page shows the redirect host and the client ID host. Consent records are an audit trail, never a reason to skip the page | invariant 162 |
| **CIMD fetch SSRF:** the AS fetches an attacker's URL that resolves to `169.254.169.254` or an internal service | rmcp GHSA-c9xm-49cp-xcr9; cross-origin redirect class GHSA-6prh-2h8m-c8cw | `https` on port 443 only; the address is checked against an allowlist in the dialer's `Control` hook, after resolution, so DNS rebinding can't swap it; no proxy from the environment; no redirects; 5 KiB; 5 seconds; a bounded cache; fetches pass the limiter; the allowlist mode is the default | invariant 160 |
| **Attacker-chosen display text** | Anyone can publish a document named "Claude" | `client_name` is limited to 100 bytes without control characters, and the consent request also carries `ClientHost`, the verified part. `logo_uri` is never surfaced | invariant 161 |
| **Redirect URI injection** | CVE-2025-4143, GHSA-86j7-9j95-vpqj (`javascript:` redirect) | Dynamic clients may register only `https` URIs or loopback `http` URIs, without fragments or user info; the request must match one exactly | invariant 161 |
| **Revoking by shared client ID** | Cloudflare `workers-oauth-provider` v1.4.0 signed out sibling agents | Revocation is per grant. `RevokeConnection` ends one grant tree | invariant 165 |
| **Refresh replay and forked families** | Better Auth CVE-2026-53517 | Existing compare-and-swap rotation; the resource is copied from the stored grant, never from the request | invariant 157 |
| **DCR abuse** | 96.6% of 119 OAuth MCP servers had DCR flaws (arXiv 2605.22333) | Off by default; public clients only; `application_type` required; rate-limited; records expire; the same consent and resource rules as CIMD | invariant 163 |
| **Cross-site tool execution** | Go SDK CVE-2026-33252 | `mcpauth` reads only the `Authorization` header, never cookies or the query string | invariant 164 |
| **Parser differential:** the scope check and the SDK read the same body as different tools | Security review of this design: `encoding/json` matches keys case-insensitively and keeps the last duplicate, so `{"Params":{"name":"read"},"params":{"name":"delete"}}` can mean one tool to one parser and another to the next | The authoritative check runs in SDK middleware on the request the SDK parsed and will run, and `Protector.Handler` installs it, so the server can't be served without it. The HTTP pre-check refuses with 400 a body with a duplicate key at any depth, a key that differs from `jsonrpc`, `id`, `method`, `params`, or `name` only in case, a body that doesn't parse, and a batch of the wrong shape | invariant 166 |

## The authorization server (`oauth`)

### Resources (RFC 8707)

```go
// Resource is a protected resource, such as an MCP server, that clients
// may ask for tokens for with the resource parameter.
type Resource struct {
	// URI is the canonical URI, for example "https://mcp.example.com/mcp":
	// https, or http on a loopback host; no user info, query, or fragment.
	URI string
	// Name is shown on the consent page. Required.
	Name string
	// Scopes is the most a token for this resource may hold, besides the
	// OpenID Connect scopes. Required.
	Scopes []string
}

type Config struct {
	// ...
	Resources []Resource
}
```

- The authorize request may carry one `resource`. A second one, or a URI that matches no registered resource, is `invalid_target`, redirected with `iss`. The provider matches after it lowercases the scheme and host and removes one trailing slash from the path, so `https://MCP.example.com/mcp/` names `https://mcp.example.com/mcp`. It stores the registered form.
- The resource rides in the pending request and the code. At the token endpoint, a `resource` that differs from the code's is `invalid_target`; an absent one takes the code's. A code without a resource can't gain one.
- `auth.GrantSpec` gains `Resource string`. `Service.Grant` stores it on the refresh session and on every access token under it. `Service.RefreshGrant` copies it from the stored grant; a `GrantSpec.Resource` that isn't empty and differs returns `auth.ErrResourceMismatch`, which the provider answers with `invalid_target`.
- `SessionRecord`, `SessionInfo`, and `Principal` gain `Resource`. The SQL stores add a `resource` column (`pgstore` migration 0019, `sqlitestore` 0018), and `storetest` checks the round trip.
- A resource narrows scopes: the code holds the requested scopes that the client, the resource, and the approving session all hold, plus the OpenID Connect scopes.
- Introspection returns `aud` set to the resource when there is one.
- The device flow and token exchange accept no `resource`.

### Where a resource-bound token works

| Verifier | Token without a resource | Token bound to resource R |
|---|---|---|
| `authhttp.Middleware` | accepted | refused, 401, recorded as `token_rejected` with reason `audience_mismatch`, unless `authhttp.WithResource(R)` |
| `oauth` userinfo | accepted with `openid` | refused, 401 |
| `oauth` token exchange | accepted as a subject | refused, `invalid_grant` |
| `mcpauth` for resource R | refused, 401 | accepted when it's an OAuth access token |
| `mcpauth` for resource S | refused, 401 | refused, 401 |

### `iss` on every authorization response (RFC 9207)

The provider's own redirects already carry `iss`. zitadel/oidc raises errors before and around `Authorize`, such as `invalid_scope` and an unsupported `code_challenge_method`, and redirects them without `iss`. A wrapper on the authorization endpoint inspects every redirect: when its target isn't the interaction page and its query or fragment carries `code` or `error` without `iss`, it adds `iss`. With that, discovery sets `authorization_response_iss_parameter_supported` to `true`.

### Metadata

- `/.well-known/oauth-authorization-server` serves the same document as `/.well-known/openid-configuration`. The issuer has no path, so both are root URIs.
- `client_id_metadata_document_supported` is `true` unless CIMD is off.
- `registration_endpoint` appears only when registration is on.
- `token_endpoint_auth_methods_supported` keeps `none`.

### Client ID metadata documents

```go
type CIMDMode int

const (
	CIMDAllowlist CIMDMode = iota // the zero value: only hosts in CIMDConfig.Hosts
	CIMDOff
	CIMDOpen // any public host; every fetch passes the limiter
)

// DefaultCIMDHosts are the hosts of the documents of Claude, Claude Code,
// and ChatGPT.
var DefaultCIMDHosts = []string{"claude.ai", "chatgpt.com"}

type CIMDConfig struct {
	Mode  CIMDMode
	Hosts []string // exact, lowercase host names; nil means DefaultCIMDHosts
}

type Config struct {
	// ...
	CIMD CIMDConfig
}

// ActionCIMDFetch limits fetches of client metadata documents.
const ActionCIMDFetch = "oauth.cimd_fetch"
```

A client ID that starts with `https://` is a document URL. The provider looks clients up in this order: configured clients, registered clients, then documents. A document URL must use `https`, carry no user info, query, or fragment, have a path other than `/` without dot segments, be at most 255 bytes, and name port 443 or none. In allowlist mode its host must be in `Hosts`. In off mode it's an unknown client.

The fetcher:

- uses its own `http.Transport` with `Proxy: nil` and a `net.Dialer` whose `Control` hook checks the address the socket connects to, after DNS resolution, so DNS rebinding can't swap it. The check is an allowlist. An IPv4 address must be outside every special-purpose range of the IANA registry (RFC 6890 and its updates). An IPv6 address must be in `2000::/3` and outside its special ranges (`2001::/23`, which holds Teredo and ORCHID, documentation, and 6to4, which embeds IPv4), or be a NAT64 address (`64:ff9b::/96`) whose embedded IPv4 address passes the IPv4 check. IPv4-mapped addresses are unmapped first. Everything else, such as site-local `fec0::/10` and IPv4-compatible `::/96`, is refused;
- sends `Accept: application/json`, follows no redirects (any 3xx is an error), and accepts only 200 with a JSON media type (`application/json` or `+json`);
- reads at most 5 KiB, and fails above it;
- stops after 5 seconds in total;
- runs one fetch per URL at a time and shares the result;
- passes `ActionCIMDFetch` through the limiter before each network fetch.

The cache holds at most 1,000 documents. A document lives for its `max-age`, or until its `Expires`, bounded to between 1 minute and 24 hours, and 5 minutes without either header. `no-store` and `no-cache` keep it for 1 minute, the minimum, so a flood of authorize requests can't turn into a flood of fetches. Errors and invalid documents are never cached. After a transient failure (a network error, a timeout, or a 5xx), the last valid document serves for up to 24 hours after it was fetched; a 4xx or an invalid document evicts it.

`parseClientMetadata(url, body)`:

- requires a JSON object with `client_id` equal to the URL byte for byte;
- requires `client_name`, 1 to 100 bytes of valid UTF-8 without control characters;
- requires `redirect_uris`, 1 to 10 entries of at most 2,000 bytes, each `https` on a host that isn't loopback, or `http` on `localhost`, `127.0.0.1`, or `[::1]`, without user info or fragment;
- refuses `client_secret` and `client_secret_expires_at`, and `jwks` together with `jwks_uri`;
- accepts the client as public when `token_endpoint_auth_methods_supported` lists `none`, or, without that list, when `token_endpoint_auth_method` is absent or `none`. A shared-secret method in either property is refused, and so is any other method;
- requires `authorization_code` in `grant_types` when the property is present (default `["authorization_code"]`), and `code` in `response_types` when present. `refresh_token` in `grant_types` gives the client refresh tokens; other grant types are ignored.

A document client is a public, native client when any redirect URI is loopback, with the grants `authorization_code` and, when listed, `refresh_token`.

### Rules for dynamic clients

A dynamic client is one from a document or from registration. For it:

- the authorize request must name a registered resource, and the code holds only that resource's scopes and the OpenID Connect scopes;
- the redirect URI must match a registered one exactly, except that a loopback entry matches any port on the same scheme, host, path, and query. The provider checks this before zitadel/oidc does, because zitadel/oidc's native loopback match ignores the host;
- consent is always shown, and `prompt=none` returns `consent_required`;
- PKCE `S256` is required;
- only the code and refresh grants are allowed.

### Consent

`AuthorizationRequest` gains the fields a consent page must show, so a page that renders the struct can't miss one:

```go
type AuthorizationRequest struct {
	ID, Client, ClientName string
	// ClientKind says where the client came from: ClientConfigured,
	// ClientMetadataDocument, or ClientRegistered.
	ClientKind ClientKind
	// ClientHost is the host of a document client's ID, the part the
	// provider verified by fetching it. ClientName is the client's own
	// claim: show both.
	ClientHost string
	RedirectURI, RedirectHost string
	// Resource and ResourceName name what the tokens are for.
	Resource, ResourceName string
	Scopes                 []string
	// Warnings holds WarningLoopback when the redirect goes to this device.
	Warnings             []string
	CreatedAt, ExpiresAt time.Time
}
```

- A loopback redirect never skips the consent page, for any client, first-party included.
- `Approve` records the consent before it issues the code, as an `oauth_consented` event with the client in `Factor` and the client kind, redirect URI, resource, and granted scopes in `Detail`. A store error fails the approval.
- The provider doesn't skip consent because of an earlier one. Remembering consent is what makes localhost impersonation and consent replay silent, and the clients MCP cares about are dynamic, so the record is an audit trail only.

### The loopback warning

`WarningLoopback` is "This app receives the approval on this device. Approve only if you started the connection here." The example's consent page shows it.

### Dynamic client registration (RFC 7591)

```go
type RegistrationConfig struct {
	// TTL is how long a registered client lives. Zero means 30 days.
	TTL time.Duration
}

type Config struct {
	// ...
	// Registration turns dynamic client registration on. Nil, the
	// default, leaves it off.
	Registration *RegistrationConfig
}

const PathRegister = "/login/oauth/register"
const ActionRegister = "oauth.register"
```

- Off unless configured; with it off, the path is a 404 and discovery has no `registration_endpoint`.
- Each request passes `ActionRegister` through the limiter before any other work.
- Public clients only: `token_endpoint_auth_method` absent or `none`.
- `application_type` is required. `native` allows only loopback `http` redirect URIs; `web` allows only `https` on a host that isn't loopback.
- `client_name` follows the document rule; `redirect_uris` the same limits.
- `grant_types` defaults to `authorization_code` and may add `refresh_token`.
- The client is stored as a `FactorStore` ceremony of kind `oauth.client`, keyed by the hash of its ID, which expires after `TTL`. Lookups use `CeremonyByID`, which doesn't consume it.
- Client IDs are `dcr_` followed by 32 random base62 characters.
- Each registration is recorded as an `oauth_client_registered` event.

## `mcpauth`

```go
package mcpauth

type Options struct {
	// Resource is this server's canonical URI, the audience its tokens
	// must carry. Required.
	Resource string
	// AuthorizationServers lists issuer URLs. Required.
	AuthorizationServers []string
	// Verifier checks tokens: Local or Introspection. Required.
	Verifier Verifier
	// Scopes every request needs; also scopes_supported and the scope of
	// the 401 challenge.
	Scopes []string
	// ToolScopes maps a tool name to the scopes calling it needs, besides
	// Scopes.
	ToolScopes map[string][]string
	// AllowUnlistedTools lets a token with Scopes call a tool missing from
	// ToolScopes. By default such a call gets 403.
	AllowUnlistedTools bool
	// Implies reports whether a held scope satisfies a required one.
	// Default: equal, or required starts with held + ":".
	Implies func(held, required string) bool
	ResourceName string
	// OnToolCall receives every tools/call decision, allowed or denied,
	// for audit. AuditTo(svc) records them in the audit log.
	OnToolCall func(context.Context, ToolCall)
	// MaxBodyBytes bounds the body read to find the tool. Zero means the
	// SDK's default, 4 MiB.
	MaxBodyBytes int64
	Logger       *slog.Logger
}

func New(opts Options) (*Protector, error)
func (p *Protector) Handler(server *mcp.Server, opts *mcp.StreamableHTTPOptions) http.Handler // installs the SDK middleware, then bearer, audience, scopes
func (p *Protector) MetadataHandler() http.Handler          // RFC 9728 JSON
func (p *Protector) MetadataURL() string                    // the path-inserted well-known URL
func (p *Protector) Register(mux *http.ServeMux, path string, server *mcp.Server, opts *mcp.StreamableHTTPOptions)

type Verifier interface {
	Verify(ctx context.Context, raw string) (Token, error)
}
func Local(svc *auth.Service) Verifier
func Introspection(cfg IntrospectionConfig) (Verifier, error)

type Token struct {
	User      auth.UserID
	Session   auth.SessionID // the access token's session
	Grant     auth.SessionID // the connection: the grant's root session
	Client    string
	Resource  string
	Scopes    []string
	ExpiresAt time.Time
}
func TokenFrom(ctx context.Context) (Token, bool)

type ToolCall struct {
	Token      Token
	Tool       string
	Allowed    bool
	ArgsSHA256 string // hex
}
func AuditTo(svc *auth.Service) func(context.Context, ToolCall)

var ErrInvalidToken = errors.New("mcpauth: invalid token") // 401
var ErrUnavailable = errors.New("mcpauth: verifier unavailable") // 503
```

### Request pipeline

`Handler` runs these steps in order; the first that fails ends the request.

1. **Extract.** Only `Authorization: Bearer <token>`, case-insensitive scheme. No header: 401 with `WWW-Authenticate: Bearer resource_metadata="…", scope="…"` and no `error`, as RFC 6750 asks for a request without credentials.
2. **Verify.** `ErrInvalidToken`: 401 with `error="invalid_token"`. Any other error, including a timeout: 503, logged, no challenge.
3. **Audience.** The token's resource must equal `Options.Resource`, compared with go-sdk's `oauthex.MatchesResource` after the same canonical form the provider uses. No resource, or another one: 401 `invalid_token`.
4. **Expiry.** An expired token is 401 `invalid_token`.
5. **Scopes.** For a POST, read at most `MaxBodyBytes` (413 above it) and parse it strictly: one JSON-RPC message or a non-empty batch of messages, no duplicate key in any object, no nesting deeper than 64 levels (walked with an explicit stack, so no body exhausts the goroutine's stack), no key in a message or its params that differs from a reserved key only in case, `method` a string, `params` an object, and a string `params.name` for every `tools/call`. Any other body gets 400 and never reaches the SDK. Collect the scopes: `Scopes`, plus `ToolScopes[name]` for every `tools/call`. Missing any: 403 with `error="insufficient_scope"`, `scope` naming every required scope, and `resource_metadata`. An unlisted tool without `AllowUnlistedTools`: 403 with `error="insufficient_scope"` and no `scope`, so the client doesn't loop.
6. **Hand over.** Remove the `Authorization` header, put the `Token` and go-sdk's `TokenInfo` in the context (through `auth.RequireBearerToken` with a verifier that returns the checked result, the only way to set the SDK's context key), restore the body, and call the SDK handler.

`Handler` installs the Protector's middleware on the server with `AddReceivingMiddleware` before it serves anything. The middleware runs inside the SDK for every `tools/call`, on the request the SDK parsed and will run, and it is the authoritative check: the HTTP layer's check is for the 403 challenge only. It reads the `Token` from `req.Extra.TokenInfo`, checks the tool's scopes, returns a JSON-RPC error when they're missing, and reports the call to `OnToolCall` with the decision and the SHA-256 of the raw arguments. The HTTP layer reports the calls it refuses. Without a token, the middleware refuses every tool call.

### Verifiers

- `Local(svc)` calls `svc.Authenticate` and requires `Kind == auth.SessionOAuth`. `ErrUnauthenticated` maps to `ErrInvalidToken`; any other error to `ErrUnavailable`.
- `Introspection` posts to the provider's introspection endpoint with a confidential client's credentials, over HTTPS (or loopback `http`), with a 5-second timeout and a 64 KiB response limit. It requires `active: true`, `token_type` `Bearer`, `aud`, and `exp`. A non-200 answer, a parse failure, or a timeout is `ErrUnavailable`. It caches active answers by token hash for `CacheTTL`, default 0 (no cache), at most 5 seconds when set, and never past `exp`, so revocation takes effect within that bound.

## Connections and audited tool calls

```go
// Connection is an OAuth grant for a resource, such as one MCP client
// connected to one MCP server.
type Connection struct {
	ID         SessionID // the grant's root session
	Client     string
	Resource   string
	Scopes     []string
	CreatedAt  time.Time
	LastUsedAt time.Time // the latest use of any token in the grant
	ExpiresAt  time.Time
}

func (s *Service) Connections(ctx context.Context, u UserID) ([]Connection, error)
func (s *Service) RevokeConnection(ctx context.Context, who Principal, id SessionID) error

type ToolCall struct {
	User     UserID
	Session  SessionID
	Grant    SessionID
	Client   string
	Resource string
	Tool     string
	Allowed  bool
	ArgsSHA256 string
}
func (s *Service) RecordToolCall(ctx context.Context, c ToolCall) error

const (
	EventOAuthConsented        EventKind = "oauth_consented"
	EventOAuthClientRegistered EventKind = "oauth_client_registered"
	EventToolCalled            EventKind = "tool_called"
)
```

- `Connections` lists the live grants of a user that have a resource: the refresh sessions, and the lone access tokens of clients without refresh tokens.
- `RevokeConnection` needs a human session of the same user, and revokes the grant's tree with `RevokeTree`, so its access tokens end at once and the user's other grants from the same client stay. An ID that isn't one of the user's connections is `ErrNotFound`. A human session needn't be fresh to revoke; revoking only removes access.
- `RecordToolCall` writes a `tool_called` event: `Session` is the access token's session, `Parent` the grant, `Factor` the client, `Action` the tool name (cleaned to 128 bytes), `Reason` `scope_missing` for a refusal, and `Detail` the resource, the decision, and the argument hash as JSON. The hash chain covers it.
- `authadmin` adds `GET /v1/users/{user}/connections`. Revoking uses the existing `POST /v1/users/{user}/sessions/{session}/revoke` on the connection's ID, with its freshness rule and audit. `sessionJSON` gains `resource`.

## `examples/mcpserver`

One binary that serves a tensile-auth provider with a demo sign-in, a consent page that shows every field, and an MCP server with two tools (`notes_list` needs `notes:read`, `notes_add` needs `notes:write`) behind `mcpauth`. CIMD in allowlist mode admits Claude Code's document. A connections page lists grants and revokes one. The README walks through `claude mcp add --transport http`, the consent page, a tool call, the audit log, and a revoke that turns the next call into a 401.

## Invariants

Numbers 157 to 166 in docs/ARCHITECTURE.md.

| # | Invariant | Test |
|---|---|---|
| 157 | An authorization request names at most one resource, and only a registered one; every token of the grant carries it; a code redeems only for its own resource; a refresh copies it from the grant and refuses another; introspection reports it as `aud` | `oauth: TestResourceIsBoundToTheGrant`, `oauth: TestUnknownResourceIsInvalidTarget`, `oauth: TestCodeRedeemsOnlyForItsResource`, `oauth: TestIntrospectionReportsTheAudience`, `TestRefreshKeepsTheResource`, `storetest: ResourceRoundTrips` |
| 158 | A token bound to a resource authenticates only at that resource: `authhttp` refuses it unless configured for it, and userinfo and token exchange refuse it; `mcpauth` accepts only an OAuth access token whose audience is its own resource, so a PAT, a `gh` token, an agent token, a refresh token, and a token for another resource get 401; the raw token never reaches the MCP handler | `authhttp: TestResourceTokensStayAtTheirResource`, `oauth: TestResourceTokensCantReachUserinfoOrExchange`, `mcpauth: TestWrongAudienceIsRejected`, `mcpauth: TestOtherTokenKindsAreRejected`, `mcpauth: TestTheRawTokenStaysInTheMiddleware` |
| 159 | Every redirect from the authorization endpoint that carries a code or an error carries `iss`, whoever raised the error, and the metadata says so | `oauth: TestEveryAuthorizationResponseCarriesIss`, `oauth: TestMetadataForMCP` |
| 160 | A client metadata document is fetched only over `https` on port 443, never from an address that isn't public, checked after DNS at dial time, without a proxy or redirects, within 5 KiB and 5 seconds, and only after the limiter allows it; errors and invalid documents are never cached; the cache is bounded and follows the cache headers within 1 minute and 24 hours | `oauth: TestCIMDFetchRefusesPrivateAddresses`, `oauth: TestCIMDFetchFollowsNoRedirects`, `oauth: TestCIMDFetchIsBounded`, `oauth: TestCIMDCacheFollowsHeaders`, `oauth: TestCIMDFetchRefusesBadURLs` |
| 161 | A document client is accepted only when its `client_id` equals the URL, it has a clean name and valid redirect URIs, it carries no secret, and it can authenticate with `none`; its redirect must match exactly, a loopback entry on any port; CIMD is off, allowlisted, or open, and allowlisted by default | `oauth: TestCIMDDocumentRules`, `oauth: FuzzParseClientMetadata`, `oauth: TestCIMDRedirectsMatchExactly`, `oauth: TestCIMDModes` |
| 162 | A dynamic client never skips consent, needs a registered resource, and gets only its scopes; a loopback redirect never skips consent for any client; the consent request names the client ID, its verified host, its name, the redirect host, the resource, and the scopes, and warns for a loopback redirect; every approval is recorded before its code exists | `oauth: TestDynamicClientsAlwaysSeeConsent`, `oauth: TestLoopbackNeverSkipsConsent`, `oauth: TestConsentRequestNamesEverything`, `oauth: TestApprovalsAreRecorded` |
| 163 | Registration is off unless configured; it admits only public clients that state `application_type` with matching redirect URIs, passes the limiter first, and registered clients expire | `oauth: TestRegistrationIsOffByDefault`, `oauth: TestRegistrationRules`, `oauth: TestRegistrationIsRateLimited`, `oauth: TestRegisteredClientsExpire` |
| 164 | `mcpauth` reads a token only from the `Authorization` header; its challenges carry `resource_metadata` and the scopes, with `invalid_token` for a bad token; a refused scope gets one 403 naming every scope the request needs, broader scopes satisfying narrower ones; a tool is checked at the HTTP layer and again inside the SDK, and an unlisted tool is refused; a verifier failure is a 503 | `mcpauth: TestOnlyBearerHeaders`, `mcpauth: TestChallengesFollowTheSpec`, `mcpauth: TestInsufficientScopeNamesEveryScope`, `mcpauth: TestScopeHierarchy`, `mcpauth: TestToolScopesAreEnforcedTwice`, `mcpauth: TestUnlistedToolsAreRefused`, `mcpauth: TestVerifierFailureIsUnavailable`, `mcpauth: TestIntrospectionFailsClosed` |
| 166 | The tool a request runs is the tool its scopes were checked for: the authoritative check runs in SDK middleware that `Handler` always installs, on the request the SDK parsed; the HTTP pre-check refuses with 400 any body with a duplicate key, a case variant of a reserved key, a parse failure, or a batch of the wrong shape | `mcpauth: TestAmbiguousBodiesAreRefused`, `mcpauth: TestBatchMixingToolsIsRefused`, `mcpauth: TestTheSDKRunsOnlyTheAuthorizedTool`, `mcpauth: FuzzParseCalls` |
| 165 | Each grant for a resource is a connection listed on its own; revoking one ends it and every token under it at once and leaves the user's other grants from the same client; only its own human can revoke it; every tool call is recorded with its grant, tool, decision, and argument hash | `TestConnectionsAreGrantsRevokedOneByOne`, `TestOnlyTheOwnerRevokesAConnection`, `TestToolCallsAreRecorded`, `mcpauth: TestToolCallsAreAudited`, `authadmin: TestConnectionsRoute` |

## Not verified with a real client

- Claude Code, claude.ai, ChatGPT, Grok Build (formerly Cursor), and VS Code haven't run against `examples/mcpserver`. Each needs a run like `TestRealGH`.
- Codex CLI 0.154.0 signed in with its client ID metadata document and was approved on the consent page on 4 December 2026. It asked for `openid profile email offline_access`, not a tool scope, and no tool call was tested.
- Whether Claude Code completes the flow against an `http://localhost` issuer, which decides whether the demo needs a tunnel.
- ChatGPT's document only reaches the provider through a public HTTPS issuer, and its `private_key_jwt` preference is handled by treating the client as public.
- Grok Build (formerly Cursor) documents DCR but not CIMD, so it needs registration turned on, or a configured client.
