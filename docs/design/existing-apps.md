# Design: tensile-auth in applications that already sign people in

This is the design for adding tensile-auth to a Go application that already has a router, a login, and its own session cookie. The application keeps all three. tensile-auth adds passkeys, TOTP, step-up, approvals, tokens, and the audit log behind them.

The design covers five parts:

1. **Router adapters** for Echo, Gin, and Chi, and what `authhttp` exposes so each stays thin.
2. **App-owned sessions**: the application keeps its cookie and session store, and tells tensile-auth who is signed in and how, on every request.
3. **Rate-limit refusals as 429**: one helper and the guide text.
4. **The agent recipe**: changes to `SKILL.md` and `llms.txt`, so a porting agent picks the right path.
5. **A phased plan**, with what a repeat port of opengist must show after each phase.

It builds on [MCP authorization for applications that already sign people in](mcp-existing-auth.md), whose `authhttp.Bridge` already turns an application's signed-in user into a short-lived session for one purpose: approving an OAuth grant.

## Evidence

The evidence is an automated port of [opengist](https://github.com/thomiceli/opengist), a public Go application on Echo with username and password sign-in, LDAP, four OAuth providers, passkeys, TOTP, and access tokens. A coding agent ported it to tensile-auth v0.5.0 and wrote down what it kept and why. The port found the following:

- **The recipe didn't fit.** The agent skipped `authroutes.Mount` on an `authhttp.Mux`, because it replaces the application's sign-in pages, routes, and session cookie. It called the factor packages (`passkey`, `totp`) from opengist's own Echo handlers instead.
- **Only the factors moved.** Passkeys and the choice of second factor moved to tensile-auth, and TOTP moved in part. Sessions, passwords, OAuth sign-in, account linking, and access tokens stayed in opengist's own code.
- **The port built its own app-owned session mode.** Every opengist sign-in also started a tensile-auth session. The port kept its token in the server-side opengist session, passed proofs it made itself (`MethodPassword` for a password or LDAP check, `MethodFederated` for OAuth, `MethodExternal` for an opengist recovery code), and revoked the session at sign-out. This took 2,155 added lines across 32 files. This design turns that glue into library code with stated rules.

The problems this design addresses:

| Problem | What the port hit | Part |
|---|---|---|
| Sessions and routing | `authhttp.SetCookie` always sets `Secure`, so the cookie never returns on plain-HTTP deployments; `authhttp` routes only through `net/http`'s `ServeMux`, not Echo; human sessions end after at most 90 days, and opengist's login lasts 1 year | 1, 2 |
| Linking | `BeginLink` and `Unlink` need a non-federated factor within 10 minutes; opengist links from any signed-in session | 2 |
| Tokens | `CreatePAT` needs a principal, which only an `authhttp` session provides | 2 |
| Passkeys as a second factor | No passkey ceremony limited to one user's credentials for the second-factor step; `passkey.Remove` can't see sign-in methods the application keeps, so the port deleted the last passkey through the store | 2 |
| Throttling | A limiter refusal is shown as a wrong-code page, with no 429 and no `Retry-After`. The limiter itself works: 16 of 25 wrong TOTP codes sent through `totp.Verify` were refused | 3 |

Out of scope, with their own designs to come: LDAP, username sign-in without an email address, GitLab and Gitea as plain OAuth 2.0 providers, raw ID token claims, importing Argon2id recovery codes and a recovery sign-in at full strength, and an application admin role.

## Principles

- **The application's sign-in is the root of trust, and the library says how much it trusts it.** The library records what the application asserts, labels it as asserted, and never treats it as stronger than a single factor.
- **What the library verifies, only the library can claim.** A passkey, TOTP, or recovery-code method comes only from the library's factor packages. An application can't assert it.
- **Freshness comes from the person, not the request.** The application reports when the person signed in. The library never replaces that time with "now".
- **One person's application session never acts as another's.** The library compares the application's user with its own session on every request, as `authhttp.Bridge` does.
- **Adapters translate; they don't decide.** Every rule lives in `authhttp` and the root package. An adapter only moves a request, a principal, and an error between a framework and `net/http`.
- **The root package stays dependency-free.** Each adapter is its own module.

## Part 1: Router adapters

### Where the adapters live

| Module | Package | Framework | Why a module of its own |
|---|---|---|---|
| `tensile.tools/auth/adapter/echo` | `authecho` | `github.com/labstack/echo` | Echo isn't `net/http`-shaped: handlers take `echo.Context` and return an error |
| `tensile.tools/auth/adapter/gin` | `authgin` | `github.com/gin-gonic/gin` | Gin's handlers take `*gin.Context`, and Gin has no `WrapMiddleware` |
| `tensile.tools/auth/adapter/chi` | `authchi` | `github.com/go-chi/chi/v5` | Chi is `net/http`-shaped, so the adapter is mostly route declarations and `Check` |

Each module has its own `go.mod`, so `tensile.tools/auth` never lists Echo, Gin, or Chi, and an application that uses one framework downloads none of the others. Each is tagged with the library's version, for example `adapter/echo/v0.6.0`, and `just ci` runs each module's tests.

### What each adapter provides

Every adapter offers the same four things, named in the framework's style:

```go
package authecho

// Middleware authenticates every request with authhttp.Middleware and the
// options given, including authhttp.WithAppSessions, and puts the
// principal in the request's context.
func Middleware(svc *auth.Service, opts ...authhttp.Option) echo.MiddlewareFunc

// Routes records each route's rule, so Check can refuse a route that
// declares none. Use it in place of an *echo.Group for the routes that
// tensile-auth protects.
type Routes struct{ /* the group, the rules */ }

func NewRoutes(g *echo.Group) *Routes
func (r *Routes) GET(path string, rule authhttp.Rule, h echo.HandlerFunc, m ...echo.MiddlewareFunc) *echo.Route
// POST, PUT, PATCH, DELETE, and Any, the same way.

// Mount serves an authhttp.Mux, such as one that authroutes.Mount filled,
// under its prefix, for example /auth/.
func Mount(e *echo.Echo, prefix string, mux *authhttp.Mux)

// Error writes err with authhttp.Error: problem JSON, 429 with
// Retry-After for a throttled request, and the challenge for a step-up.
func Error(c echo.Context, err error) error

// Check runs authhttp.CheckRoutes on every route registered through
// Routes and every route of mounted Muxes.
func Check(svc *auth.Service, routes ...*Routes) error
```

In a handler, the principal comes from the request context as everywhere else: `p, ok := auth.FromContext(c.Request().Context())`.

`authgin` and `authchi` have the same shape. `authchi.Routes` wraps a `chi.Router`, and Chi's own `Use` works with `authhttp.Middleware` unchanged.

### What `authhttp` must expose

The adapters stay under 300 lines each only if `authhttp` exposes the parts that the `Mux` keeps private today:

| Addition | Why |
|---|---|
| `CheckRoutes(svc *auth.Service, routes []Route, opts ...Option) error`, the body of `Mux.Check` | Adapters check their own routes with the same rules: an undeclared route, a weak route under the admin prefix, no client key, no limiter, and origins |
| `Route.Method` and `Route.Path`, next to `Pattern` | A framework's path syntax (`/repos/:id`) isn't a `ServeMux` pattern; the admin-prefix check needs the path alone |
| `Holder`, which carries a human session's token between requests (Part 2) | `SignIn`, `StepUp`, `SignOut`, and rotation write through the holder, so the same helpers work with a cookie or with the application's session |
| `Throttled(h http.Header, err error) (status int, wait time.Duration, ok bool)` (Part 3) | The adapter's `Error` and an application's own HTML pages map a refusal the same way |
| A documented promise that `Middleware`, `RequireNeed`, `Approvable`, and `Error` read only the request context and `http.ResponseWriter` | Wrapping them with `echo.WrapMiddleware` or a 10-line Gin shim is then correct by contract, not by accident |

The `Mux` stays the recommended router for a new application. `authroutes` keeps registering on a `Mux`; an application on another framework serves that `Mux` under `/auth/` with `Mount`, so the library's routes keep `ServeMux` patterns and `r.PathValue`.

### Tests

- `authecho: TestEchoRoutesEnforceTheirNeeds`, and the same for Gin and Chi: `authtest.Routes` runs against an Echo server whose routes were registered through `Routes`, with the same principals as for a `Mux`.
- `authecho: TestCheckRefusesUndeclaredRoutes`.
- `authecho: TestErrorMatchesAuthhttp`: for every error in the catalogue, `authecho.Error` writes the same status, headers, and body as `authhttp.Error`.

## Part 2: App-owned sessions

### What the application keeps

The application keeps its sign-in handlers, its session cookie and store, its session lifetime, and every sign-in method that tensile-auth doesn't verify: passwords it hashes, LDAP, and OAuth through its own library. On each request it tells tensile-auth who is signed in, when they signed in, and how.

tensile-auth keeps a session of its own behind the application's session, called an attached session. The application holds its token. The attached session is what passkeys, TOTP, step-up, elevation, approvals, personal access tokens, and the audit log work with.

### API

```go
package auth

// StartOptions gains Asserted.
type StartOptions struct {
	// ...
	// Asserted are the methods that the application checked itself in
	// this sign-in, such as a password it hashes, an LDAP bind, or a
	// sign-in through its own OAuth library. Only MethodPassword,
	// MethodFederated, and MethodExternal may be asserted. With Asserted,
	// AuthenticatedAt is required, and the session is never fresher than
	// it. authhttp.WithAppSessions sets both.
	Asserted []Method
	// ...
}

// Asserted returns the methods of p's session that the application
// asserted, as opposed to those a factor package verified.
func (p Principal) Asserted() []Method
```

```go
package authhttp

// AppSignIn is the application's record of the current sign-in, as the
// application reports it on each request.
type AppSignIn struct {
	// User is the signed-in user. Required.
	User auth.UserID
	// At is when the person signed in to the application. Required. Not
	// when the application last saw them, and not when it renewed its
	// cookie.
	At time.Time
	// Methods are what the application checked in that sign-in:
	// auth.MethodPassword, auth.MethodFederated, or auth.MethodExternal.
	// Required.
	Methods []auth.Method
	// Scopes the attached session holds.
	Scopes []string
}

// Holder carries a human session's token between requests.
type Holder interface {
	// Token returns the token held for r, or "".
	Token(r *http.Request) (string, error)
	// Hold stores t for r's browser until expires.
	Hold(w http.ResponseWriter, r *http.Request, t auth.Token, expires time.Time) error
	// Release forgets the token held for r.
	Release(w http.ResponseWriter, r *http.Request) error
}

// CookieHolder holds the token in the __Host-session cookie. It is the
// default, and keeps invariant 13.
func CookieHolder() Holder

// WithAppSessions makes the middleware follow the application's own
// sign-in. current reports the application's signed-in user for r, or
// false. h holds the attached session's token, for example in the
// application's server-side session.
func WithAppSessions(current func(*http.Request) (AppSignIn, bool), h Holder) Option

// Release revokes the attached session for r and forgets its token. Call
// it from the application's sign-out handler.
func Release(w http.ResponseWriter, r *http.Request, svc *auth.Service) error
```

opengist, on Echo, with its `gorilla/sessions` store:

```go
e.Use(authecho.Middleware(svc,
	authhttp.WithClientIP(trusted...),
	authhttp.WithAppSessions(currentSignIn, gorillaHolder{store}),
))

func currentSignIn(r *http.Request) (authhttp.AppSignIn, bool) {
	s, _ := store.Get(r, "session")
	id, ok := s.Values["user"].(uint)
	if !ok {
		return authhttp.AppSignIn{}, false
	}
	return authhttp.AppSignIn{
		User:    auth.UserID(strconv.FormatUint(uint64(id), 10)),
		At:      s.Values["signed_in_at"].(time.Time),
		Methods: []auth.Method{s.Values["method"].(auth.Method)},
	}, true
}
```

`authhttp.Bridge` becomes `WithAppSessions` with a fixed strength: its sessions start with `Bridged` instead of `Asserted`, and hold their token in `CookieHolder` under `__Host-bridge`. Its behaviour and invariants 167 to 174 don't change.

### What the middleware does on each request

1. **Bearer tokens.** A request with an `Authorization` header is authenticated as today, as a personal access token, an OAuth token, or an agent. `current` isn't called, and the held token isn't read. An attached session's token is refused as a bearer token, so a copied token can't call the API as the person.
2. **No application user.** When `current` reports false, the middleware revokes the attached session whose token `Holder.Token` returns, if any, calls `Holder.Release`, and passes the request on without a principal.
3. **Unsafe requests.** A request with a method other than `GET`, `HEAD`, or `OPTIONS` must pass `http.CrossOriginProtection`, or it gets 403.
4. **Reuse.** It reuses the held session only when all of these hold:
   - it is a human session started with `Asserted`;
   - its user is the application's user;
   - its `AuthenticatedAt` isn't before the application's `At`, so a new sign-in to the application starts a new session;
   - its scopes equal `Scopes`, compared as sets.

   A session that fails any check is revoked, and the token released, before anything else happens. A store error is a 503, never "signed out" and never "reuse it anyway".
5. **Start.** Without a session to reuse, it calls `StartSession` with `Asserted: Methods`, `AuthenticatedAt: At`, and `Scopes`, and calls `Holder.Hold` with the new token.
6. **Expiry.** An attached session ends at the policy's `HumanIdle` or `HumanMax`, as every human session does. The next request then starts a new one from the same `AppSignIn`, with the same `At`. The application's 1-year login keeps working; only freshness decays, as it should.
7. **Rotation and step-up.** `authhttp.StepUp` and `WithRotation` call `Holder.Hold` with the new token.

Times are compared at a precision of 1 second, as in the bridge.

### How strong an attached session is

An attached session is a human session whose methods are the asserted methods, plus any method a factor package proved by step-up.

| Question | Answer |
|---|---|
| Assurance from asserted methods alone | At most `AssuranceSingle`. `MethodPassword` follows the existing rule: on an account with a passkey or a confirmed TOTP factor, a session whose strongest method is a password is never fresh |
| Fresh | Only within the need's window of `At`, or of a later library-verified step-up. A session whose asserted methods are only `MethodFederated` is never fresh, as today |
| `AssuranceMulti`, needed by admin routes | Only after a passkey, or after TOTP together with another method. The application's sign-in alone never reaches it |
| Step up with a passkey or TOTP | Yes, through `authhttp.StepUp`. The session then holds the verified method too, and the audit event records both |
| Create a personal access token | Yes, when the need is met: `NeedCreatePAT` with the asserted sign-in, or after step-up |
| Delegate, create, or claim an agent; approve an agent's action | Yes, under the same needs as any human session. An approval needs a passkey assertion, so the asserted sign-in alone never approves |
| Link an identity | With a fresh `MethodPassword` or `MethodExternal` sign-in, or after a step-up. A session whose only method is `MethodFederated` still can't link: linking from a federated session is how account takeover through a provider happens. See [open decisions](#open-decisions) |
| Remove a passkey when the application has other sign-in methods | `passkey.Config.OtherSignIn`, below, tells `Remove` about them, so `Remove` works without the store |

### Factor-package changes

Two additions fix passkeys as a second factor:

```go
package passkey

// BeginSecondFactor starts a sign-in limited to the passkeys of first's
// user, for a second-factor step after the application's own first
// factor. The options list the user's credentials in allowCredentials.
func (p *Passkeys) BeginSecondFactor(ctx context.Context, first auth.Proof) ([]byte, error)

// FinishSecondFactor checks the assertion against first's user only.
func (p *Passkeys) FinishSecondFactor(ctx context.Context, first auth.Proof, response []byte) (auth.Proof, error)

type Config struct {
	// ...
	// OtherSignIn reports whether the user can sign in without
	// tensile-auth's factors, for example with a password the
	// application keeps. Remove then allows removing the last passkey.
	// Nil means no.
	OtherSignIn func(context.Context, auth.UserID) (bool, error)
}
```

`BeginSecondFactor` reveals the user's credential IDs only after a first factor, as `totp.Verify(first, code)` checks a code only after one. The first proof must be at most `auth.MaxProofAge` old.

### What the application must promise

The library can't check these. `docs/guide.md` lists them, and the skill repeats them:

1. **`current` reads only the application's own authenticated session**: never a header, a query parameter, a form field, or anything the library set.
2. **`At` is the time of the sign-in**: not the last request, and not the time the application renewed or extended its cookie.
3. **`Methods` are what the person passed in that sign-in.** A password check or an LDAP bind is `MethodPassword`. A sign-in through the application's own OAuth library is `MethodFederated`. A factor the application verifies itself, such as its own recovery codes, is `MethodExternal`. Never an email link or an SMS code.
4. **`current` returns false for any request that the application didn't authenticate with the person's browser session**: its own API tokens, HTTP Basic for git, and webhooks.
5. **The holder keeps the token where the browser's scripts can't read it**: in a server-side session, or in an encrypted, `HttpOnly` cookie.
6. **Sign-out calls `authhttp.Release`.** A password change or "sign out other devices" calls `svc.RevokeOthers`.
7. **The application renews its session ID at sign-in**, so a fixed session can't inherit an attached session.

### Invariants

Each becomes a row in the table in `docs/ARCHITECTURE.md` when its pull request lands, after the last number in use.

| Invariant | Test |
|---|---|
| **Freshness.** An attached session is never fresher than the application's `At`, except after a step-up with a library-verified proof; an `At` in the future is refused | `TestAttachedSessionsKeepTheAppsTime` |
| **Freshness.** An attached session that expires restarts with the application's `At`, never with the time of the restart | `authhttp: TestExpiredAttachedSessionKeepsTheAppsTime` |
| **Human presence.** An attached session's token is refused as a bearer token, and a request with an `Authorization` header never gets an attached session | `authhttp: TestMiddlewareRefusesAttachedTokensAsBearer` |
| **Human presence.** A change of the application's user, or its sign-out, revokes the attached session before any handler runs | `authhttp: TestAttachFollowsTheAppUser` |
| **Human presence.** A change of the application's scopes for the user revokes the attached session and starts one with the current scopes | `authhttp: TestAttachFollowsTheAppScopes` |
| **Provenance.** Only `MethodPassword`, `MethodFederated`, and `MethodExternal` can be asserted; `StartSession` refuses any other | `TestOnlyAppMethodsCanBeAsserted` |
| **Provenance.** A proof with `MethodPasskey`, `MethodTOTP`, or `MethodRecovery` that a factor package didn't make is refused by `StartSession`, `StepUp`, and `Elevate` | `TestLibraryMethodsNeedLibraryProofs` |
| **Provenance.** Asserted methods alone never meet `AssuranceMulti` | `TestAssertedMethodsAreAtMostSingle` |
| **Provenance.** Every `session_started` and `session_stepped_up` event records which methods were asserted and which were verified | `TestAuditRecordsAssertedMethods` |
| **Availability.** A store failure while reading or starting an attached session is 503, never anonymous | `authhttp: TestAttachStoreOutageIs503` |
| A second-factor passkey ceremony accepts only the first proof's user's credentials | `passkey: TestSecondFactorIsLimitedToTheUser` |
| Unsafe cross-origin requests through the attached middleware get 403 | `authhttp: TestAttachRefusesCrossOriginPosts` |

The second provenance invariant needs factor packages to mark their proofs. `auth.Runtime` gains a method that a factor package calls to make a proof with an unexported mark. A `Proof` that an application writes as a literal has no mark.

### Threats

| Threat | Mitigation | Test |
|---|---|---|
| User confusion: Alice signs out and Bob signs in on the same browser, and Alice's attached session serves Bob | The user is compared on every request; a mismatch revokes first | `authhttp: TestAttachFollowsTheAppUser` |
| An application claims a passkey it never checked, so a password session reaches `AssuranceMulti` | Passkey, TOTP, and recovery methods need a marked proof | `TestLibraryMethodsNeedLibraryProofs` |
| A long-lived application cookie creates a personal access token months after sign-in | Freshness uses `At`, which the library never replaces | `TestAttachedSessionsKeepTheAppsTime` |
| A copied held token calls the API | Attached tokens are refused as bearer tokens | `authhttp: TestMiddlewareRefusesAttachedTokensAsBearer` |
| An application API token is reported as a person and approves an action | Promise 4, and an approval needs a passkey assertion whatever the session | `passkey: TestApprovalBindsOneTapToOneAction` |
| The holder leaks the token to scripts | Promise 5; `CookieHolder` keeps invariant 13 | `authhttp: TestCookieAttributes` |

## Part 3: Rate-limit refusals as 429

`authhttp.Error` already writes 429 with `Retry-After` for `ErrThrottled`. An application that renders its own HTML pages, as opengist does, doesn't call it. One helper serves both:

```go
package authhttp

// Throttled reports whether err is a limiter refusal. If it is, Throttled
// sets Retry-After on h, in whole seconds rounded up and at least 1, sets
// Cache-Control: no-store, and returns 429 and the wait. Render your page
// with that status.
func Throttled(h http.Header, err error) (status int, wait time.Duration, ok bool)
```

```go
proof, err := t.Verify(ctx, first, code)
if status, wait, ok := authhttp.Throttled(c.Response().Header(), err); ok {
	return c.Render(status, "mfa", mfaPage{Wait: wait})
}
```

`WriteProblem` and each adapter's `Error` call `Throttled`, so every path agrees.

### Guide text

This goes in `docs/guide.md`, in a section titled "Show a throttled attempt", and a shorter form in the skill:

> When too many attempts come from one client, every sign-in and factor call returns an error that matches `auth.ErrThrottled`, and `auth.RetryAfter(err)` is how long to wait. Don't show it as a wrong code or a wrong password: the person would try again at once and be refused again. Answer with status 429 and a `Retry-After` header, and tell the person how long to wait. If you write errors with `authhttp.Error`, it does both. If you render your own page, call `authhttp.Throttled(w.Header(), err)` first, and render with the status it returns.

`docs/errors.md` adds the same advice to the `throttled` entry.

### Test

`authhttp: TestThrottledSetsRetryAfter` checks the status, the rounding, the minimum of 1 second, and that a non-throttled error leaves the header untouched.

## Part 4: The agent recipe

A porting agent reads `llms.txt` first. Both `llms.txt` and the skill open with the recipe for a new application, so an agent porting an existing one reads instructions it must then disobey. That is how the opengist port ended up hand-writing an app-owned session mode.

### `llms.txt`

The first paragraph becomes a fork:

> First decide which path fits. If the application has no sign-in yet, follow the skill's recipe for a new application. If it already signs people in (it has a login handler, a session cookie or session middleware, or a users table with password hashes), follow "Add to an application that already signs people in": keep its login and sessions, and add `authhttp.WithAppSessions`. Don't replace its sign-in with `authroutes.Mount`.

"Rules agents get wrong" gains two rules:

- An application's own sign-in is asserted as `MethodPassword`, `MethodFederated`, or `MethodExternal`, with the time the person signed in, never the time of the request.
- Show `auth.ErrThrottled` as 429 with `Retry-After`, never as a wrong code.

### `SKILL.md`

1. **The description** adds the trigger: "or when the app already has its own login, sessions, or router (Echo, Gin, or Chi) and the user wants passkeys, TOTP, step-up, tokens, or agent approvals added to it."
2. **A decision table** comes before the recipe:

   | The application | Follow |
   |---|---|
   | Has no sign-in | Recipe: working sign-in |
   | Signs people in with its own login and session, on `net/http`, Echo, Gin, or Chi | Recipe: add to an application that already signs people in |
   | Is written in another language | Not a Go app? Run the server and use the SDK |

3. **A second recipe**, "Add to an application that already signs people in", compiled in CI like the first, with these steps:
   1. Add the module and the adapter module for the router.
   2. Build the service with a limiter and the audit key, as in the first recipe.
   3. Add the middleware with `WithAppSessions`. Record `At` and the method at each of the application's sign-ins.
   4. Replace the application's passkey and TOTP code with the factor packages: `passkey.BeginSecondFactor` after the application's first factor, and `totp.Verify`.
   5. Declare each route that uses the library through the adapter's `Routes`, and call `Check` at start.
   6. Call `authhttp.Release` at sign-out.
   7. Map errors: the adapter's `Error` for JSON routes, and `authhttp.Throttled` before rendering a page.
   8. Verify: `go vet ./...`, `Check` passes, a password sign-in followed by a TOTP code works, a wrong code after the limiter's limit (10 a minute per client by default) gets 429 with `Retry-After`, and a second user's request never sees the first user's principal.
4. **"Don't" gains four rules:**
   - Don't replace an application's working login with `authroutes.Mount` to add a second factor.
   - Don't keep a tensile-auth token in your own code: let the holder carry it.
   - Don't assert `MethodPasskey` or `MethodTOTP`.
   - Don't call the store directly to remove a passkey: set `passkey.Config.OtherSignIn`.

`examples/existingapp`, an Echo application with its own password sign-in and `gorilla/sessions`, is the second recipe as a running app, and a test signs in, steps up with a virtual authenticator, creates a token, and checks the 429.

## Part 5: Phased plan

Each step is one pull request that passes `just ci`. After each phase, an agent ports opengist again with the same instructions, and the result is compared with the first port: only the factors moved, and 2,155 lines were added.

| Phase | Pull requests | What the opengist re-run must show |
|---|---|---|
| 1. Throttling | `authhttp.Throttled`, used by `WriteProblem`; the guide and `docs/errors.md` text; the `llms.txt` and skill rules | The TOTP form answers 429 with `Retry-After` after the limit, and a TOTP brute-force attempt stops at the limiter. Nothing else changes |
| 2. App-owned sessions | (a) Marked proofs and `StartOptions.Asserted`, with `Principal.Asserted` and the audit fields. (b) `Holder`, `CookieHolder`, and `StepUp`, `SignOut`, and rotation through it. (c) `WithAppSessions` and `Release`, with `Bridge` rebuilt on them. (d) `passkey.BeginSecondFactor`, `FinishSecondFactor`, and `Config.OtherSignIn` | The port has no hand-written session glue (`internal/web/context/tensile.go` is gone); the second-factor passkey prompt lists only the user's credentials; no store calls in the port; new access tokens come from `CreatePAT`. Existing `og_` tokens stay in opengist until token import exists |
| 3. Adapters | (a) `CheckRoutes` and `Route.Method` and `Route.Path`. (b) `authecho`. (c) `authchi`. (d) `authgin` | The port uses `authecho`, declares a rule for every route it protects, and calls `authecho.Check` at start. Added lines fall below half of the first port's 2,155 |
| 4. The recipe | The second recipe in `SKILL.md`, the `llms.txt` fork, and `examples/existingapp` with its test | The agent follows the second recipe without being told to, and its notes name it. tensile-auth also serves TOTP, new access tokens, and linking for password sessions; opengist keeps its sessions by design |

Phase 1 doesn't depend on the others and ships first. Phase 2's pull requests land in order. Phase 3 can start after phase 2(b). Phase 4 lands last, because the recipe must compile against the real API.

## Rejected options

| Option | Why not |
|---|---|
| Let the library verify the application's own sign-in through a callback | The library can't inspect a password hash it doesn't own or an LDAP bind; a callback would only move the assertion |
| Keep no tensile-auth session, and build a principal on each request from the application's record | Step-up, rotation, revocation, delegation, and the audit log's session IDs all need a stored session |
| Find the attached session by a hash of the application's session ID, so the application holds nothing | It needs a new store index and lookup in every store, and `storetest` cases; the holder needs neither |
| A non-`Secure` cookie option for plain-HTTP deployments | Browsers run WebAuthn only in a secure context, so passkeys fail there anyway; with app-owned sessions the library sets no cookie, so the application's cookie policy applies |
| Adapters as packages in the main module | Every application would list Echo, Gin, and Chi in its module graph and `go.sum` |
| Let asserted methods reach `AssuranceMulti` when the application says it checked two factors | The library can't check the claim, and admin routes rely on `AssuranceMulti` meaning a factor the library verified |

## Open decisions

These need the owner's call before the matching phase starts:

1. **Marked proofs break callers that build factor proofs as literals.** Tests and importers that write `auth.Proof{Method: auth.MethodPasskey}` stop working. The alternative keeps proofs unmarked and only labels asserted methods in the audit log, which drops the second provenance invariant. Recommendation: mark them before v1.0.
2. **Linking from a federated session.** Keep the refusal, or accept a federated proof from a sign-in that forced re-authentication (`max_age=0`, with `auth_time` checked) as fresh for linking only. Recommendation: keep the refusal until a second application needs it.
3. **One middleware or two.** `Bridge` rebuilt on `WithAppSessions` with a fixed bridged strength, or kept as it is beside it. Recommendation: rebuild, so the per-request rules exist once.
4. **`Mux.Check` and plain HTTP.** With `WithAppSessions` and no passkey routes, should `Check` accept an `http://` origin other than localhost? Recommendation: yes, with TOTP and tokens only, and a log line at start that passkeys need HTTPS.
5. **Undeclared routes in adapters.** `Check` covers only routes registered through the adapter's `Routes`. Should it also list the framework's other routes, so an application adopts route by route but sees what's left? Recommendation: list them in the error's detail without failing.

## What would change these decisions

- **A second application** that ports cleanly with the first recipe would lower the priority of adapters other than Echo.
- **Applications that assert methods falsely** in a real integration would make marked proofs and the assurance cap stricter: for example, asserted sessions limited to `AssuranceRecovering`.
- **Applications that store the token in a readable cookie** despite promise 5 would move the holder into the library, keyed by a hash of the application's session ID.
