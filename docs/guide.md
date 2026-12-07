# Integration guide

This guide takes an app from nothing to passkeys, email and passwords, recovery, TOTP, step-up, tokens, and agents. Each section builds on the one before. The goal is a sign-in that works within 15 minutes of `go get`.

Throughout, `ctx` is a request context, and errors go to the client with `authhttp.Error(w, r, err)`, which writes the RFC 9457 problem from `auth.Describe`. The full list of codes is in the [error catalog](errors.md).

## 1. Create the service

```go
db, _ := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
if err := pgstore.Migrate(ctx, db); err != nil {
	log.Fatal(err)
}
store := pgstore.New(db)

limiter, _ := ratelimit.New(pgstore.NewRateLimits(db), ratelimit.DefaultRules())
svc, err := auth.New(store, auth.WithLimiter(limiter), auth.WithLogger(slog.Default()))
if err != nil {
	log.Fatal(err) // a setup error: its message names the field and the fix
}
go svc.Run(ctx) // ctx lives as long as the server
```

For tests, use `memstore.New()` and `ratelimit.NewMemory()`. For a small install, `sqlitestore.Open(ctx, "auth.db")` keeps everything in one SQLite file. It uses the `ncruces/go-sqlite3` driver, registered as `sqlite3`. An application that also uses `modernc.org/sqlite`, registered as `sqlite`, works, but must use `sqlitestore.DSN` only for the store's own database, opened with the `sqlite3` driver.

- **Run `svc.Run`.** Start it once per server, in its own goroutine, for as long as the service runs. Once a minute, it seals new audit events into the hash chain, writes failure summaries, and deletes unclaimed agents past their deadline. Until an event is sealed, a change to it, or its deletion, is undetectable: `svc.VerifyAudit` covers only sealed events. `svc.UnsealedAudit` counts the events that aren't sealed, and the admin API's chain status reports it as `unsealed`.
- **Log.** `auth.WithLogger` sets the logger for the service and, unless you pass `authhttp.WithLogger`, for `authhttp`: every 500 that `authhttp.Error` writes logs its error there. Without a logger, those errors are discarded.
- **Setup errors.** Errors from `auth.New`, `passkey.New`, `password.New`, and `mux.Check` name the field and the fix. Log them as they are and stop. Never pass them to `auth.Describe`, which is for request errors and turns most of them into a bare `internal` problem.

## 2. Declare every route

Use `authhttp.Mux`. Every route declares `authhttp.Public` or a need, and `Check` refuses to start when something would weaken security: a route without a rule, an admin route below a multi-factor human, no client key, no limiter, an `http://` origin, or dev tools outside localhost.

```go
mux := authhttp.NewMux(svc,
	authhttp.WithClientIP(netip.MustParsePrefix("10.0.0.0/8")), // your load balancers
	authhttp.WithOrigins("https://tensile.example"),
	authhttp.WithAdminPrefix("/admin/"),
	authhttp.WithRotation(15*time.Minute),
	authhttp.WithFreshHeader(10*time.Minute),
	authhttp.WithStepUpURL("/auth/passkey/step-up/begin"),
)
mux.HandleFunc("GET /{$}", authhttp.Public, home)
mux.HandleFunc("GET /repos/{id}", authhttp.Need(auth.Need{Scopes: []string{"repo:read"}}), showRepo)
mux.HandleFunc("DELETE /repos/{id}", authhttp.Need(auth.Need{Assurance: auth.AssuranceMulti, Within: 10 * time.Minute, Human: true}), deleteRepo)
if err := mux.Check(); err != nil {
	log.Fatal(err) // names every problem and its fix
}
```

In CI, `authtest.Routes(t, mux)` calls every route as an anonymous caller, a recovery-mode session, a stale session, and an agent without scopes, and fails on any 2xx the route's need excludes. It checks that each route enforces the need it declares, not that the need is right: it can't catch a need that is too loose, it skips `Public` routes, and it can't see what a handler checks itself. Your own route tests catch those: call each sensitive route as the principal it must refuse, such as an agent or another user. To review `Public` routes, compare `authtest.PublicRoutes(mux)` with the list you expect.

## The one-call setup

To get every sign-in route the browser client calls, mount them all at once, then skip to [the browser client](#10-the-browser-client):

```go
authroutes.Mount(mux, authroutes.Config{Passkeys: pk, Passwords: pw, TOTP: twoFactor, Recovery: codes})
```

Email and password sign-in is on unless you turn it off: `Mount` panics unless exactly one of `Config.Passwords` and `Config.PasskeyOnly` is set. To serve passkeys only, set `PasskeyOnly: true`. `Config.NewUser` creates the account row for a passkey sign-up and returns its ID; store that ID in your user row, for example as its primary key, because every session's `Principal.User` is that ID. `Config.Scopes` gives new sessions their scopes. The sections below show what the routes do, for apps that write their own.

## 3. Passkeys

```go
pk, _ := passkey.New(svc, store, passkey.Config{
	RPID: "tensile.example", RPName: "Example", Origins: []string{"https://tensile.example"},
})
```

Sign-up starts with an app-chosen binding, such as a random value in a short-lived cookie, and carries the form's data in `State`:

```go
opts, err := pk.BeginFirstRegistration(ctx, userID, passkey.User{Name: email, Label: "This device", State: formJSON}, binding)
// …the browser client runs the ceremony and posts the credential…
cred, proof, err := pk.FinishRegistration(ctx, binding, body)
res, err := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{Scopes: scopes}) // cred.State is formJSON
```

Sign-in is usernameless:

```go
opts, err := pk.BeginLogin(ctx, passkey.LoginOptions{Conditional: autofill})
proof, err := pk.FinishLogin(ctx, body)
res, err := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{Scopes: scopesFor(proof.User)})
```

`authhttp.SignIn` sets the session cookie, with the device label ("Chrome on macOS") and user agent from the request. A passkey needs nothing more.

## Email and passwords

The password package needs an audit key on the service: create it with `auth.WithAuditKey(key)`, where `key` is at least 32 random bytes from your secret store, for example from `openssl rand -hex 32`. The key turns each address into a label in the audit log and a rate-limit key, so neither reveals the address, even to someone who has the log and a list of candidate addresses. Keep the key for the life of the audit log: a new key gives every address a new label.

```go
pw, err := password.New(svc, store, password.Config{
	Mailer: password.MailerFunc(func(ctx context.Context, m password.Message) error {
		// Return at once; don't wait for delivery. Show the typed code in
		// large type, how long it works, and then the link.
		return queue.Enqueue(ctx, m.Kind, m.To, m.Code.Reveal(), m.ValidFor(), m.Link.Reveal())
	}),
	Links: password.Links{ // pages that post the code on a click; authroutes serves them
		Confirm: "https://app.example.com/auth/password/confirm",
		Reset:   "https://app.example.com/auth/password/reset",
	},
	NewUser: func(ctx context.Context, n password.NewUser) (auth.UserID, error) {
		// A new account, never an existing one. Store the returned ID in
		// the row: sessions name the user by it.
		return accounts.Create(ctx, n.Address)
	},
	ContextWords: []string{"tensile"},
})
```

`New` refuses a service without a limiter. The defaults follow OWASP ASVS 5.0 and NIST SP 800-63B-4: Argon2id at the OWASP minimum, a 15-character minimum and a 256-character maximum, no composition rules, no expiry, 10,000 common passwords refused, and the address and `ContextWords` don't count toward the minimum. To also refuse breached passwords, set `Breached` to a `pwned.New(pwned.Options{})` checker; it sends 5 characters of a SHA-1 to the Have I Been Pwned range API.

- **Sign-up.** `SignUp` answers nil for every address and sends one message: with `VerifyFirst`, the default, a link that creates the account when it is opened in the same browser or with the chosen password. Build links with the code in the URL fragment, for example `https://tensile.example/confirm#code=…`, and redeem them with `Confirm`, or the client's `confirmEmail()`, which reads the code from the fragment. `confirmEmail` takes an object: to pass the code yourself, call `confirmEmail({code})`, not `confirmEmail(code)`.
- **Sign-in.** `SignIn` returns a proof for `authhttp.SignIn`, which asks for TOTP when the account has it. Every failure is the same `factor_rejected`: show one message, such as "That email address or password isn't right." Store `SignedIn.Device` in the `__Host-known` cookie and pass it back, so an attacker who floods one address can't slow its owner down.
- **Strength.** A password alone is single-factor. On an account with a passkey or confirmed TOTP, a session that signed in with only a password is never fresh, and `Verify` can't step it up, so a phished password can't change factors, create tokens, or end other sessions.
- **Reset.** `Forgot` answers nil for every address and sends a code only to a verified address. `Reset` ends every session, starts none, and keeps every other factor; `ResetOptions.KeepTokens` keeps personal access tokens and OAuth grants. `StartReset` is for an administrator, who never sees the code.
- **Settings.** `Change`, `Add`, `Remove`, and `ChangeEmail` need a session that authenticated within 10 minutes; `Change` also needs the current password. An address changes only when the new one is confirmed, and the old one is told.
- **Pages.** Use `<input type="password">` and allow paste, so password managers work. The library sends no mail: your mailer does, and it never sees a password.

An account whose address isn't confirmed can't create, claim, or delegate to agents (`email_unverified`). An account without an address, such as a passkey-only account, is unaffected.

## 4. Second factors and pending sign-ins

When the account has TOTP and the first proof isn't a passkey, `SignIn` doesn't start a session yet: it sets a pending cookie and returns `res.Needs == [totp]`. Ask for the code, then finish:

```go
proof, err := twoFactor.Verify(ctx, res.First, code) // twoFactor is your *totp.TOTP; // res.First from SignIn, kept in your page state
p, err := authhttp.CompleteSignIn(w, r, svc, proof)
```

A reused code answers `code_reused` with the seconds until the next one, and doesn't count toward the 100-failure lockout. Enrolling TOTP returns a proof from `Confirm`, so finishing enrolment can also step the session up.

## 5. Recovery

`recovery.Codes.Generate` returns 10 codes to show once. To sign in with one, check it without spending it, then sign in as usual:

```go
proof, err := codes.Check(ctx, typed)
res, err := authhttp.SignIn(w, r, svc, proof, auth.StartOptions{})
```

The code is spent only when the session starts, so leaving at the TOTP prompt keeps it. The session is in recovery mode: it can add a passkey and make new recovery codes, and every other sensitive operation answers `stronger_factor_required` with the fix "Add a passkey". For an hour (`auth.WithRecoveryHold`), the whole account can't create tokens, approve apps, or claim agents.

Show `svc.RecoverySignIns(ctx, user)` on the person's other devices with a "That wasn't me" button that calls `svc.UndoRecovery(ctx, principal, session)`. It revokes everything created since the recovery, removes new factors, deletes the remaining codes, and lifts the hold.

## 6. Refusals and challenges

Declare what an operation needs, and let the library decide, enforce, audit, and explain:

```go
need := auth.Need{Action: "secrets.edit", Assurance: auth.AssuranceMulti, Within: 10 * time.Minute, Human: true}
if err := svc.Require(ctx, principal, need); err != nil {
	authhttp.Error(w, r, err) // 403 with a challenge
	return
}
```

The challenge names the need and lists only the factors this account has that would meet it:

```json
{"code": "step_up_required", "title": "Confirm it's you", "fix": "Confirm it's you with a passkey, then try again.",
 "challenge": {"action": "secrets.edit", "assurance": "multi", "within_seconds": 600, "human": true, "satisfy_with": ["passkey"]}}
```

`auth.WithNeeds` tightens any need by its action, the library's own included, and never loosens one. `svc.Meets` checks without recording, to decide what to show.

`Describe` and `authhttp.Error` are for errors from serving a request. Don't pass them setup errors, such as those from `passkey.New` or `mux.Check`: log those as they are.

To confirm once for one purpose only, step up with `svc.Elevate(ctx, principal, auth.For("secrets.edit", "repo:acme/api:prod"), proof)` and give the need a `Purpose`. A plain step-up doesn't count for it, and the elevation doesn't count for anything else.

## 7. Sessions people can read

- `svc.SessionTree(ctx, user)` returns each device with the agents and tokens delegated from it, for a "Where you're signed in" page.
- `svc.RevokeOwn(ctx, principal, id)` and `svc.RevokeOwnAgent` end one of the person's own sessions or agents; `svc.RevokeOthers` signs out every other device.
- `pk.Rename` relabels a passkey, and `pk.AcceptedCredentials` feeds the browser client's password-manager sync.

### Session kinds

`GET /auth/sessions`, which the browser client's `sessions()` and `<tensile-sessions>` read, names each session's kind for the person. The app API under `/v1/`, which the SDK's principals and session trees come from, uses the library's names:

| `/auth/sessions` | `/v1/` | The session |
|---|---|---|
| `device` | `human` | A person's sign-in on one browser or device |
| `agent` | `agent` | An agent's session, delegated from the session above it in the tree |
| `token` | `pat` | A personal access token |
| `app` | `oauth` | An OAuth access token; `client` names the OAuth client |
| `app` | `oauth_refresh` | The refresh session of an OAuth grant that has refresh tokens; `client` names the OAuth client. It never authenticates a request. It is the grant's root, and the grant's `app` access tokens are its children |
| `other` | Not reported | A kind that a later release adds. Show it as a generic session |

### OAuth grants

An OAuth grant, such as an MCP client's connection, isn't tied to the browser session that approved it: signing out of that browser, or that session expiring, leaves the grant working. A grant ends when one of these happens:

- **It expires.** A grant lives at most 366 days under every built-in preset.
- **It goes unused.** A grant ends after 90 days without use under every built-in preset.
- **The person revokes it.** On the account page, `<tensile-sessions>` revokes a row and everything under it, as `revokeSession(id)` and `svc.RevokeOwn` do. Revoke the grant's root: the `other` row of a grant with refresh tokens, or the `app` row of one without. Revoking only an `app` row under an `other` row ends that access token, and the client gets another with its refresh token.
- **The person signs out everywhere else.** "Sign out other devices", that is `signOutOthers()` or `svc.RevokeOthers`, revokes every OAuth grant, every personal access token, and every other device.
- **An administrator signs the person out.** `svc.RevokeUser`, or `POST /admin/v1/users/{user}/revoke` on the server, revokes every session of the user, grants included.

### Device-bound sessions

Device Bound Session Credentials (DBSC) are opt-in. To turn them on, set `authroutes.Config.DeviceBound`. In browsers that support DBSC, the session is bound to a key in the device's hardware, the cookie lives 10 minutes, and the browser renews it by proving the key, so a stolen cookie stops working within minutes. Other browsers keep a plain cookie, and nothing changes for them.

Turning DBSC off again signs no one out. `authroutes` keeps the refresh route, and each bound browser proves its key one last time and gets a plain cookie for the rest of its session.

Without `authroutes`, pass `authhttp.WithDeviceBound(prefix, lifetime)` and serve `authhttp.DeviceBound(svc)` at that prefix, with refresh public. To turn it off, replace the option with `authhttp.WithDeviceBoundRetired(prefix, lifetime)` and keep the route until the longest session has expired. Removing both signs out every bound browser within 10 minutes.

## 8. Tokens and agents

```go
pat, _, err := svc.CreatePAT(ctx, principal, auth.PATSpec{Name: "CI deploys", Scopes: []string{"repo:read"}})
agent, err := svc.CreateAgent(ctx, principal, auth.AgentSpec{Name: "Claude Code", Scopes: []string{"repo:read"}})
tok, _, err := svc.Delegate(ctx, principal, auth.DelegateSpec{Agent: agent.ID, Name: "Claude Code, task 14"})
```

`Delegate` gives the token only scopes that both the parent and the agent's `AgentSpec.Scopes` allow; asking for more is `scope_exceeded`.

> **An agent's `Principal.User` is the human it acts for.** A scope check alone lets the agent do anything its human can within those scopes. In every handler that uses the user's identity for something only the person should do, such as accepting an invitation, creating an account-level resource like an API key or a household, or listing everything the person has, refuse agents: declare the route with a need that has `Human: true`, or check `p.IsAgent()` in the handler.
>
> ```go
> mux.HandleFunc("POST /invites/{id}/accept", authhttp.Need(auth.Need{Human: true}), acceptInvite)
>
> // Or, in a handler that agents may call for other things:
> p, _ := auth.FromContext(r.Context())
> if p.IsAgent() {
> 	// Require records the refusal and answers human_required.
> 	authhttp.Error(w, r, svc.Require(r.Context(), p, auth.Need{Action: "household.create", Human: true}))
> 	return
> }
> ```

[`examples/agents`](../examples/agents/README.md) creates an agent for one household, delegates its token from the person's session, refuses it in every handler that only people may call, and revokes it with `svc.RevokeOwnAgent`.

To let agents sign themselves up, pass `auth.WithSignup(auth.SignupPolicy{...})`. An unclaimed agent holds only `SignupPolicy.Scopes`, its sandbox, until a person claims it. Your app serves three routes:

1. **Sign-up**, `authhttp.Public`: call `svc.RegisterAgent`. Return the agent's token, a claim link, and the four pairing words from `auth.PairingWords(code)`. An empty agent type is stored as `unknown`.
2. **The claim page**, for a signed-in person: show `svc.PeekClaim(ctx, principal, code)`, with the same pairing words, then call `svc.ClaimAgent` with the scopes the person grants. Claiming needs a multi-factor sign-in from the last 10 minutes.
3. **Pickup**, `authhttp.Public`: the agent sends its old token in the request body, and the route calls `svc.CollectClaimWait`. The old token can't go in an `Authorization` header: the claim revoked it, so the mux refuses it before your handler runs.

`ratelimit.DefaultRules` allows each client 5 sign-ups an hour. [`docs/design/agent-signup.md`](design/agent-signup.md), in the library repository, covers the claim window, quotas, expiry, and type verification.

## 9. Approvals

When your agent tries something risky, it gets a link instead of a yes; you tap your passkey on that exact action, and the agent continues, once, with a signed receipt.

1. **Agent asks.** The route refuses the agent with `human_required` and an approval: a link to show the person, the action's summary, and a hint to wait.
2. **You tap.** The person opens the link and approves with a passkey, which signs the action's digest.
3. **It runs once.** The agent's retry, held open with `Prefer: wait=N` until the person decides, runs the route once.

Wrap a human-only route with `authhttp.Approvable`, which describes the exact action from the request:

```go
mux.Handle("DELETE /repos/{id}", authhttp.Public, authhttp.Approvable(deleteNeed, func(r *http.Request) auth.Action {
	return auth.Action{Kind: "repo.delete", Resource: r.PathValue("id"), Summary: "Delete the repository " + r.PathValue("id")}
})(http.HandlerFunc(deleteRepo)))
```

An agent gets `human_required` with `challenge.approval`:

- `id`, the approval's ID;
- `url`, the absolute link to the approval page, from `auth.WithApprovalURL("https://app.example/approve/")`, or from `authhttp.WithApprovalURL("/approve/")` joined to the first `authhttp.WithOrigins` origin. The link never comes from the request's `Host`, which the agent controls;
- `summary` and `expires_in`;
- `wait_hint`, for example `wait=60`, the `Prefer` header value for the retry: the smallest of the app's cap, 60 seconds, and the seconds until the approval expires. It is missing when the app holds no retry, and the agent then retries after `Retry-After`.

The problem's `fix` tells the agent what to do: show the person the link, then retry with the `Tensile-Approval` header, and with `Prefer: wait=N` when the app holds a retry. It names the same wait as `wait_hint`. An agent that asks again for the same action before the person decides gets the same approval back, so the person sees one request.

The approval page is `<tensile-approval approval-id="…">`, which calls the routes that `authroutes.Mount` serves: they show `svc.Approval(ctx, principal, id)` and run `pk.BeginApproval` and `pk.FinishApproval`, whose passkey signature covers the action's digest, then `svc.Approve`. An action whose `Params` hold `amount`, `currency`, `payee`, and `for` shows as a payment, with the amount large.

The person often opens the link signed out, for example on a phone. To send them to sign-in and back, pass `authhttp.WithSignInPage("/signin")` to `authhttp.NewMux`: a browser that opens the approval page signed out gets a 303 redirect to `/signin?return_to=/approve/apr_…`, and `<tensile-sign-in>` goes back to that path after sign-in. Only a GET or HEAD whose `Accept` header prefers `text/html` is redirected, so API clients still get the 401 problem. `return_to` is followed only when `authhttp.SafeReturnTo` accepts it: a relative path on the same origin, never `//host` or a URL. A page that serves `<tensile-approval>` to anyone handles the signed-out state in the element instead: it says "Sign in to review this request" and signs in with a passkey.

The agent retries with the header `Tensile-Approval: <id>`, and the route runs once. With `Prefer: wait=N` too, the app holds the retry until the person approves or denies, for at most N seconds and at most its cap, and ends the wait if the client disconnects; an agent holds at most 4 such waits, and a service at most 1,024. A wait that runs out answers `approval_pending`, and the agent retries. Before it spends the approval, the library authenticates the agent's token again, so an agent revoked during the wait gets `401`.

The cap depends on the kind of app, and must stay below the idle timeout of every proxy in front of it:

- **A Go app** holds a retry for up to 60 seconds. To hold it for less, for example behind a proxy that closes idle connections after 30 seconds, use `authhttp.WithApprovalWait(25 * time.Second)`; `0` turns waiting off. Give your `http.Server` a `WriteTimeout` above the cap, or none, for these routes.
- **An app that uses the server and the SDK** holds a retry for up to its `approvalWait`: 50 seconds by default on a long-running server, and 0 on a serverless platform, where a function stopped mid-wait can spend the approval without running the route. On serverless, set `approvalWait` and keep the function's limit at least 5 seconds above it, for example `approvalWait: 25` with `maxDuration = 30` on Vercel. The server holds the app's check call, so the app keeps no state; see [the SDK](../sdk/README.md#wait-for-an-approval). Outside HTTP, use `svc.RedeemApprovalWait(ctx, rawToken, id, action, need, wait)`. The audit log keeps the signed receipt, which `pk.VerifyReceipt` checks later.

An approval waits 5 minutes for the person, and after the grant 5 minutes for the agent. For an agent that runs in the background, set `Need.ApprovalTTL`, from 1 minute to 24 hours:

```go
mux.Handle("POST /reports/{id}/send", authhttp.Public, authhttp.Approvable(
	auth.Need{Action: "report.send", Human: true, ApprovalTTL: 8 * time.Hour}, describeSend)(http.HandlerFunc(sendReport)))
```

Approvals work with `auth.WithNeeds`. The route's need is tightened to the floor first. The agent must meet the parts of the tightened need that don't need a person, its scopes and the recovery hold, and the approval stands in for the rest. The approving human must meet the whole tightened need:

```go
svc, err := auth.New(store, auth.WithLimiter(limiter), auth.WithNeeds(
	auth.Need{Action: "repo.delete", Human: true, Assurance: auth.AssuranceSingle, Scopes: []string{"repo:admin"}},
))
// The route's own need is raised to the floor: an agent needs repo:admin
// to ask, and the person who approves needs repo:admin and a factor.
mux.Handle("DELETE /repos/{id}", authhttp.Public, authhttp.Approvable(auth.Need{Action: "repo.delete"}, describeDelete)(
	http.HandlerFunc(deleteRepo)))
```

To ask for an approval outside `Approvable`, check the agent with `svc.RequireAgentPart(ctx, p, need)`, not `svc.Require(ctx, p, auth.AgentPart(need))`: `Require` applies `WithNeeds` again and puts `Human` back.

### Tell the person

`auth.WithApprovalNotifier` calls your function once for each new approval, after it's stored, with the approval and its link from `auth.WithApprovalURL`. It runs in its own goroutine, at most 32 at a time, with a 30-second timeout, so it never delays or fails the agent's request. An agent that asks again for the same action gets the pending approval back and triggers no second notification. An error or a panic is logged.

To send email, reuse the transport that your `password.Mailer` sends with, and the person's confirmed address:

```go
svc, err := auth.New(store, auth.WithApprovalURL("https://app.example/approve/"),
	auth.WithApprovalNotifier(func(ctx context.Context, a auth.Approval, url string) error {
		st, err := pw.Status(ctx, a.User) // pw is your *password.Passwords
		if err != nil || !st.Verified {
			return err // no confirmed address: the request waits in the inbox
		}
		body := "Your agent asks: " + a.Action.Summary + "\n\nReview it: " + url +
			"\n\nIt expires at " + a.ExpiresAt.Format(time.Kitchen) + ".\n"
		return sendMail(ctx, st.Address, "Approve: "+a.Action.Summary, body) // your mail transport
	}))
```

To post to a Slack incoming webhook, with the standard library only, escape the summary so that the agent's text can't add a link of its own:

```go
// slackText escapes the three characters Slack's mrkdwn treats as markup.
var slackText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

notify := func(ctx context.Context, a auth.Approval, url string) error {
	msg, err := json.Marshal(map[string]string{"text": slackText.Replace(a.Action.Summary) + "\n<" + url + "|Review and approve>"})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, os.Getenv("SLACK_WEBHOOK_URL"), bytes.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack webhook: %s", resp.Status)
	}
	return nil
}
```

The summary comes from your `describe` function, which may include what the agent sent, so treat it as text, as both recipes do: a message never grants the approval, and only the person's passkey tap on the page does. A webhook URL is a secret, so keep it out of your code and logs.

[`examples/agents`](../examples/agents/README.md) runs the whole loop: `errands pay` asks to mark a task paid, prints the link and a QR code of it, and waits; the person approves on the `<tensile-approval>` page; and the held retry runs once. Its MCP tool `task_mark_paid` does the same in two calls.

## MCP servers

`oauth.Config.Resources` registers an MCP server as a resource (RFC 8707), and the provider binds every token for it to that resource. `mcpauth` protects the MCP route and accepts only tokens for its resource.

To serve the MCP server in the same process as your app, route its path beside the `authhttp.Mux`, on a parent `http.ServeMux`:

```go
root := http.NewServeMux()
protector.Register(root, "/mcp", mcpServer, nil) // protector from mcpauth.New
root.Handle("/", mux)                            // your authhttp.Mux
```

Don't register `/mcp` behind the Mux. The Mux authenticates every request and refuses a token bound to a resource with 401 unless `authhttp.WithResource` lists that resource. The refusal's detail says the token is for a different resource, and the log names the resource. Add `authhttp.WithResource(uri)` only when your app's own routes should accept the MCP server's tokens too.

MCP clients get tokens with the authorization code flow and PKCE. The device flow doesn't issue tokens for a resource: a device authorization request with `resource` gets `invalid_target`. See `examples/mcpserver`.

### A TypeScript MCP server

`mcpauth` is a Go package. An MCP server in a Node, Bun, or Deno app that runs on `tensile-auth-server` does its three jobs itself, with `@tensile-tools/auth`:

- **Serve the Protected Resource Metadata** (RFC 9728) at `/.well-known/oauth-protected-resource` followed by the MCP path, for example `/.well-known/oauth-protected-resource/mcp`. The server doesn't serve this document: through the proxy, that path answers 404.
- **Answer 401 with a challenge** that names the metadata: `WWW-Authenticate: Bearer resource_metadata="…"`. MCP clients start their sign-in from it. The server's own 401 carries no `resource_metadata`.
- **Check each request with the token's audience.** Call the core client's `check` with `resource` set to the MCP server's canonical URI. Without `resource`, `/v1/check` refuses every token bound to a resource with 401. The adapters' `need` and `authenticate` take no `resource`, so call `check` directly.

`/v1/check` with `resource` accepts only an OAuth access token issued for that resource, as `mcpauth` does. A session, a personal access token, an agent's token, an OAuth token issued without a resource, and a token for another resource get 401. Server 0.4.1 and earlier also accept a credential bound to no resource. Refusing any principal whose `kind` isn't `oauth` narrows that, but it still lets through an OAuth token issued without a resource, so upgrade the server before you serve an MCP server.

Configure the server with the resource, and give sessions the scopes that tokens for it need, because a token gets only scopes the approving session holds. Resources come only from the TOML file; with the image, mount it at `/etc/tensile-auth/config.toml`:

```toml
[oauth]
enabled = true

[[oauth.resources]]
uri = "http://localhost:3000/mcp"
name = "Notes"
scopes = ["notes:read"]

[sessions]
default_scopes = ["notes:read"]
```

For local development, the resource may use `http://` on a loopback host, such as `http://localhost:3000/mcp`. Server 0.4.1 refuses an `http://` resource at startup; later releases accept it on a loopback host. Every other resource uses `https://`. The MCP server's origin must also be in `origins`, because `/v1/check` refuses a request URL on any other origin.

The issuer defaults to the first origin, so the app's proxy forwards `/login/oauth/` and `/.well-known/` to the server, and the app serves the consent page; see [OAuth](server.md#oauth). A Hono app looks like this:

```ts
import { Hono } from 'hono'
import { credentialOf, problemResponse, requestInfo, TensileError, unavailable } from '@tensile-tools/auth'
import { tensile, type TensileEnv } from '@tensile-tools/auth/hono'
import { serveMcp } from './mcp-server.ts' // your MCP server's Streamable HTTP transport

const origin = 'http://localhost:3000'  // the first origin in the server's origins
const resource = `${origin}/mcp`        // the uri in [[oauth.resources]]
const metadata = `${origin}/.well-known/oauth-protected-resource/mcp`
const scopes = ['notes:read']

const auth = tensile({ url: process.env.TENSILE_AUTH_URL!, appKey: process.env.TENSILE_AUTH_APP_KEY! })
const app = new Hono<TensileEnv>()

// The metadata route comes before the /.well-known/ proxy, which would answer it with 404.
app.get('/.well-known/oauth-protected-resource/mcp', c => c.json({
  resource, authorization_servers: [origin], scopes_supported: scopes, bearer_methods_supported: ['header'],
}))
app.all('/.well-known/*', auth.proxy({ wellKnown: true }))
app.all('/login/oauth/*', auth.proxy({ oauth: true }))
app.all('/auth/*', auth.proxy())

function challenge(status: 401 | 403, error?: string): Response {
  const params = [`resource_metadata="${metadata}"`, `scope="${scopes.join(' ')}"`]
  if (error) params.push(`error="${error}"`)
  return new Response(null, { status, headers: { 'www-authenticate': `Bearer ${params.join(', ')}`, 'cache-control': 'no-store' } })
}

app.all('/mcp', async c => {
  if (!c.req.header('authorization')) return challenge(401)
  let r
  try {
    r = await auth.client.check({
      credential: credentialOf(c.req.raw)!,
      request: requestInfo(c.req.raw),
      need: { action: 'mcp.call', scopes },
      resource,
    })
  } catch (err) {
    if (err instanceof TensileError) return problemResponse(unavailable) // 503, never 401
    throw err
  }
  if (!r.allowed) return r.problem.code === 'scope_missing' ? challenge(403, 'insufficient_scope') : challenge(401, 'invalid_token')
  if (r.principal.kind !== 'oauth') return challenge(401, 'invalid_token') // server 0.4.1 and earlier
  return serveMcp(c.req.raw, r.principal) // r.principal.user is the person the client acts for
})

export default app
```

Revoking the client's grant stops its next request, because each request runs `check`; see [OAuth grants](#oauth-grants).

## 10. The browser client

```ts
import { createAuthClient } from '@tensile-tools/auth-client'
const auth = createAuthClient()
const r = await auth.enter() // ok | no_passkey_or_cancelled | already_registered | unsupported | throttled | problem
await auth.fetch('/repos/x/secrets', { method: 'PUT', body, stepUpFirst: true })
```

`me()` itself sends `session-lost` when it answers 401, so don't call `me()` from a `session-lost` listener; [`client/README.md`](../client/README.md) shows the pattern. Methods that take options take an object, for example `confirmEmail({code})` and `resetPassword({password})`. In development, `auth.WithDevTools()` with `authhttp.DevTools` and the client's `mountDevTools` let you make a session stale or switch to recovery mode in one click.

## 11. The elements

The elements are drop-in sign-in and account screens: framework-free Web Components built on the browser client, which `authroutes.Mount` serves under `/auth/client/elements/`. Use them instead of hand-written pages:

```html
<tensile-sign-in redirect="/"></tensile-sign-in>
<script type="module">
  import { configure } from '/auth/client/elements/index.js'
  configure({ appName: 'Acme', theme: 'auto', accent: '#7c4dff' })
  document.addEventListener('signed-in', e => console.log(e.detail))
</script>
```

| Element | Use it for |
|---|---|
| `<tensile-sign-in>`, `<tensile-sign-up>` | Sign-in and sign-up, with passkeys, email and password, TOTP, and recovery codes |
| `<tensile-step-up>` | "Confirm it's you" before a sensitive action |
| `<tensile-approval approval-id="…">` | The page an approval's `url` opens: the person approves the exact action with a passkey |
| `<tensile-approvals>` | The person's inbox of requests from their agents |
| `<tensile-sessions>` | Where the person is signed in, and the agents under each device |
| `<tensile-activity>` | The person's audit log and whether it matches its hash chain |
| `<tensile-wasnt-me>` | Undoing a sign-in with a recovery code |
| `<tensile-two-step>`, `<tensile-recovery-codes>` | The authenticator app, with its status, setup, replace, and remove, and recovery codes |

The account elements call routes that `Mount` serves for the signed-in person only, and that refuse agents: `GET /auth/approvals`, `/auth/approvals/{id}` with `begin`, `finish`, and `deny`, `GET /auth/sessions` with `revoke` and `revoke-others`, `GET /auth/activity`, and, with `Config.Recovery`, `GET /auth/recovery/sign-ins` and `POST /auth/recovery/undo`. A session in recovery mode can revoke only itself. The activity route checks the whole audit chain at most once a minute, in the background, and answers `verified`, `tampered`, `unknown`, or `unavailable`.

Set options as attributes, properties, a `config` object, or `configure()`; override any text by its key; theme with `--tensile-*` custom properties and `::part()`. The elements bundle Geist and Inter, and `font: "system"` loads no font. See [the elements' README](../client/src/elements/README.md) for every option and event, and [`examples/agents`](../examples/agents) for an app that uses them.

