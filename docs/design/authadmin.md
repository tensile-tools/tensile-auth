# Design: the admin API (`authadmin`)

This is the design for `authadmin`, an HTTP API that lets an application's administrators, human or agent, inspect and revoke sessions and agents, read the audit log, and see alerts. It's layer 1 of the admin dashboard. Layer 2, an embedded UI, builds on this API and gets its own design after the screens are reviewed.

## Principles

- **No central service.** Each application that embeds the library mounts its own admin API. Nothing phones home, and there's no shared admin database.
- **The application decides who is an administrator.** The library owns no users and no roles, so the application supplies an `Authorizer`. The API never grants access on its own.
- **Humans and agents use the same API.** Agents read through the same routes, with the same authorization, and get the same JSON. Changes need a fresh human session, and agents are never fresh, so an agent can read but can't change anything. See [Open questions](#open-questions).
- **The JSON is a stable API.** Routes are versioned (`/v1/...`), errors have machine-readable codes, lists use opaque cursors, and an OpenAPI 3.1 document describes every route. A test fails when the document and the handlers disagree.
- **Never return a secret.** Responses contain IDs, scopes, times, and audit fields. They never contain tokens or token hashes.

## Scope

In this design:

- users, with their sessions and the delegation tree of each session
- revoking one session with everything delegated from it, all of a user's sessions, or an agent
- agents, with their owner and state
- the audit log, with filters and cursor paging
- alerts derived from the audit log: token reuse, leaked tokens, suspected passkey clones, TOTP locks, bursts of failures, signup spikes, and a full signup quota, plus unclaimed agents close to their claim deadline, derived from agent state

Deferred:

- **The UI.** Layer 2, after the mockups are reviewed.
- **Unclaimed agents and self-signup settings.** They arrive with agent self-signup. This design leaves room for them; see [Extension points](#extension-points).
- **Factor management.** Removing a user's passkeys or TOTP is a change to their account, which the application owns. The routes can be added later without breaking clients.

## Mounting

```go
admin, err := authadmin.New(svc, func(r *http.Request, p auth.Principal) error {
	if !isAdmin(r.Context(), p.User) || !p.Has("admin") {
		return authadmin.ErrNotAdmin
	}
	return nil
})
mux.Handle("/admin/", authhttp.Middleware(svc)(http.StripPrefix("/admin", admin)))
```

- `authadmin.New(svc, authorize, opts...)` returns an `http.Handler` that serves `/v1/...` and `/v1/openapi.json`.
- The handler reads the principal that `authhttp.Middleware` puts in the request context. Without the middleware every request gets a 401, so mounting it wrongly fails closed. The middleware also applies cross-origin protection to cookie requests.
- `Authorizer` is `func(r *http.Request, p auth.Principal) error`. It runs on every request, including reads and requests for unknown routes. A nil error allows the request. `authadmin.ErrNotAdmin`, or an error that wraps it, is a 403 with the code `forbidden`. An `*authadmin.Error` is sent to the client as it is. Any other error means the check itself failed, for example because the application's user directory is down: the client gets 503 `unavailable`, and the error is logged.
- Options: `WithFreshness(d)` sets how recently a human must have authenticated to make changes (default 10 minutes), `WithAlertPolicy(p)` tunes alerts, `WithDirectory(d)` adds the application's profiles (name, email, administrator, disabled) to users in responses, `WithChainCheck(every, checkpoints)` sets how often the chain status is rechecked and the checkpoints it trusts, `WithAlertSource(source)` adds alerts from state outside the audit log, `WithLogger(l)` logs server errors, and `WithRoutes(...)` adds routes (see [Extension points](#extension-points)).

## Request pipeline

Every request passes these steps in order. The first step that fails ends the request.

1. **Authenticate.** No principal in the context returns 401 `unauthenticated`.
2. **Authorize.** The `Authorizer` refuses: 403 `forbidden`, recorded as `access_denied` with the reason `not_admin`. Only a principal that passes learns whether a route exists, so unknown routes answer 401 or 403 like the others.
3. **Need**, for changes only. The principal must meet a need named after the route's action: a human session, assurance `single`, authenticated within the freshness window, the rule that `authhttp.RequireFresh` applies. `auth.WithNeeds` tightens it per route. Otherwise: 403 `human_required` for agents and tokens (reason `not_human`), `stronger_factor_required` for a session whose only factor is a recovery code (reason `recovery_only`), or `step_up_required` for a stale session (reason `not_fresh`), each with a challenge.
4. **Rate limit**, for changes only. The handler calls the service's limiter through `Runtime.Allow` with the action, such as `admin.revoke_session`, and the admin's user ID, so the configured `auth.Limiter` applies its per-client and per-user rules. A throttled request returns 429 `throttled` with a `Retry-After` header, and the service records `attempt_throttled`. A limiter outage returns 503.
5. **Act.** Changes run with `auth.WithActor(ctx, p)`, so the store writes the acting admin into the change's own event, in the same transaction as the change.

Reads aren't rate-limited by the library, because `auth.Limiter` is tuned for sign-in attempts. Limit them at the edge of the application if you need to.

## Library changes

### Actors on events

```go
// Actor is who made a change on someone else's behalf, such as an
// administrator who revoked a user's session.
type Actor struct {
	User    UserID
	Agent   AgentID
	Session SessionID
}

func WithActor(ctx context.Context, p Principal) context.Context
func ActorFrom(ctx context.Context) Actor
```

- `Event` gains `Actor Actor`. Every event that `Service` writes takes the actor from the context, the same way it takes the client from `WithClient`.
- No separate `admin_action` event kind exists. A revocation by an administrator is a `session_revoked`, `user_revoked`, or `agent_revoked` event whose `Actor` is set. One row describes both the change and who made it, and it's written in the same transaction as the change (invariant 18).
- SQL stores add three columns to `auth_events`: `actor_user`, `actor_agent`, and `actor_session`.
- The [audit hash chain](audit-chain.md) covers the actor. It appends the actor to an event's hashed encoding only when the actor is set, so events sealed before `Event.Actor` existed keep their hashes.

### Event filters

`EventFilter` gains:

| Field | Meaning |
|---|---|
| `Agent AgentID` | Only events about this agent. |
| `Actor UserID` | Only events whose actor is this user. |
| `BeforeSeq int64` | Only events with a smaller `Seq`. Zero means no bound. |
| `Descending bool` | Newest first. Page with `BeforeSeq`. |

SQL stores add partial indexes on `(agent_id, seq)` and `(actor_user, seq)`.

### Users and agents

The library owns no user table, so it knows users only through the sessions and agents it stores. `Store` gains two methods:

```go
// ListUsers returns users who have a stored session or own an agent,
// ordered by ID, after f.After, at most f.Limit.
ListUsers(ctx context.Context, f UserFilter, now time.Time) ([]UserSummary, error)

// ListAgents returns agents ordered by ID, after f.After, at most
// f.Limit, owned by f.Owner when it's set.
ListAgents(ctx context.Context, f AgentFilter) ([]Agent, error)
```

```go
type UserSummary struct {
	User         UserID
	LiveSessions int       // not revoked, and before ExpiresAt at now
	Agents       int       // enabled agents the user owns
	LastSeenAt   time.Time // latest LastSeenAt of any stored session
}
```

`Service` gains `Users`, `User`, `Agents`, and `Agent`, which validate limits the way `Events` does. `SessionInfo` gains `AuthenticatedAt`, `Methods`, and `IdleTimeout`, and `SessionInfo.State(now)` reports `live`, `idle`, `expired`, or `revoked` with the checks `Authenticate` makes. `storetest` checks the new methods, and both SQL stores add a migration with the event columns and indexes, and an index on `auth_agents (owner_id, id)`.

A user whose sessions were all pruned and who owns no agent no longer appears in the list. The application's own user directory is the source of truth for accounts.

## Routes

Every route is under `/v1`. Paths name resources; changes are `POST` to a `revoke` sub-resource, because revocation isn't deletion: the rows stay for the audit log.

| Method and path | Returns |
|---|---|
| `GET /v1/me` | The caller's own session, with `changes_until` and `signup_changes_until`: until when a change, or a change to the signup settings, passes the freshness check. A client asks for a step-up before a change instead of after a 403. |
| `GET /v1/stats` | Totals for an overview: users, live sessions, agents by state, and audit events in the last 24 hours. |
| `GET /v1/audit/chain` | The last full verification of the audit hash chain, against the trusted checkpoints passed to `WithChainCheck`. A stale result starts a new check in the background, so only the first request waits. |
| `GET /v1/users` | Users, paged. |
| `GET /v1/users/{user}` | One user's summary. |
| `GET /v1/users/{user}/sessions` | Every stored session of the user, with `parent_id` and `depth`, in creation order. Clients build the delegation tree from `parent_id`. |
| `GET /v1/users/{user}/sessions/{session}` | One session and every session delegated from it, at any depth. |
| `POST /v1/users/{user}/sessions/{session}/revoke` | Revokes the session and everything delegated from it, then returns the same body as the `GET`. |
| `POST /v1/users/{user}/revoke` | Revokes every session of the user, then returns the summary. |
| `GET /v1/agents` | Agents, paged, optionally filtered by `owner`, by `unclaimed=true` for agents that signed themselves up and that no human has claimed, or by `disabled=true`. |
| `GET /v1/agents/{agent}` | One agent and its stored sessions. |
| `POST /v1/agents/{agent}/revoke` | Disables the agent and revokes its sessions, then returns the same body as the `GET`. |
| `GET /v1/events` | The audit log, filtered and paged. |
| `GET /v1/alerts` | Alerts derived from recent events. |
| `GET /v1/signup/settings` | The agent self-signup policy in effect. With overrides on, also the code ceiling, the stored override, and its version as the `ETag`. Hooks are shown only as present or absent. |
| `PUT /v1/signup/settings` | Replaces the signup override, which can only narrow the code policy. Needs a fresh multi-factor human and `If-Match` with the `ETag`; a stale version returns 409 `version_conflict`, and a missing `If-Match` returns 428 `precondition_required`. |
| `GET /v1/openapi.json` | The OpenAPI 3.1 document. |

Session routes sit under their user. A session revoke checks that the session belongs to the user in the path, so an administrator can't revoke the wrong user's session by mistyping an ID. Revoking a session that's already revoked succeeds and changes nothing, so clients can retry.

### Paging

- List responses have the shape `{"<items>": [...], "next_cursor": "..."}`. `next_cursor` is absent on the last page.
- `limit` is 1 to 200; the default is 50.
- Cursors are opaque strings. Each cursor names the route it came from, and a cursor from another route returns 400 `invalid_cursor`. Clients must not parse them.
- `GET /v1/events` takes `order=desc` (the default, newest first) or `order=asc`. The cursor carries the order.

### Event filters

`GET /v1/events` takes `user`, `agent`, `actor`, and `kind`. `kind` repeats or takes a comma-separated list, for example `kind=token_reused,totp_locked`.

### Errors

Every error is RFC 9457 problem details, served as `application/problem+json` and never cached. Refusals of a change also carry a challenge:

```json
{
  "type": "urn:tensile:auth:problem:step_up_required",
  "title": "Confirm it's you",
  "status": 403,
  "code": "step_up_required",
  "detail": "This needs a check from the last 10 minutes.",
  "fix": "Confirm it's you with a passkey, then try again.",
  "challenge": {"action": "admin.revoke_session", "assurance": "single", "within_seconds": 600, "human": true, "satisfy_with": ["passkey"]}
}
```

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | A parameter is malformed. The message names it. |
| 400 | `invalid_cursor` | The cursor is malformed or from another route. |
| 401 | `unauthenticated` | No credential, or one that doesn't work. |
| 403 | `forbidden` | The `Authorizer` refused. |
| 403 | `step_up_required` | A change from a stale session. |
| 403 | `stronger_factor_required` | A change from a session whose factors are too weak, such as a recovery code alone. |
| 403 | `human_required` | A change from an agent or a token. |
| 404 | `not_found` | The user, session, or agent doesn't exist. |
| 405 | `method_not_allowed` | The route exists with another method. The `Allow` header lists the methods. |
| 429 | `throttled` | The limiter refused. `Retry-After` gives the seconds to wait. |
| 503 | `unavailable` | The store or limiter failed. Retry later. |

Codes are a closed set within `/v1`; adding one is a breaking change. Messages are for humans and may change.

### JSON shapes

- A user has `id`, `live_sessions`, `active_agents`, and `last_seen_at`.
- Times are RFC 3339 strings in UTC. Durations are whole seconds, in fields that end in `_seconds`.
- Optional fields are absent rather than `null` or empty, except where the document says otherwise.
- Enumerations that can grow are documented as open: clients must accept values they don't know. These are a session's `state` (`live`, `idle`, `expired`, `revoked`), an agent's `state` (`active`, `disabled`, `unclaimed`), an event's `kind`, and an alert's `kind`.

## Alerts

`GET /v1/alerts?since=<RFC 3339>` scans the audit log newest first, back to `since` (default 24 hours ago, at most 30 days), and returns alerts, newest first.

| Kind | Severity | Source |
|---|---|---|
| `token_reuse` | `high` | Each `token_reused` event: a rotated-out token came back, and the session tree was revoked. |
| `token_leaked` | `high` | Each `token_leaked` event: a secret scanner found a token in public, and its session tree was revoked. The alert carries the event's `source`. |
| `passkey_clone_suspected` | `high` | Each `passkey_clone_suspected` event. |
| `totp_locked` | `medium` | Each `totp_locked` event. |
| `failure_burst` | `medium` | At least `BurstThreshold` failed attempts (default 20) from one client, or against one user, within `BurstWindow` (default 5 minutes). Failure summaries count as their `Count`. |
| `signup_spike` | `medium` | At least `SignupThreshold` (default 50) `agent_registered` events within `SignupWindow` (default 10 minutes), from every client together, because the limiter already caps each client. |
| `signup_quota_pressure` | `high` | `access_denied` events with the reason `quota_exceeded`: signups refused because the unclaimed-agent quota is full. One alert counts them all. |
| `unclaimed_near_expiry` | `low` | Unclaimed agents whose claim deadline is within `ExpiryWarning` (default 24 hours), read from agent state rather than events, because events can't say whether an agent is still unclaimed. One alert counts them, lists up to 10 in `agent_ids`, and sets `first_at` and `last_at` to the earliest and latest deadlines; it has no `first_seq` or `last_seq`. It reads at most `MaxAgents` (default 10,000) unclaimed agents and sets `"truncated": true` when it stops early. |

- Each alert has a stable `id`, derived from its kind, its key, and the first event's `Seq`, so a client can tell which alerts it has seen.
- The scan reads at most `AlertPolicy.MaxScan` events (default 10,000). When it stops early, the response has `"truncated": true`.
- `WithAlertSource(source)` adds alerts from state that the audit log doesn't hold. The source is `func(ctx, since, now) ([]Alert, error)`, called on every request with the scan's start and the service's time. Each `Alert` needs a kind of lowercase letters, digits, and underscores, a severity of `high`, `medium`, or `low`, a message, and `FirstAt`; its `id` derives from its kind, its `Key`, and `FirstAt`, so it stays the same while the condition lasts. Alerts from a source come first in the response. A source that fails, or returns an alert without those fields, fails the request with 503 `unavailable`, so an alert is never dropped without a sign. The server uses it for webhooks that have failed for 15 minutes.
- Alerts are computed on each request. Nothing is stored, and there's nothing to acknowledge; a client that needs acknowledgement keeps the IDs it has seen.

## The OpenAPI document

- `authadmin/openapi.json` is hand-written OpenAPI 3.1 and embedded in the package.
- `TestOpenAPIMatchesHandlers` fails when a route is in the handler but not the document, or the reverse.
- `TestOpenAPIMatchesJSON` fails when the fields of a response type and the properties of its schema differ, in either direction, when the fields the type always sends and the schema's `required` list differ, or when the error codes differ.

## Extension points

[Agent self-signup](agent-signup.md) adds unclaimed agents. The API shows them this way:

- **An unclaimed agent has the state `unclaimed`** and no `owner_id`. A disabled agent is `disabled` whether or not anyone claimed it. Agent state is an open enum, so clients accept states added later.
- **Agents carry their signup fields:** `claimed_type` (self-reported; trust it only when `type_verified` is true), `type_verified`, `claim_by`, and `claimed_at`.
- **`GET /v1/agents?unclaimed=true`** lists agents waiting for a claim, through `AgentFilter.Unclaimed`.
- **`POST /v1/agents/{agent}/revoke`** works on an unclaimed agent too. It disables the agent and ends its signup session.
- **Unclaimed agents and their signup sessions belong to no user.** `GET /v1/users` never lists the empty user, and `GET /v1/agents/{agent}` lists no sessions for an unclaimed agent, because `Service.Sessions` rejects the empty user.

Signup settings live in the application's `auth.SignupPolicy`, not in the store, so there is no settings route. An application that edits its policy at run time can add one with `WithRoutes(routes ...Route)`. Added routes pass the same pipeline: authentication, the `Authorizer`, and, for routes that change something, freshness, rate limiting, and `WithActor`.

```go
type Route struct {
	Method  string // for example http.MethodPost
	Path    string // under /v1/, for example "/v1/settings/signup"
	Action  string // for the limiter and the audit log, for example "admin.update_signup"
	Changes bool   // true applies freshness, rate limiting, and WithActor
	Handler http.Handler
}
```

`WriteJSON` and `WriteError` give added routes the same response format. They return the error from writing the body. Routes added in this repository go into the OpenAPI document too, and the drift test checks them.

## Invariants

| # | Invariant | Test |
|---|---|---|
| 59 | Every admin request needs a principal that the application's `Authorizer` accepts, and every refusal is audited | `authadmin: TestNonAdminsAreForbidden`, `authadmin: TestAnonymousRequestsAreUnauthenticated` |
| 60 | Admin changes need a fresh human session: stale sessions and agents can read but not change | `authadmin: TestChangesNeedAFreshHumanSession`, `authadmin: TestAgentsFollowTheSameRules` |
| 61 | Every admin change records the acting admin in the change's own event, written in the same transaction | `authadmin: TestChangesRecordTheActor`, `storetest: EventsRecordTheActor` |
| 62 | Admin changes are rate-limited per admin through the service's limiter | `authadmin: TestChangesAreRateLimited` |
| 63 | Admin responses never contain tokens or token hashes | `authadmin: TestResponsesContainNoSecrets` |

## Open questions

1. **Agent changes.** Agents can't make changes, because they're never fresh. If administrators want agents to revoke sessions, for example to contain a leak at 3 a.m., a later design can let an agent act with a narrow scope and a human approval, recorded with both actors.
2. **Acknowledged alerts.** Alerts are stateless. Acknowledgement and notifications need storage, which belongs with the hash-chained audit log or the application.
