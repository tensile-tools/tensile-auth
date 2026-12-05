# Design: quota hooks

This is the design for quotas: a hook that lets the application cap how many agents, agent sessions, and personal access tokens (PATs) a human or an agent can create, and a ready implementation, `auth.Caps`, that caps agents per human and live sessions per agent. Invariants 80 to 82 in [the design and invariants page](../ARCHITECTURE.md) cover it.

## Goals

- A human, or an agent acting for one, can't create an unbounded number of agents or agent sessions, so one account can't fill the store or hide activity in volume.
- The application decides the numbers, for example by plan, and can add rules of its own.
- A quota that can't decide never lets an action through.
- Every refusal is in the audit log with its reason.

## Out of scope

- Caps on things the library doesn't own, such as repositories, pull requests, or API calls. They belong to the application.
- Rate limits. `auth.Limiter` slows down attempts over time; a quota caps what someone holds at once.
- OAuth grants (`Service.Grant`, `Service.RefreshGrant`). They are bounded by the OAuth client's consent flow, not by this hook.

## API

```go
type Quota interface {
	Check(ctx context.Context, r QuotaRequest) error
}

type QuotaRequest struct {
	Action string  // ActionCreateAgent, ActionRegisterAgent, ActionClaimAgent, ActionDelegate, or ActionCreatePAT
	Client string  // the key set with WithClient
	User   UserID  // the responsible human; empty for a signup
	Agent  AgentID // the agent that receives a session, for ActionDelegate
}

func (r QuotaRequest) Agents(ctx context.Context) (int, error)   // enabled agents r.User owns
func (r QuotaRequest) Sessions(ctx context.Context) (int, error) // live sessions r.Agent holds

type Caps struct {
	AgentsPerUser    int // 0 means no cap
	SessionsPerAgent int // 0 means no cap
}

func WithQuota(qs ...Quota) Option
```

`Quota` has the shape of `auth.Limiter`: one method, called with a small request struct, whose error decides the outcome. `QuotaRequest.Agents` and `QuotaRequest.Sessions` count through the service's store with the existing `Store.ListAgents` and `Store.ListSessions`, so a custom quota can cap by plan without its own queries:

```go
type planQuota struct{ plans PlanStore }

func (q planQuota) Check(ctx context.Context, r auth.QuotaRequest) error {
	if r.Action != auth.ActionCreateAgent {
		return nil
	}
	limit, err := q.plans.AgentLimit(ctx, r.User)
	if err != nil {
		return err // refuses the action with ErrQuotaUnavailable
	}
	n, err := r.Agents(ctx)
	if err != nil {
		return err
	}
	if n >= limit {
		return auth.ErrQuotaExceeded
	}
	return nil
}
```

## Where the service calls it

| Call | Action | `User` | `Agent` | What `Caps` counts |
|---|---|---|---|---|
| `Service.CreateAgent` | `create_agent` | owner | empty | the owner's enabled agents |
| `Service.RegisterAgent` | `agent.register` | empty | empty | nothing; `SignupPolicy.MaxUnclaimed` caps unclaimed agents |
| `Service.ClaimAgent` | `agent.claim` | claimer | empty | the claimer's enabled agents |
| `Service.Delegate`, and token exchange through it | `delegate` | parent's user | the agent | the agent's live sessions |
| `Service.CreatePAT` | `create_pat` | owner | empty | nothing |

The service calls the quotas after it has validated the request and checked its permissions (scopes, freshness, ownership, depth, and expiry), and before it generates tokens or writes to the store. A request that fails those checks never reaches a quota, so a quota can't be used to probe whether another user's agent exists, and refused requests don't cost a count.

`ClaimAgent` passes no `Agent`, because the store finds the agent by the claim code inside its transaction. The claim revokes every sandbox session of the agent and creates one session, so the agent's session count after a claim is always 1.

`CollectClaim` swaps a token and creates nothing, so it doesn't call the quotas.

## Failing closed

| `Check` returns | The action | The error | The audit event |
|---|---|---|---|
| `nil` from every quota | proceeds | none | none |
| an error matching `ErrQuotaExceeded` | is refused | `ErrQuotaExceeded`, reason `quota_exceeded` | `access_denied`, reason `quota_exceeded` |
| any other error | is refused | `ErrQuotaUnavailable`, wrapping the quota's error | `access_denied`, reason `quota_unavailable` |

Quotas run in the order passed to `WithQuota`, and the first refusal wins. `RegisterAgent` refusals also match `ErrSignupRejected`, as every signup rejection does. `oauth` answers a token exchange over quota with `invalid_request` and a quota failure with `503`.

`ErrQuotaUnavailable` is a server error, like a store outage: the application answers `503`, not `403`. The action is refused either way, so an outage of the system behind a quota never lets an action through.

`ErrQuotaExceeded` is the one error for every quota refusal: a `Quota`, the store's agent cap, and `SignupPolicy.MaxUnclaimed` in `SignupStore.InsertSignup`. Its message is "auth: quota exceeded". A `RegisterAgent` refusal for `MaxUnclaimed` matches it as well as `ErrSignupRejected`.

## Concurrency

A check that counts and then lets an insert happen races with other inserts: two requests can both count 4 under a cap of 5 and both insert. The two caps handle this differently.

### Agents per human: exact

When `Caps` or `*Caps` itself, not wrapped, is passed to `WithQuota`, the service also passes `AgentsPerUser` to the store, and the store counts the owner's enabled agents in the transaction that inserts or claims the agent:

- `Store.InsertAgent(ctx, a, maxOwned, ev)` takes the cap as `maxOwned`, as `SignupStore.InsertSignup` takes `maxUnclaimed`.
- `Claim.MaxOwned` carries the cap to `SignupStore.ClaimAgent`.
- `memstore` counts under its mutex.
- `sqlitestore` counts inside a transaction that began with `BEGIN IMMEDIATE`, which holds the database's write lock.
- `pgstore` takes a transaction-scoped advisory lock on `tensile_auth_agents:<owner>` before it counts, because `READ COMMITTED` would let two transactions count the same rows. A claim takes the agent row's `FOR UPDATE` lock first and the owner lock second; a create takes only the owner lock and inserts a new row, so the two lock orders can't deadlock.

A store refusal returns `ErrQuotaExceeded` and changes nothing: a refused claim leaves the code usable and the sandbox sessions live, so the human can free a slot and claim again. When several `Caps` values are passed, the store enforces the smallest positive `AgentsPerUser`. The quota's own count before the insert stays, so `Caps` wrapped in another quota still caps agents, without the guarantee under concurrency.

### Sessions per agent: soft, with a stated bound

`SessionsPerAgent` is counted before the insert. Concurrent delegations to one agent can all pass the count together, so an agent ends with at most `SessionsPerAgent + c - 1` live sessions, where `c` is the number of delegations to that agent in flight at once. `TestCapsSessionLimitIsSoftByTheConcurrentDelegations` reaches that bound exactly.

Making it exact would mean passing the cap into `Store.InsertSession`, which every session kind uses, for a cap whose overshoot is small and short-lived: agent sessions live at most `Policy.AgentMax`, 8 hours by default, and the next delegation after the burst is refused.

## Threats

| Threat | Mitigation |
|---|---|
| A compromised human session creates thousands of agents to hide activity or fill the store | `AgentsPerUser`, exact under concurrency |
| An agent delegates sub-sessions to itself in a loop | `SessionsPerAgent`; sub-sessions of an agent count against that agent |
| Parallel requests race past a cap | Agent cap: counted in the insert transaction. Session cap: bounded overshoot, stated above |
| The quota's backend is down, and the library lets actions through | Every quota error refuses the action |
| A refused action leaves partial state | The quota runs before any write; a store refusal rolls back the whole transaction and records no change event |
| Disabled agents fill the cap forever | Disabled agents don't count, so `RevokeAgent` frees a slot |
| Responses reveal another user's counts | Quotas run only after the ownership checks pass |

## Limits

- Idle agent sessions count until they reach their absolute expiry or are revoked, because the store can't tell idle sessions from live ones without the clock and the idle timeout of each row. Agent sessions idle out after 15 minutes but count for up to 8 hours.
- `QuotaRequest.Sessions` reads every session of the agent's user, and `QuotaRequest.Agents` pages through every agent the user owns, 1,000 at a time. Each `Delegate` with `SessionsPerAgent` set costs one `ListSessions` call.
- An unclaimed agent's sessions are listed with every other unclaimed agent's, because they have no user. `SignupPolicy.MaxUnclaimed` bounds that list.
- `Caps` doesn't cap PATs. A custom quota can, with `ActionCreatePAT` and `Service.Sessions`.
- Lowering a cap doesn't remove what already exists. A human over the new cap can't create or claim another agent until they are under it.

## Invariants

| # | Invariant | Test |
|---|---|---|
| 80 | Agent creation, signup, claims, delegation (with token exchange), and PAT creation pass every quota first; a refusal or a quota error refuses the action, creates nothing, and records an `access_denied` event with the reason | `TestEveryQuotaCallSiteRefusesOverQuota`, `TestQuotaErrorsFailClosed`, `oauth: TestTokenExchangeHonorsTheQuota` |
| 81 | `Caps` counts a human's enabled agents and an agent's live sessions, and quotas run only after the permission checks pass | `TestCapsCountAgentsAndSessions`, `TestCapsCountTheSessionsOfAnUnclaimedAgent`, `TestQuotaRunsAfterPermissionChecks` |
| 82 | A human's agent cap holds under concurrency, across creates and claims; an agent's session cap is exceeded by at most the number of concurrent delegations to it, minus one | `TestCapsAgentLimitHoldsUnderConcurrency`, `storetest: ConcurrentAgentCapHolds`, `storetest: ConcurrentClaimsAndCreatesHoldTheCap`, `storetest: AgentCapHolds`, `storetest: ClaimHonorsTheAgentCap`, `TestCapsSessionLimitIsSoftByTheConcurrentDelegations` |
