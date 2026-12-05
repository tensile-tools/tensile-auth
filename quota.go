package auth

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Quota decides whether a principal may create one more agent, agent
// session, or personal access token. The library calls Check after it has
// validated a request and checked its permissions, and before it writes to
// the store. See docs/design/quotas.md.
//
// Quotas fail closed: an error matching [ErrQuotaExceeded] refuses the
// action, and any other error refuses it too, as a server error matching
// [ErrQuotaUnavailable]. Either way the library records an access_denied
// event with the reason.
//
// The library ships one implementation, [Caps]. Pass yours, or several,
// with [WithQuota].
type Quota interface {
	// Check returns nil to let r proceed, or an error matching
	// [ErrQuotaExceeded] to refuse it. Any other error means the quota
	// couldn't decide, and the library refuses the action.
	Check(ctx context.Context, r QuotaRequest) error
}

// Actions that a [Quota] checks, in [QuotaRequest.Action]. They are also
// the Action of the access_denied events that a refusal records.
const (
	// ActionCreateAgent is [Service.CreateAgent].
	ActionCreateAgent = "create_agent"
	// ActionRegisterAgent is [Service.RegisterAgent]. The request has no
	// User, because a self-signed-up agent has no human yet.
	ActionRegisterAgent = actionRegister
	// ActionClaimAgent is [Service.ClaimAgent]: the claimer gains an agent
	// and the agent gains a session. The request names the claimer but no
	// Agent, because the store finds the agent by its claim code.
	ActionClaimAgent = actionClaim
	// ActionDelegate is [Service.Delegate], and token exchange through it.
	ActionDelegate = "delegate"
	// ActionCreatePAT is [Service.CreatePAT].
	ActionCreatePAT = "create_pat"
)

// QuotaRequest describes an action for [Quota.Check].
type QuotaRequest struct {
	// Action is one of ActionCreateAgent, ActionRegisterAgent,
	// ActionClaimAgent, ActionDelegate, or ActionCreatePAT.
	Action string
	// Client is the key the application set with [WithClient].
	Client string
	// User is the responsible human. It is empty for ActionRegisterAgent,
	// and for ActionDelegate from an unclaimed agent's session.
	User UserID
	// Agent is the agent that receives a session, for ActionDelegate.
	// It is empty otherwise.
	Agent AgentID

	store Store
	now   time.Time
}

// Agents returns how many enabled agents r.User owns, counted through the
// service's store. It returns zero when r.User is empty.
func (r QuotaRequest) Agents(ctx context.Context) (int, error) {
	if r.User == "" {
		return 0, nil
	}
	if r.store == nil {
		return 0, errNoQuotaStore
	}
	enabled, _, err := countAgents(ctx, r.store, r.User)
	return enabled, err
}

// Sessions returns how many live sessions r.Agent holds, counted through
// the service's store. A session is live until it is revoked or reaches
// its absolute expiry; an idle session counts until then. It returns zero
// when r.Agent is empty.
func (r QuotaRequest) Sessions(ctx context.Context) (int, error) {
	if r.Agent == "" {
		return 0, nil
	}
	if r.store == nil {
		return 0, errNoQuotaStore
	}
	recs, err := r.store.ListSessions(ctx, r.User)
	if err != nil {
		return 0, storeErr("list sessions", err)
	}
	n := 0
	for i := range recs {
		s := &recs[i]
		if s.Agent == r.Agent && s.RevokedAt.IsZero() && r.now.Before(s.ExpiresAt) {
			n++
		}
	}
	return n, nil
}

var errNoQuotaStore = errors.New("auth: QuotaRequest has no store; only the Service makes requests that can count")

// countAgents returns how many agents u owns that are enabled, and how many
// in all, paging through the store.
func countAgents(ctx context.Context, st Store, u UserID) (enabled, all int, err error) {
	for after := AgentID(""); ; {
		page, err := st.ListAgents(ctx, AgentFilter{Owner: u, After: after, Limit: maxListLimit})
		if err != nil {
			return 0, 0, storeErr("list agents", err)
		}
		for i := range page {
			if page[i].DisabledAt.IsZero() {
				enabled++
			}
		}
		all += len(page)
		if len(page) < maxListLimit {
			return enabled, all, nil
		}
		after = page[len(page)-1].ID
	}
}

// Caps is a ready [Quota] with two caps. A zero field means no cap.
//
// AgentsPerUser holds under concurrency: when you pass Caps or *Caps
// itself to [WithQuota], the store also counts the owner's agents in the
// transaction that creates or claims one. SessionsPerAgent is counted before the
// insert, so concurrent delegations to one agent can pass it together: an
// agent ends with at most SessionsPerAgent plus the number of concurrent
// delegations to it, minus one. Caps wrapped in another Quota keeps its
// checks but loses the transactional count.
type Caps struct {
	// AgentsPerUser caps the enabled agents one human owns, counted on
	// CreateAgent and ClaimAgent. Disabled agents don't count.
	AgentsPerUser int
	// SessionsPerAgent caps the live sessions one agent holds, counted on
	// Delegate.
	SessionsPerAgent int
}

// Check implements [Quota].
func (c Caps) Check(ctx context.Context, r QuotaRequest) error {
	switch r.Action {
	case ActionCreateAgent, ActionClaimAgent:
		return atMost(ctx, c.AgentsPerUser, r.Agents)
	case ActionDelegate:
		return atMost(ctx, c.SessionsPerAgent, r.Sessions)
	}
	return nil
}

// atMost returns ErrQuotaExceeded when limit is positive and count returns
// limit or more.
func atMost(ctx context.Context, limit int, count func(context.Context) (int, error)) error {
	if limit <= 0 {
		return nil
	}
	n, err := count(ctx)
	switch {
	case err != nil:
		return err
	case n >= limit:
		return ErrQuotaExceeded
	}
	return nil
}

// WithQuota adds quotas, checked in order; the first refusal wins. Pass
// [Caps] or *Caps itself, not wrapped, for its agent cap to hold under
// concurrency. WithQuota reads AgentsPerUser for the store when it runs,
// so changing a *Caps afterwards doesn't change the store's cap. Without
// a quota, nothing is capped except the unclaimed agents of
// [SignupPolicy].MaxUnclaimed.
func WithQuota(qs ...Quota) Option {
	return func(s *Service) {
		for _, q := range qs {
			if q == nil {
				continue
			}
			s.quotas = append(s.quotas, q)
			if n := agentsPerUser(q); n > 0 && (s.agentCap == 0 || n < s.agentCap) {
				s.agentCap = n
			}
		}
	}
}

// agentsPerUser returns q's AgentsPerUser when q is a [Caps] or a non-nil
// *Caps, and 0 otherwise.
func agentsPerUser(q Quota) int {
	switch c := q.(type) {
	case Caps:
		return c.AgentsPerUser
	case *Caps:
		if c != nil {
			return c.AgentsPerUser
		}
	}
	return 0
}

// Errors returned when a quota refuses an action.
var (
	// ErrQuotaExceeded means a [Quota], the store's agent cap, or
	// [SignupPolicy].MaxUnclaimed refused the action. [SignupStore] and
	// [Store.InsertAgent] return it too.
	ErrQuotaExceeded = errors.New("auth: quota exceeded")
	// ErrQuotaUnavailable means a [Quota] returned an error other than
	// [ErrQuotaExceeded], so the library refused the action. Treat it as a
	// server error. The quota's error is wrapped.
	ErrQuotaUnavailable = errors.New("auth: quota unavailable")
)

// ReasonQuotaUnavailable is the reason recorded when a [Quota] fails.
const ReasonQuotaUnavailable Reason = "quota_unavailable"

// checkQuota runs every quota for an action by p. agent is the agent that
// receives a session, if any. It records an access_denied event for a
// refusal.
func (s *Service) checkQuota(ctx context.Context, action string, p Principal, agent AgentID) error {
	if len(s.quotas) == 0 {
		return nil
	}
	r := QuotaRequest{Action: action, Client: ClientFrom(ctx), User: p.User, Agent: agent, store: s.store, now: s.now()}
	for _, q := range s.quotas {
		err := q.Check(ctx, r)
		switch {
		case err == nil:
			continue
		case errors.Is(err, ErrQuotaExceeded):
			return s.overQuota(ctx, action, p)
		default:
			s.RecordAccessDenied(ctx, p, action, ReasonQuotaUnavailable)
			return fmt.Errorf("%w: %w", ErrQuotaUnavailable, err)
		}
	}
	return nil
}

// overQuota records that p was refused action by a quota, and returns the
// error for it.
func (s *Service) overQuota(ctx context.Context, action string, p Principal) error {
	s.RecordAccessDenied(ctx, p, action, ReasonQuotaExceeded)
	return rejected(ErrQuotaExceeded, ReasonQuotaExceeded)
}
