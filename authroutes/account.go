package authroutes

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// The account routes serve the account elements: the person's inbox of
// agent approvals, their sessions and agents, their activity, and the
// "That wasn't me" undo. Every one is for a human session only, and
// reads or changes only the signed-in person's own account.

// activityPage is how many events GET /activity returns.
const activityPage = 50

// chainCheckEvery is how often GET /activity verifies the whole audit
// chain. VerifyAudit reads every sealed event, so the routes share one
// result for this long instead of reading the log on every request.
const chainCheckEvery = time.Minute

// mountAccount registers the account routes.
func (h *handlers) mountAccount(mux *authhttp.Mux) {
	p := h.cfg.Prefix
	person := personOnly
	mux.HandleFunc("GET "+p+"/approvals", person("auth.approvals.list"), h.approvals)
	mux.HandleFunc("GET "+p+"/approvals/{id}", person("auth.approvals.view"), h.approval)
	mux.HandleFunc("POST "+p+"/approvals/{id}/begin", person("auth.approvals.begin"), h.approvalBegin)
	mux.HandleFunc("POST "+p+"/approvals/{id}/finish", person("auth.approvals.finish"), h.approvalFinish)
	mux.HandleFunc("POST "+p+"/approvals/{id}/deny", person("auth.approvals.deny"), h.approvalDeny)
	mux.HandleFunc("GET "+p+"/sessions", person("auth.sessions.list"), h.sessions)
	mux.HandleFunc("POST "+p+"/sessions/{id}/revoke", person("auth.sessions.revoke"), h.revokeSession)
	mux.HandleFunc("POST "+p+"/sessions/revoke-others", person("auth.sessions.revoke_others"), h.revokeOthers)
	mux.HandleFunc("GET "+p+"/activity", person("auth.activity"), h.activity)
	if h.cfg.Recovery != nil {
		mux.HandleFunc("GET "+p+"/recovery/sign-ins", person("auth.recovery.sign_ins"), h.recoverySignIns)
		mux.HandleFunc("POST "+p+"/recovery/undo", person("auth.recovery.undo"), h.recoveryUndo)
	}
}

// personOnly is the rule of a route for a human session only: an agent
// is refused, whoever it acts for.
func personOnly(action string) authhttp.Rule {
	return authhttp.Need(auth.Need{Action: action, Assurance: auth.AssuranceRecovering, Human: true})
}

// agentJSON names an agent for the person who owns it.
type agentJSON struct {
	ID   auth.AgentID `json:"id"`
	Name string       `json:"name"`
	// Type is the agent type it reported, for example "claude-code", or
	// empty. It is a label: trust it only when Verified is true.
	Type     string `json:"type,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

// agentNames looks up agents of the person behind p, once each. An agent
// that isn't theirs gets no name.
type agentNames struct {
	h    *handlers
	user auth.UserID
	seen map[auth.AgentID]*agentJSON
}

func (h *handlers) agentNames(p auth.Principal) *agentNames {
	return &agentNames{h: h, user: p.User, seen: map[auth.AgentID]*agentJSON{}}
}

func (n *agentNames) of(ctx context.Context, id auth.AgentID) *agentJSON {
	if id == "" {
		return nil
	}
	if a, ok := n.seen[id]; ok {
		return a
	}
	out := &agentJSON{ID: id}
	if a, err := n.h.svc.Agent(ctx, id); err == nil && a.Owner == n.user {
		out.Name, out.Type, out.Verified = a.Name, a.ClaimedType, a.TypeVerified
	}
	n.seen[id] = out
	return out
}

// approvalJSON is an approval as the routes answer it.
type approvalJSON struct {
	ID        string             `json:"id"`
	State     auth.ApprovalState `json:"state"`
	Agent     *agentJSON         `json:"agent"`
	Action    auth.Action        `json:"action"`
	ExpiresAt time.Time          `json:"expiresAt"`
}

func toApprovalJSON(ctx context.Context, names *agentNames, a *auth.Approval) approvalJSON {
	return approvalJSON{ID: a.ID, State: a.State, Agent: names.of(ctx, a.Agent), Action: a.Action, ExpiresAt: a.ExpiresAt}
}

// approvals answers the person's inbox: the approvals that wait for them.
func (h *handlers) approvals(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	list, err := h.svc.PendingApprovals(r.Context(), p)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	names := h.agentNames(p)
	items := make([]approvalJSON, 0, len(list))
	for i := range list {
		items = append(items, toApprovalJSON(r.Context(), names, &list[i]))
	}
	writeJSON(w, map[string]any{"items": items})
}

// readApproval returns the approval the path names, or writes the
// refusal. Service.Approval answers not found for anyone but its human.
func (h *handlers) readApproval(w http.ResponseWriter, r *http.Request) (auth.Principal, auth.Approval, bool) {
	p, _ := auth.FromContext(r.Context())
	a, err := h.svc.Approval(r.Context(), p, r.PathValue("id"))
	if err != nil {
		authhttp.Error(w, r, err)
		return p, a, false
	}
	return p, a, true
}

func (h *handlers) approval(w http.ResponseWriter, r *http.Request) {
	p, a, ok := h.readApproval(w, r)
	if !ok {
		return
	}
	writeJSON(w, toApprovalJSON(r.Context(), h.agentNames(p), &a))
}

func (h *handlers) approvalBegin(w http.ResponseWriter, r *http.Request) {
	p, a, ok := h.readApproval(w, r)
	if !ok {
		return
	}
	if a.State != auth.ApprovalPending {
		authhttp.Error(w, r, auth.ErrNotFound)
		return
	}
	opts, err := h.cfg.Passkeys.BeginApproval(r.Context(), p, a)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *handlers) approvalFinish(w http.ResponseWriter, r *http.Request) {
	p, a, ok := h.readApproval(w, r)
	if !ok {
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	proof, err := h.cfg.Passkeys.FinishApproval(r.Context(), p, body)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	if err := h.svc.Approve(r.Context(), p, a.ID, proof); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]auth.ApprovalState{"state": auth.ApprovalApproved})
}

func (h *handlers) approvalDeny(w http.ResponseWriter, r *http.Request) {
	p, a, ok := h.readApproval(w, r)
	if !ok {
		return
	}
	if err := h.svc.Deny(r.Context(), p, a.ID); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]auth.ApprovalState{"state": auth.ApprovalDenied})
}

// sessionNodeJSON is one session in the person's tree.
type sessionNodeJSON struct {
	ID         auth.SessionID    `json:"id"`
	Kind       string            `json:"kind"`
	Agent      *agentJSON        `json:"agent,omitempty"`
	Name       string            `json:"name,omitempty"`
	Client     string            `json:"client,omitempty"`
	Device     string            `json:"device,omitempty"`
	UserAgent  string            `json:"userAgent,omitempty"`
	CreatedAt  time.Time         `json:"createdAt"`
	LastSeenAt time.Time         `json:"lastSeenAt"`
	ExpiresAt  time.Time         `json:"expiresAt"`
	Children   []sessionNodeJSON `json:"children"`
}

// kindNames names session kinds for the browser. An OAuth grant's
// refresh session is the root of that app's connection, so it is an app
// too; its access tokens are its children.
var kindNames = map[auth.SessionKind]string{
	auth.SessionHuman: "device", auth.SessionAgent: "agent", auth.SessionPAT: "token", auth.SessionOAuth: "app",
	auth.SessionRefresh: "app",
}

func (h *handlers) sessions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	tree, err := h.svc.SessionTree(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]any{"current": p.Session, "items": sessionNodes(r.Context(), h.agentNames(p), tree)})
}

func sessionNodes(ctx context.Context, names *agentNames, ns []auth.SessionNode) []sessionNodeJSON {
	out := make([]sessionNodeJSON, 0, len(ns))
	for i := range ns {
		s := &ns[i].Session
		kind, ok := kindNames[s.Kind]
		if !ok {
			kind = "other"
		}
		out = append(out, sessionNodeJSON{
			ID: s.ID, Kind: kind, Agent: names.of(ctx, s.Agent), Name: s.Name, Client: s.Client,
			Device: s.Device, UserAgent: s.UserAgent, CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt,
			ExpiresAt: s.ExpiresAt, Children: sessionNodes(ctx, names, ns[i].Children),
		})
	}
	return out
}

// revokeSession ends one of the person's own sessions and every session
// delegated from it. RevokeOwn answers not found for anyone else's.
func (h *handlers) revokeSession(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h.svc.RevokeOwn(r.Context(), p, auth.SessionID(r.PathValue("id"))); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]bool{"revoked": true})
}

// revokeOthers signs the person out of every other device. It needs a
// recent sign-in, so a stale session gets a step-up challenge.
func (h *handlers) revokeOthers(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	n, err := h.svc.RevokeOthers(r.Context(), p)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, map[string]int{"revoked": n})
}

// eventJSON is one audit event as the activity route answers it. It
// leaves out the client key, such as an IP address, and the receipt that
// approval_granted carries.
type eventJSON struct {
	Seq     int64          `json:"seq"`
	Kind    auth.EventKind `json:"kind"`
	At      time.Time      `json:"at"`
	Agent   *agentJSON     `json:"agent,omitempty"`
	Session auth.SessionID `json:"session,omitempty"`
	// ByAgent is true when the agent did it, rather than the person to
	// or for the agent.
	ByAgent bool          `json:"byAgent,omitempty"`
	Methods []auth.Method `json:"methods,omitempty"`
	Action  string        `json:"action,omitempty"`
	Reason  string        `json:"reason,omitempty"`
	Count   int           `json:"count,omitempty"`
	// Summary is an approval's action summary.
	Summary string `json:"summary,omitempty"`
	// Seal is the event's chain hash in hex, once it is sealed.
	Seal string `json:"seal,omitempty"`
}

// chainChecker shares one audit chain check among every request. It
// refreshes the result in the background at most once per interval, one
// check at a time, under a context no request can cancel.
//
// A real result is verified, or tampered ([auth.ErrAuditTampered]).
// Tampered is kept at once, and only a later verification replaces it.
// Verified counts for 3 intervals. A check that fails for another reason,
// such as a timeout or a store error, is recorded as a failed attempt; it
// never extends a verified result, so a log whose reads fail stops
// showing verified within 3 intervals.
type chainChecker struct {
	verify  func(context.Context) error
	now     func() time.Time
	every   time.Duration
	timeout time.Duration

	mu         sync.Mutex
	known      bool      // a real result exists
	verified   bool      // the last real result
	resultAt   time.Time // when the last real result was found
	checkedAt  time.Time // when the last check finished, whatever its result
	lastFailed bool      // the last check couldn't run
	started    time.Time
	inflight   chan struct{}
}

// chainCheckTimeout bounds one check of the audit chain.
const chainCheckTimeout = 30 * time.Second

// chainVerifiedFor is how many intervals a verified result counts.
const chainVerifiedFor = 3

func newChainChecker(svc *auth.Service) *chainChecker {
	return &chainChecker{
		verify: func(ctx context.Context) error {
			_, err := svc.VerifyAudit(ctx)
			return err
		},
		now: svc.Runtime().Now, every: chainCheckEvery, timeout: chainCheckTimeout,
	}
}

// Chain states that GET /activity answers.
const (
	// chainVerified: a check verified the chain within 3 intervals.
	chainVerified = "verified"
	// chainTampered: a check found a changed event.
	chainTampered = "tampered"
	// chainUnknown: no check has finished yet.
	chainUnknown = "unknown"
	// chainUnavailable: checks fail, and no recent real result exists.
	chainUnavailable = "unavailable"
)

// chainView is the chain state as a request sees it.
type chainView struct {
	State string
	// VerifiedAt is when the chain last verified, set when State is
	// verified.
	VerifiedAt time.Time
	// CheckedAt is when the last check finished, and LastFailed whether it
	// couldn't run.
	CheckedAt  time.Time
	LastFailed bool
}

// state answers the chain's state. It starts a background check when the
// last one started an interval ago or more. Until a check has finished,
// it waits for one while ctx lasts.
func (c *chainChecker) state(ctx context.Context) chainView {
	c.mu.Lock()
	now := c.now()
	if c.inflight == nil && (c.started.IsZero() || now.Sub(c.started) >= c.every) {
		done := make(chan struct{})
		c.inflight, c.started = done, now
		go c.run(context.WithoutCancel(ctx), done)
	}
	wait, finished := c.inflight, !c.checkedAt.IsZero()
	c.mu.Unlock()
	if !finished && wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v := chainView{CheckedAt: c.checkedAt, LastFailed: c.lastFailed}
	switch {
	case c.known && !c.verified:
		v.State = chainTampered
	case c.known && c.now().Sub(c.resultAt) < chainVerifiedFor*c.every:
		v.State, v.VerifiedAt = chainVerified, c.resultAt
	case c.lastFailed:
		v.State = chainUnavailable
	default:
		v.State = chainUnknown
	}
	return v
}

func (c *chainChecker) run(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	err := c.verify(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkedAt = c.now()
	c.lastFailed = err != nil && !errors.Is(err, auth.ErrAuditTampered)
	if !c.lastFailed {
		c.known, c.verified, c.resultAt = true, err == nil, c.checkedAt
	}
	c.inflight = nil
	close(done)
}

// activity answers the person's latest audit events, newest first, and
// the state of the audit chain: verified, tampered, unknown before the
// first check finishes, or unavailable when checks fail. Pass before, the seq of the last
// event shown, for the next page.
func (h *handlers) activity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	f := auth.EventFilter{User: p.User, Descending: true, Limit: activityPage}
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			authhttp.Error(w, r, errors.Join(auth.ErrInvalidInput, errors.New("before must be a positive event seq")))
			return
		}
		f.BeforeSeq = n
	}
	evs, err := h.svc.Events(ctx, f)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	names := h.agentNames(p)
	items := make([]eventJSON, 0, len(evs))
	sealed := 0
	for i := range evs {
		ev := &evs[i]
		e := eventJSON{
			Seq: ev.Seq, Kind: ev.Kind, At: ev.At, Agent: names.of(ctx, ev.Agent), Session: ev.Session,
			ByAgent: ev.Agent != "" && ev.Actor.IsZero() && !doneToAgent[ev.Kind],
			Methods: ev.Methods, Action: ev.Action, Reason: string(ev.Reason), Count: ev.Count,
		}
		if ev.Kind == auth.EventApprovalRequested || ev.Kind == auth.EventApprovalDenied || ev.Kind == auth.EventApprovalRedeemed {
			e.Summary = ev.Detail
		}
		if ev.Pos > 0 {
			e.Seal = hex.EncodeToString(ev.Hash[:])
			sealed++
		}
		items = append(items, e)
	}
	v := h.chain.state(ctx)
	chain := map[string]any{
		"state": v.State, "verified": v.State == chainVerified, "last_check_failed": v.LastFailed,
		"sealed": sealed, "total": len(items),
	}
	if !v.CheckedAt.IsZero() {
		chain["checked_at"] = v.CheckedAt
	}
	if !v.VerifiedAt.IsZero() {
		chain["verified_at"] = v.VerifiedAt
	}
	writeJSON(w, map[string]any{"items": items, "chain": chain})
}

// doneToAgent holds the event kinds with an agent that are done to or
// for the agent, rather than by it.
var doneToAgent = map[auth.EventKind]bool{
	auth.EventAgentCreated: true, auth.EventAgentRevoked: true, auth.EventAgentClaimed: true,
	auth.EventApprovalGranted: true, auth.EventApprovalDenied: true,
}

// recoverySignInJSON is a sign-in with a recovery code that the person
// can still undo, and what that session changed.
type recoverySignInJSON struct {
	Session auth.SessionID   `json:"session"`
	At      time.Time        `json:"at"`
	UndoBy  time.Time        `json:"undoBy"`
	Device  string           `json:"device,omitempty"`
	Changes []auth.EventKind `json:"changes"`
}

func (h *handlers) recoverySignIns(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	list, err := h.svc.RecoverySignIns(ctx, p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	items := make([]recoverySignInJSON, 0, len(list))
	if len(list) > 0 {
		evs, err := h.svc.Events(ctx, auth.EventFilter{User: p.User, Descending: true, Limit: 200})
		if err != nil {
			authhttp.Error(w, r, err)
			return
		}
		sessions, err := h.svc.Sessions(ctx, p.User)
		if err != nil {
			authhttp.Error(w, r, err)
			return
		}
		for _, s := range list {
			items = append(items, recoveryChanges(s, sessions, evs))
		}
	}
	writeJSON(w, map[string]any{"items": items})
}

// recoveryChanges describes recovery sign-in s: its device and the
// changes its session made, oldest first, from evs, newest first.
func recoveryChanges(s auth.RecoverySignIn, sessions []auth.SessionInfo, evs []auth.Event) recoverySignInJSON {
	it := recoverySignInJSON{Session: s.Session, At: s.At, UndoBy: s.UndoBy, Changes: []auth.EventKind{}}
	for i := range sessions {
		if sessions[i].ID == s.Session {
			it.Device = sessions[i].Device
		}
	}
	for i := len(evs) - 1; i >= 0; i-- {
		ev := &evs[i]
		mine := ev.Session == s.Session || ev.Actor.Session == s.Session
		if mine && ev.Kind != auth.EventSessionStarted && ev.Kind != auth.EventRecoveryCodeUsed {
			it.Changes = append(it.Changes, ev.Kind)
		}
	}
	return it
}

// recoveryUndo reverses a recovery sign-in the person says wasn't them.
// UndoRecovery answers not found for a session that isn't one of theirs.
func (h *handlers) recoveryUndo(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var in struct {
		Session auth.SessionID `json:"session"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.svc.UndoRecovery(r.Context(), p, in.Session)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeJSON(w, res)
}
