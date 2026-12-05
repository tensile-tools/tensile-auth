package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

	"tensile.tools/auth/internal/token"
)

// Service creates, authenticates, rotates and revokes sessions. It is safe
// for concurrent use.
type Service struct {
	store     Store
	policy    Policy
	now       func() time.Time
	rand      io.Reader
	log       *slog.Logger
	observe   Observer
	limiter   Limiter
	quotas    []Quota
	agentCap  int // the smallest Caps.AgentsPerUser passed to WithQuota, or 0
	failures  failureLog
	signup    *SignupPolicy  // nil while signup is off
	overrides *overrideCache // nil unless WithSignupOverrides
	// requireKeys refuses to create agent sessions that aren't bound to a
	// key. See RequireAgentKeys.
	requireKeys bool
	brand       string
	prefixLen   int
	// needs holds what WithNeeds set, by Action.
	needs map[string]Need
	// recoveryHold is what WithRecoveryHold set, or nil for the default.
	recoveryHold *time.Duration
	// recoveryGate is what WithRecoveryGate set, or nil for none.
	recoveryGate *RecoveryGate
	// devtools is set by WithDevTools.
	devtools bool
	// waits holds the agents that wait for an approval.
	waits approvalWaits
	// approvalURL is what WithApprovalURL set.
	approvalURL string
	// notify is what WithApprovalNotifier set, and notifying holds a slot
	// for each notification that runs.
	notify    ApprovalNotifier
	notifying chan struct{}
	// auditKey is what WithAuditKey set, and auditKeySet whether it ran.
	auditKey    []byte
	auditKeySet bool
}

// Option configures a [Service].
type Option func(*Service)

// WithPolicy replaces [DefaultPolicy].
func WithPolicy(p Policy) Option { return func(s *Service) { s.policy = p } }

// WithClock sets the time source, for tests. The default is time.Now.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithLogger sets the logger for internal warnings, such as a detected
// token reuse or a panicking observer. The default discards logs.
func WithLogger(l *slog.Logger) Option { return func(s *Service) { s.log = l } }

// WithObserver sets the function that receives events. See [Observer].
func WithObserver(o Observer) Option { return func(s *Service) { s.observe = o } }

// WithTokenBrand sets the token prefix brand, 2 to 6 lowercase letters. The
// default "ts" produces tokens like "tss_…" and "tsa_…". Changing it
// invalidates every existing token.
func WithTokenBrand(brand string) Option { return func(s *Service) { s.brand = brand } }

// New returns a Service backed by store.
func New(store Store, opts ...Option) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	s := &Service{
		store:   store,
		policy:  DefaultPolicy(),
		now:     time.Now,
		rand:    rand.Reader,
		log:     slog.New(slog.DiscardHandler),
		brand:   "ts",
		observe: nil,
	}
	for _, opt := range opts {
		opt(s)
	}
	s.policy = s.policy.withDefaults()
	if err := s.policy.validate(); err != nil {
		return nil, err
	}
	if err := s.validateGuards(); err != nil {
		return nil, err
	}
	if err := token.ValidateBrand(s.brand); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	if s.failures.limits == (FailureLimits{}) {
		s.failures.limits = DefaultFailureLimits()
	}
	if err := s.failures.limits.validate(); err != nil {
		return nil, err
	}
	if err := s.checkSignup(); err != nil {
		return nil, err
	}
	if err := s.checkOverrides(); err != nil {
		return nil, err
	}
	if err := validApprovalURL(s.approvalURL); err != nil {
		return nil, err
	}
	if err := s.checkAuditKey(); err != nil {
		return nil, err
	}
	s.notifying = make(chan struct{}, MaxApprovalNotifications)
	if s.now == nil || s.log == nil {
		return nil, fmt.Errorf("%w: nil clock or logger", ErrInvalidInput)
	}
	s.prefixLen = len(s.brand) + 2
	if s.limiter == nil {
		s.log.LogAttrs(context.Background(), slog.LevelWarn,
			"auth: no rate limiter configured; sign-in attempts are not throttled")
	}
	return s, nil
}

// StartOptions configures [Service.StartSession].
type StartOptions struct {
	// Scopes the session holds. Delegated sessions can only narrow them.
	Scopes []string
	// AuthenticatedAt is when the human proved who they are. Zero means now.
	// Don't set it together with Proofs.
	AuthenticatedAt time.Time
	// Proofs record how the human signed in, as returned by factor packages.
	// Each must be for the same user and at most MaxProofAge old. The
	// session's Methods and AuthenticatedAt come from them.
	Proofs []Proof
	// Device labels the device, for example "Chrome on macOS", at most 128
	// bytes, and UserAgent is the request's user agent, cut to 256 bytes.
	// People see them on their list of sessions. authhttp.SignIn sets both
	// from the request.
	Device    string
	UserAgent string
	// Bridged starts a session for a sign-in that the application
	// performed with its own login, as authhttp.Bridge does. The
	// session's Methods hold [MethodBridged] next to the methods of
	// Proofs, which makes it [Principal.BridgedOnly] unless a proof is a
	// stronger factor. Without Proofs, AuthenticatedAt is required: the
	// session is never fresher than the application's sign-in.
	Bridged bool
	// MaxAge, when positive, ends the session MaxAge after it starts,
	// before the policy's HumanMax.
	MaxAge time.Duration
}

// StartSession creates a human session for u. Call it after the application
// has authenticated the human.
func (s *Service) StartSession(ctx context.Context, u UserID, o StartOptions) (Token, Principal, error) {
	if err := validateID("user", string(u)); err != nil {
		return Token{}, Principal{}, err
	}
	scopes, err := normalizeScopes(o.Scopes)
	if err != nil {
		return Token{}, Principal{}, err
	}
	now := s.now()
	authAt, methods, err := startAuth(u, o, now)
	if err != nil {
		return Token{}, Principal{}, err
	}
	if o.MaxAge < 0 {
		return Token{}, Principal{}, fmt.Errorf("%w: negative MaxAge", ErrInvalidInput)
	}
	expires := now.Add(s.policy.HumanMax)
	if o.MaxAge > 0 && o.MaxAge < s.policy.HumanMax {
		expires = now.Add(o.MaxAge)
	}
	if serr := s.spendReserved(ctx, o.Proofs); serr != nil {
		return Token{}, Principal{}, serr
	}
	rec := SessionRecord{
		Kind:            SessionHuman,
		User:            u,
		Scopes:          scopes,
		CreatedAt:       now,
		AuthenticatedAt: authAt,
		Methods:         methods,
		LastSeenAt:      now,
		IdleTimeout:     s.policy.HumanIdle,
		ExpiresAt:       expires,
		Device:          cleanFieldTo(o.Device, maxDeviceLen),
		UserAgent:       cleanFieldTo(o.UserAgent, maxUserAgentLen),
		RotatedAt:       now,
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionStarted, At: now, User: u, Methods: methods, Factor: factorsOf(o.Proofs)}
	tok, err := s.insert(ctx, &rec, token.KindHumanSession, &ev)
	if err != nil {
		return Token{}, Principal{}, err
	}
	s.emit(ctx, ev)
	return tok, principalOf(&rec), nil
}

// startAuth returns the authentication time and methods for a new session.
func startAuth(u UserID, o StartOptions, now time.Time) (time.Time, []Method, error) {
	var bridged []Method
	if o.Bridged {
		bridged = []Method{MethodBridged}
	}
	if len(o.Proofs) > 0 {
		if !o.AuthenticatedAt.IsZero() {
			return time.Time{}, nil, fmt.Errorf("%w: set Proofs or AuthenticatedAt, not both", ErrInvalidInput)
		}
		methods, at, err := checkProofs(u, o.Proofs, now)
		if err != nil {
			return time.Time{}, nil, err
		}
		return at, mergeMethods(methods, bridged), nil
	}
	authAt := o.AuthenticatedAt
	switch {
	case authAt.IsZero() && o.Bridged:
		// The application's sign-in time is the session's: never now
		// unless the application says so.
		return time.Time{}, nil, fmt.Errorf("%w: a bridged session needs AuthenticatedAt or Proofs", ErrInvalidInput)
	case authAt.IsZero():
		authAt = now
	}
	if authAt.After(now) {
		return time.Time{}, nil, fmt.Errorf("%w: AuthenticatedAt is in the future", ErrInvalidInput)
	}
	return authAt, bridged, nil
}

// factorsOf joins the factor IDs of proofs for the audit log.
func factorsOf(proofs []Proof) string {
	ids := make([]string, 0, len(proofs))
	for _, p := range proofs {
		if p.Factor != "" {
			ids = append(ids, p.Factor)
		}
	}
	return strings.Join(ids, ",")
}

// AgentSpec describes an agent to create.
type AgentSpec struct {
	// Name is shown to humans, for example "Claude Code on laptop".
	Name string
	// Scopes is the most any session of this agent may ever hold.
	Scopes []string
}

const maxAgentNameLen = 100

// CreateAgent registers an agent owned by the human behind owner. The
// agent's scopes must be a subset of owner's. Agents cannot create agents.
// A quota set with [WithQuota] can refuse it with [ErrQuotaExceeded].
// When the store is an [EmailStore] and the account's address isn't
// confirmed, it returns a [*Refusal] with [CodeEmailUnverified]; an
// account without an address is unaffected. An owner that is
// [Principal.BridgedOnly] gets [ErrStrongerFactorRequired].
func (s *Service) CreateAgent(ctx context.Context, owner Principal, spec AgentSpec) (Agent, error) {
	if owner.IsAgent() {
		return Agent{}, fmt.Errorf("%w: only human sessions can create agents", ErrInvalidInput)
	}
	if owner.BridgedOnly() {
		s.RecordAccessDenied(ctx, owner, ActionCreateAgent, ReasonBridged)
		return Agent{}, ErrStrongerFactorRequired
	}
	if err := validateID("user", string(owner.User)); err != nil {
		return Agent{}, err
	}
	if err := validateName(spec.Name); err != nil {
		return Agent{}, err
	}
	scopes, err := normalizeScopes(spec.Scopes)
	if err != nil {
		return Agent{}, err
	}
	if !isSubset(scopes, owner.Scopes) {
		s.RecordAccessDenied(ctx, owner, ActionCreateAgent, ReasonScopeExceeded)
		return Agent{}, ErrScopeExceeded
	}
	if err := s.checkEmailGate(ctx, owner, ActionCreateAgent); err != nil {
		return Agent{}, err
	}
	if err := s.checkQuota(ctx, ActionCreateAgent, owner, ""); err != nil {
		return Agent{}, err
	}
	return s.insertAgent(ctx, owner, spec.Name, scopes)
}

func (s *Service) insertAgent(ctx context.Context, owner Principal, name string, scopes []string) (Agent, error) {
	id, err := s.newID("agt")
	if err != nil {
		return Agent{}, err
	}
	now := s.now()
	a := Agent{ID: AgentID(id), Owner: owner.User, Name: name, Scopes: scopes, CreatedAt: now}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventAgentCreated, At: now, User: owner.User, Agent: a.ID, Session: owner.Session}
	switch err := s.store.InsertAgent(ctx, a, s.agentCap, ev); {
	case errors.Is(err, ErrQuotaExceeded):
		return Agent{}, s.overQuota(ctx, ActionCreateAgent, owner)
	case err != nil:
		return Agent{}, storeErr("insert agent", err)
	}
	s.emit(ctx, ev)
	return a, nil
}

// DelegateSpec describes a session to delegate.
type DelegateSpec struct {
	// Name labels the token for people, for example "Claude Code, task
	// 14", at most 128 bytes. It appears as SessionInfo.Name on the
	// session tree. Empty means no label.
	Name string
	// Agent the new session belongs to. Required when the parent is a human
	// session, and must be owned by the parent's user. When the parent is an
	// agent session it must be empty or the parent's own agent: an agent can
	// delegate to sub-sessions of itself, never to a different agent.
	Agent AgentID
	// Scopes for the new session. They must be held by both the parent and
	// the agent.
	Scopes []string
	// TTL is the requested lifetime. Zero means Policy.AgentMax, cut short
	// to the parent's expiry. A non-zero TTL that exceeds either fails with
	// ErrExpiryExceeded.
	TTL time.Duration
	// KeyThumbprint binds the new session to the agent's public key: its
	// RFC 7638 JWK SHA-256 thumbprint, base64url-encoded without padding
	// (43 characters), as the jkt confirmation of RFC 9449. A bound token
	// works only with a proof of possession of the key. See [KeyProof].
	//
	// Empty means the parent's binding: a session delegated from a bound
	// session is always bound, to the parent's key or to its own. An
	// unbound parent produces an unbound session, unless the service was
	// created with [RequireAgentKeys], which refuses it.
	KeyThumbprint string
}

// Delegate creates an agent session from parent. The new session's user,
// and the human's authentication time, are inherited from parent and cannot
// be set by the caller. A quota set with [WithQuota] can refuse it with
// [ErrQuotaExceeded]. From a parent that isn't an agent's session, the
// email address rule of [Service.CreateAgent] applies too. A parent that
// is [Principal.BridgedOnly], including a token a bridged session
// approved, gets [ErrStrongerFactorRequired].
func (s *Service) Delegate(ctx context.Context, parent Principal, spec DelegateSpec) (Token, Principal, error) {
	now := s.now()
	if parent.Session == "" || (parent.User == "" && !parent.Unclaimed()) {
		return Token{}, Principal{}, fmt.Errorf("%w: parent is not an authenticated principal", ErrInvalidInput)
	}
	if !now.Before(parent.ExpiresAt) {
		return Token{}, Principal{}, ErrParentInactive
	}
	if parent.Depth+1 > s.policy.MaxDepth {
		return Token{}, Principal{}, ErrDepthExceeded
	}
	agent, err := s.delegateAgent(ctx, parent, spec.Agent)
	if err != nil {
		return Token{}, Principal{}, err
	}
	scopes, err := normalizeScopes(spec.Scopes)
	if err != nil {
		return Token{}, Principal{}, err
	}
	if !isSubset(scopes, parent.Scopes) || (parent.Unclaimed() && !s.inSandbox(ctx, scopes)) {
		s.RecordAccessDenied(ctx, parent, ActionDelegate, ReasonScopeExceeded)
		return Token{}, Principal{}, ErrScopeExceeded
	}
	if !isSubset(scopes, agent.Scopes) {
		s.RecordAccessDenied(ctx, parent, ActionDelegate, ReasonScopeExceeded)
		return Token{}, Principal{}, errAgentScopeExceeded
	}
	expires, err := s.delegateExpiry(now, parent.ExpiresAt, spec.TTL)
	if err != nil {
		return Token{}, Principal{}, err
	}
	jkt, err := s.admitDelegation(ctx, parent, agent.ID, spec.KeyThumbprint)
	if err != nil {
		return Token{}, Principal{}, err
	}
	rec := SessionRecord{
		Kind:            SessionAgent,
		Name:            cleanFieldTo(spec.Name, maxDeviceLen),
		KeyThumbprint:   jkt,
		User:            parent.User,
		Agent:           agent.ID,
		Parent:          parent.Session,
		Depth:           parent.Depth + 1,
		Scopes:          scopes,
		CreatedAt:       now,
		AuthenticatedAt: parent.AuthenticatedAt,
		Methods:         slices.Clone(parent.Methods),
		LastSeenAt:      now,
		IdleTimeout:     min(s.policy.AgentIdle, expires.Sub(now)),
		ExpiresAt:       expires,
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionDelegated, At: now, User: rec.User, Agent: rec.Agent, Parent: rec.Parent}
	tok, err := s.insert(ctx, &rec, token.KindAgentSession, &ev)
	if err != nil {
		return Token{}, Principal{}, err
	}
	s.emit(ctx, ev)
	return tok, principalOf(&rec), nil
}

// admitDelegation runs the email address gate and the quota for a
// delegation to agent, then returns the key the new session binds to.
func (s *Service) admitDelegation(ctx context.Context, parent Principal, agent AgentID, key string) (string, error) {
	if parent.BridgedOnly() {
		// A session from the application's own login, or a token it
		// approved, doesn't mint agent credentials.
		s.RecordAccessDenied(ctx, parent, ActionDelegate, ReasonBridged)
		return "", ErrStrongerFactorRequired
	}
	if err := s.checkEmailGate(ctx, parent, ActionDelegate); err != nil {
		return "", err
	}
	if err := s.checkQuota(ctx, ActionDelegate, parent, agent); err != nil {
		return "", err
	}
	return s.bindKey(parent.KeyThumbprint, key)
}

func (s *Service) delegateAgent(ctx context.Context, parent Principal, id AgentID) (Agent, error) {
	switch {
	case parent.IsAgent() && id != "" && id != parent.Agent:
		return Agent{}, fmt.Errorf("%w: an agent can only delegate to itself", ErrInvalidInput)
	case parent.IsAgent():
		id = parent.Agent
	case id == "":
		return Agent{}, fmt.Errorf("%w: DelegateSpec.Agent is required for a human parent", ErrInvalidInput)
	}
	a, err := s.store.Agent(ctx, id)
	if err != nil {
		return Agent{}, storeErr("load agent", err)
	}
	if a.Owner != parent.User {
		s.RecordAccessDenied(ctx, parent, ActionDelegate, ReasonNotAgentOwner)
		return Agent{}, ErrNotAgentOwner
	}
	if !a.DisabledAt.IsZero() {
		return Agent{}, ErrAgentInactive
	}
	return a, nil
}

func (s *Service) delegateExpiry(now, parentExpiry time.Time, ttl time.Duration) (time.Time, error) {
	switch {
	case ttl < 0:
		return time.Time{}, fmt.Errorf("%w: negative TTL", ErrInvalidInput)
	case ttl == 0:
		return minTime(now.Add(s.policy.AgentMax), parentExpiry), nil
	case ttl > s.policy.AgentMax || now.Add(ttl).After(parentExpiry):
		return time.Time{}, ErrExpiryExceeded
	default:
		return now.Add(ttl), nil
	}
}

// Authenticate returns the principal for a raw token. Every failure
// matches [ErrUnauthenticated]; a store failure returns a different error,
// which callers should treat as a server error, not a rejected token.
//
// Authenticate always reads the store, so revocation is immediate.
//
// A token bound to a key authenticates only when ctx carries a [KeyProof]
// from that key for this token; see [WithKeyProof].
func (s *Service) Authenticate(ctx context.Context, raw string) (Principal, error) {
	rec, _, err := s.lookup(ctx, raw, "authenticate", lookupAuth)
	if err != nil {
		return Principal{}, err
	}
	return principalOf(&rec), nil
}

// Rotate replaces a human session's token and returns the new one. The old
// token keeps working for Policy.RotateGrace; after that, presenting it
// revokes the whole session tree. Call it on scope changes and
// periodically for browser sessions. [Service.StepUp] rotates too.
func (s *Service) Rotate(ctx context.Context, raw string) (Token, error) {
	rec, match, err := s.lookup(ctx, raw, "rotate", lookupAuth)
	if err != nil {
		return Token{}, err
	}
	if rec.Kind != SessionHuman {
		return Token{}, ErrNotRotatable
	}
	if match != MatchCurrent {
		return Token{}, ErrRotateConflict
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindHumanSession)
	if err != nil {
		return Token{}, err
	}
	now := s.now()
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionRotated, At: now, User: rec.User, Agent: rec.Agent, Session: rec.ID}
	swap := Swap{Old: token.Hash(raw), Next: token.Hash(secret), GraceUntil: now.Add(s.policy.RotateGrace), At: now}
	err = s.store.SwapToken(ctx, rec.ID, swap, ev)
	if err != nil {
		return Token{}, storeErr("swap token", err)
	}
	s.emit(ctx, ev)
	return newToken(secret, s.prefixLen), nil
}

// StepUp records that the human behind a session just proved who they are
// again, for example before a sensitive action. It checks the proofs,
// rotates the token, sets the session's AuthenticatedAt to the latest
// proof, and adds the proofs' methods, all in one store operation. It
// returns the new token, which the client must use from now on.
//
// Only the new token is elevated: the rotated-out token keeps its old
// AuthenticatedAt during its grace window, and agent sessions delegated
// earlier are unchanged. StepUp rejects agent sessions with ErrNotRotatable,
// and a token that is already rotated out with ErrRotateConflict. It
// rejects a [MethodFederated] proof with ErrInvalidInput, because a sign-in
// through an external identity provider never makes a session fresh. It
// refuses proofs that are all [MethodPassword] with a [*Refusal] that has
// [CodeStrongerFactorRequired] when the account has a passkey or a
// confirmed TOTP factor, because a password never stands in for a
// stronger factor.
func (s *Service) StepUp(ctx context.Context, raw string, proofs ...Proof) (Token, Principal, error) {
	rec, match, err := s.lookup(ctx, raw, "step_up", lookupAuth)
	if err != nil {
		return Token{}, Principal{}, err
	}
	switch {
	case rec.Kind != SessionHuman:
		return Token{}, Principal{}, ErrNotRotatable
	case match != MatchCurrent:
		return Token{}, Principal{}, ErrRotateConflict
	}
	now := s.now()
	if slices.ContainsFunc(proofs, func(p Proof) bool { return p.Method == MethodFederated }) {
		return Token{}, Principal{}, fmt.Errorf("%w: a federated sign-in can't step a session up", ErrInvalidInput)
	}
	methods, at, err := checkProofs(rec.User, proofs, now)
	if err != nil {
		return Token{}, Principal{}, err
	}
	if rerr := s.refusePasswordProofs(ctx, principalOf(&rec), actionStepUp, proofs); rerr != nil {
		return Token{}, Principal{}, rerr
	}
	if serr := s.spendReserved(ctx, proofs); serr != nil {
		return Token{}, Principal{}, serr
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindHumanSession)
	if err != nil {
		return Token{}, Principal{}, err
	}
	rec.Methods = mergeMethods(rec.Methods, methods)
	rec.AuthenticatedAt = at
	swap := Swap{
		Old: token.Hash(raw), Next: token.Hash(secret), GraceUntil: now.Add(s.policy.RotateGrace),
		AuthenticatedAt: at, Methods: rec.Methods, At: now,
	}
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx),
		Kind: EventSessionSteppedUp, At: now, User: rec.User, Session: rec.ID,
		Methods: methods, Factor: factorsOf(proofs),
	}
	if err := s.store.SwapToken(ctx, rec.ID, swap, ev); err != nil {
		return Token{}, Principal{}, storeErr("step up", err)
	}
	s.emit(ctx, ev)
	return newToken(secret, s.prefixLen), principalOf(&rec), nil
}

// Revoke revokes a session and every session delegated from it. There is no
// way to revoke a session without its descendants.
func (s *Service) Revoke(ctx context.Context, id SessionID) error {
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionRevoked, At: s.now(), Session: id}
	n, err := s.store.RevokeTree(ctx, id, ev)
	if err != nil {
		return storeErr("revoke session", err)
	}
	ev.Count = n
	s.emit(ctx, ev)
	return nil
}

// RevokeUser revokes every session of u, human and agent.
func (s *Service) RevokeUser(ctx context.Context, u UserID) error {
	if err := validateID("user", string(u)); err != nil {
		return err
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventUserRevoked, At: s.now(), User: u}
	n, err := s.store.RevokeUser(ctx, u, ev)
	if err != nil {
		return storeErr("revoke user", err)
	}
	ev.Count = n
	s.emit(ctx, ev)
	return nil
}

// RevokeAgent disables the agent, so no new sessions can be delegated to it,
// and revokes all of its sessions, in one transaction.
func (s *Service) RevokeAgent(ctx context.Context, id AgentID) error {
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventAgentRevoked, At: s.now(), Agent: id}
	n, err := s.store.RevokeAgent(ctx, id, ev)
	if err != nil {
		return storeErr("revoke agent", err)
	}
	ev.Count = n
	s.emit(ctx, ev)
	return nil
}

// Sessions lists every session of u, including revoked and expired ones
// that have not been pruned.
func (s *Service) Sessions(ctx context.Context, u UserID) ([]SessionInfo, error) {
	// An empty user would list the sessions of every unclaimed agent.
	if u == "" {
		return nil, fmt.Errorf("%w: empty user", ErrInvalidInput)
	}
	recs, err := s.store.ListSessions(ctx, u)
	if err != nil {
		return nil, storeErr("list sessions", err)
	}
	out := make([]SessionInfo, 0, len(recs))
	for i := range recs {
		out = append(out, infoOf(&recs[i]))
	}
	return out, nil
}

// Prune deletes sessions past their absolute expiry, expired ceremonies
// when the store is also a [FactorStore], and expired device codes when it
// is a [DeviceStore]. It returns how many sessions were
// deleted. Run it periodically.
func (s *Service) Prune(ctx context.Context) (int, error) {
	now := s.now()
	n, err := s.store.DeleteExpired(ctx, now)
	if err != nil {
		return 0, storeErr("delete expired", err)
	}
	if fs, ok := s.store.(FactorStore); ok {
		if _, err := fs.DeleteExpiredCeremonies(ctx, now); err != nil {
			return n, storeErr("delete expired ceremonies", err)
		}
	}
	if ds, ok := s.store.(DeviceStore); ok {
		if _, err := ds.DeleteExpiredDeviceCodes(ctx, now); err != nil {
			return n, storeErr("delete expired device codes", err)
		}
	}
	return n, nil
}

// Events default and maximum page sizes.
const (
	defaultEventLimit = 100
	maxEventLimit     = 1000
)

// Events returns audit events matching f, oldest first, or newest first
// when f.Descending is set. A zero Limit means 100; the maximum is 1,000.
// To page, pass the last event's Seq as f.AfterSeq, or as f.BeforeSeq
// when f.Descending is set.
func (s *Service) Events(ctx context.Context, f EventFilter) ([]Event, error) {
	switch {
	case f.Limit < 0 || f.AfterSeq < 0 || f.BeforeSeq < 0:
		return nil, fmt.Errorf("%w: negative Limit, AfterSeq, or BeforeSeq", ErrInvalidInput)
	case f.Limit == 0:
		f.Limit = defaultEventLimit
	case f.Limit > maxEventLimit:
		f.Limit = maxEventLimit
	}
	evs, err := s.store.ListEvents(ctx, f)
	if err != nil {
		return nil, storeErr("list events", err)
	}
	return evs, nil
}

// lookupMode says which tokens [Service.lookup] accepts.
type lookupMode uint8

const (
	// lookupAuth rejects refresh tokens and checks key binding.
	lookupAuth lookupMode = iota
	// lookupRefresh accepts refresh tokens and checks key binding.
	lookupRefresh
	// lookupInspect accepts refresh tokens and doesn't check key binding,
	// for introspection and revocation.
	lookupInspect
	// lookupRecheck rejects refresh tokens and doesn't check key binding,
	// to check again that a token authenticated earlier in the same
	// request, key binding included, is still live.
	lookupRecheck
)

// lookup parses and validates raw and returns its live session record.
// It records every rejected token; action names the caller. Refresh
// tokens are rejected in lookupAuth mode.
func (s *Service) lookup(ctx context.Context, raw, action string, mode lookupMode) (SessionRecord, HashMatch, error) {
	kind, err := token.Parse(raw, s.brand)
	if err != nil || sessionKindOf(kind) == 0 {
		return SessionRecord{}, 0, s.rejectToken(ctx, action, ReasonMalformed, nil)
	}
	h := token.Hash(raw)
	rec, match, err := s.store.SessionByHash(ctx, h)
	switch {
	case errors.Is(err, ErrNotFound):
		return SessionRecord{}, 0, s.rejectToken(ctx, action, ReasonUnknown, nil)
	case err != nil:
		return SessionRecord{}, 0, storeErr("find session", err)
	}
	now := s.now()
	if reason := s.check(&rec, match, h, kind, now); reason != ReasonNone {
		if reason == ReasonReused {
			// handleReuse records token_reused with the revocation.
			s.handleReuse(ctx, &rec, now)
			return SessionRecord{}, 0, unauthenticated(reason)
		}
		known := &rec
		if reason == ReasonUnknown {
			known = nil // the hash only collided with an index entry
		}
		return SessionRecord{}, 0, s.rejectToken(ctx, action, reason, known)
	}
	if rec.User == "" {
		// An unclaimed agent: hold it to the sandbox as the policy sets it
		// now, and reject it outright while signup is off.
		if s.signup == nil {
			return SessionRecord{}, 0, s.rejectToken(ctx, action, ReasonSignupDisabled, &rec)
		}
		rec.Scopes = s.sandboxed(ctx, rec.Scopes)
	}
	if err := s.checkUse(ctx, &rec, raw, action, mode); err != nil {
		return SessionRecord{}, 0, err
	}
	s.touch(ctx, &rec, now)
	if match == MatchPrevious && !rec.PreviousAuthenticatedAt.IsZero() {
		// A token rotated out by StepUp keeps the authentication time and
		// methods it had, so only the new token is elevated.
		rec.AuthenticatedAt, rec.Methods = rec.PreviousAuthenticatedAt, rec.PreviousMethods
	}
	return rec, match, nil
}

// checkUse rejects a refresh token unless mode accepts it, and checks the
// key binding unless mode is lookupInspect or lookupRecheck.
func (s *Service) checkUse(ctx context.Context, rec *SessionRecord, raw, action string, mode lookupMode) error {
	switch {
	case rec.Kind == SessionRefresh && (mode == lookupAuth || mode == lookupRecheck):
		return s.rejectToken(ctx, action, ReasonKindMismatch, rec)
	case mode == lookupInspect, mode == lookupRecheck:
		return nil
	}
	return s.checkKey(ctx, rec, raw, action)
}

// rejectToken records a token_rejected event and returns the error for it.
// rec is the session the token belongs to, when known.
func (s *Service) rejectToken(ctx context.Context, action string, reason Reason, rec *SessionRecord) error {
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventTokenRejected, Action: action, Reason: reason}
	if rec != nil {
		ev.User, ev.Agent, ev.Session = rec.User, rec.Agent, rec.ID
	}
	s.recordFailure(ctx, ev)
	return unauthenticated(reason)
}

// check returns why rec cannot be used, or ReasonNone.
func (*Service) check(rec *SessionRecord, match HashMatch, h [32]byte, kind token.Kind, now time.Time) Reason {
	if !hashMatches(rec, match, h) {
		return ReasonUnknown
	}
	switch {
	case rec.Kind != sessionKindOf(kind):
		return ReasonKindMismatch
	case !rec.RevokedAt.IsZero():
		return ReasonRevoked
	case !now.Before(rec.ExpiresAt):
		return ReasonExpired
	case now.Sub(rec.LastSeenAt) >= rec.IdleTimeout:
		return ReasonIdle
	case match == MatchRetired, match == MatchPrevious && now.After(rec.PreviousValidUntil):
		return ReasonReused
	}
	return ReasonNone
}

// hashMatches reports whether the store's claimed match holds: the current
// or previous hash equals h, compared in constant time. A retired hash is
// trusted as the store reports it, because only the store keeps it.
func hashMatches(rec *SessionRecord, match HashMatch, h [32]byte) bool {
	switch match {
	case MatchCurrent:
		return subtle.ConstantTimeCompare(h[:], rec.CurrentHash[:]) == 1
	case MatchPrevious:
		return subtle.ConstantTimeCompare(h[:], rec.PreviousHash[:]) == 1
	case MatchRetired:
		return true
	default:
		return false
	}
}

// sessionKindOf returns the session kind that tokens of kind k belong to,
// or zero for kinds that aren't sessions.
func sessionKindOf(k token.Kind) SessionKind {
	switch k {
	case token.KindHumanSession:
		return SessionHuman
	case token.KindAgentSession:
		return SessionAgent
	case token.KindPAT:
		return SessionPAT
	case token.KindOAuthAccess:
		return SessionOAuth
	case token.KindOAuthRefresh:
		return SessionRefresh
	case token.KindOAuthCode, token.KindDeviceCode, token.KindClaimCode, token.KindPendingSignIn,
		token.KindEmailCode, token.KindKnownDevice, token.KindAppKey:
		return 0
	}
	return 0
}

func (s *Service) handleReuse(ctx context.Context, rec *SessionRecord, now time.Time) {
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventTokenReused, At: now, User: rec.User, Agent: rec.Agent, Session: rec.ID}
	n, err := s.store.RevokeTree(ctx, rec.ID, ev)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "revoking session tree after token reuse failed",
			slog.String("session", string(rec.ID)), slog.String("error", err.Error()))
		return
	}
	s.log.LogAttrs(ctx, slog.LevelWarn, "rotated-out token reused; session tree revoked",
		slog.String("session", string(rec.ID)), slog.Int("revoked", n))
	ev.Count = n
	s.emit(ctx, ev)
}

// touch records use at most once per touchEvery, to keep writes down. A
// failed touch is logged, not returned: the token was valid.
func (s *Service) touch(ctx context.Context, rec *SessionRecord, now time.Time) {
	every := min(time.Minute, rec.IdleTimeout/4)
	if now.Sub(rec.LastSeenAt) < every {
		return
	}
	if err := s.store.Touch(ctx, rec.ID, now); err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "recording session use failed",
			slog.String("session", string(rec.ID)), slog.String("error", err.Error()))
		return
	}
	rec.LastSeenAt = now
}

func (s *Service) insert(ctx context.Context, rec *SessionRecord, kind token.Kind, ev *Event) (Token, error) {
	id, err := s.newID("ses")
	if err != nil {
		return Token{}, err
	}
	secret, err := token.Generate(s.rand, s.brand, kind)
	if err != nil {
		return Token{}, err
	}
	rec.ID = SessionID(id)
	rec.CurrentHash = token.Hash(secret)
	ev.Session = rec.ID
	if err := s.store.InsertSession(ctx, *rec, *ev); err != nil {
		return Token{}, storeErr("insert session", err)
	}
	return newToken(secret, s.prefixLen), nil
}

func (s *Service) newID(prefix string) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(s.rand, b[:]); err != nil {
		return "", fmt.Errorf("auth: reading randomness: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

func (s *Service) emit(ctx context.Context, e Event) {
	if s.observe == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "auth observer panicked",
				slog.String("event", string(e.Kind)), slog.Any("panic", r))
		}
	}()
	s.observe(ctx, e)
}

func principalOf(r *SessionRecord) Principal {
	return Principal{
		User: r.User, Kind: r.Kind, Agent: r.Agent, Client: r.Client, Session: r.ID, Parent: r.Parent, Depth: r.Depth,
		Scopes: slices.Clone(r.Scopes), AuthenticatedAt: r.AuthenticatedAt, ExpiresAt: r.ExpiresAt,
		Methods: slices.Clone(r.Methods), KeyThumbprint: r.KeyThumbprint, IssuedAt: r.RotatedAt, Resource: r.Resource,
	}
}

// Limits of the device fields of a session.
const (
	maxDeviceLen    = 128
	maxUserAgentLen = 256
)

// passthrough lists store errors that are already part of this package's API.
var passthrough = []error{ErrNotFound, ErrParentInactive, ErrAgentInactive, ErrRotateConflict, ErrFactorExists, ErrConflict}

func storeErr(op string, err error) error {
	for _, known := range passthrough {
		if errors.Is(err, known) {
			return err
		}
	}
	return fmt.Errorf("auth: %s: %w", op, err)
}

func validateName(name string) error {
	if name == "" || len(name) > maxAgentNameLen {
		return fmt.Errorf("%w: agent name must be 1 to %d bytes", ErrInvalidInput, maxAgentNameLen)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("%w: agent name contains non-printable characters", ErrInvalidInput)
		}
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
