package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"tensile.tools/auth/internal/token"
)

// SignupPolicy turns on agent self-signup and sets its rules. See
// [WithSignup] and docs/design/agent-signup.md.
type SignupPolicy struct {
	// Scopes is the sandbox: the most any session of an unclaimed agent
	// can hold, for example only the agent's own private repositories. The
	// library checks it on every Authenticate, so narrowing it takes effect
	// at once. It can be empty: the agent then holds no scopes until it is
	// claimed.
	Scopes []string
	// ClaimWindow is how long an unclaimed agent lives. After it, the agent
	// and every session it holds are deleted. Zero means 7 days; the
	// maximum is 30 days.
	ClaimWindow time.Duration
	// SessionIdle ends an unclaimed agent's signup session after this long
	// without use. Zero means 24 hours, or ClaimWindow when that is
	// shorter. It can't exceed ClaimWindow.
	SessionIdle time.Duration
	// MaxUnclaimed caps how many unclaimed agents the store holds. Zero
	// means 10,000.
	MaxUnclaimed int
	// DenyTypes rejects agents that report one of these types.
	DenyTypes []string
	// AllowTypes, when not empty, admits only agents that report one of
	// these types. A reported type is an unverified label, so an allow or
	// deny list is only as strong as the proof behind it: set Verifier and
	// RequireVerifiedType to make it a security control.
	AllowTypes []string
	// RequireVerifiedType rejects agents whose type the Verifier didn't
	// verify.
	RequireVerifiedType bool
	// Verifier checks vendor attestations of an agent's type. Without one,
	// no type is ever verified.
	Verifier TypeVerifier
	// CheckWork, when set, verifies a proof of work in the request before
	// the other policy checks. A non-nil error rejects the request.
	CheckWork func(ctx context.Context, r SignupRequest) error
	// Admit, when set, makes the final decision on each request, for
	// example by agent type. A non-nil error rejects the request.
	Admit func(ctx context.Context, r SignupRequest) error
}

// TypeVerifier verifies that an agent is the type it says it is, from an
// attestation signed by its vendor. The library ships no verifier.
type TypeVerifier interface {
	// VerifyType reports whether attestation proves agentType. An error is
	// a server error, not a rejection.
	VerifyType(ctx context.Context, agentType string, attestation []byte) (bool, error)
}

// SignupRequest is an agent's request to sign itself up.
type SignupRequest struct {
	// Name is shown to humans, for example on the claim page.
	Name string
	// Type is the agent type the agent reports, for example "claude-code".
	// It is lowercased and must be up to 64 characters of a-z, 0-9, '.',
	// '_', and '-'. Empty means "unknown".
	Type string
	// Attestation is optional vendor proof of Type, passed to the
	// TypeVerifier.
	Attestation []byte
	// Work is an optional proof of work, passed to CheckWork.
	Work string
	// Scopes narrows the sandbox for this agent. Empty means the whole
	// sandbox.
	Scopes []string
	// KeyThumbprint binds the signup session to the agent's public key, as
	// in [DelegateSpec]. It is required under [RequireAgentKeys].
	KeyThumbprint string
}

// Registration is the result of [Service.RegisterAgent].
type Registration struct {
	// Agent is the new, unclaimed agent.
	Agent Agent
	// Token is the agent's tsa_ token for its signup session, which ends at
	// Agent.ClaimBy.
	Token Token
	// ClaimCode is the single-use code a human passes to
	// [Service.ClaimAgent]. Give it to the agent to show its human.
	ClaimCode Token
	// Principal is the signup session.
	Principal Principal
}

// ClaimSpec says what a claimed agent may do.
type ClaimSpec struct {
	// Scopes becomes the agent's scopes and its new session's scopes. The
	// claimer must hold all of them.
	Scopes []string
	// TTL is the new session's lifetime, as in [DelegateSpec].
	TTL time.Duration
	// KeyThumbprint binds the new session to the agent's public key, as in
	// [DelegateSpec]. Empty means an unbound session: the claimer's own
	// binding is never passed on, because the claimer doesn't hold the
	// agent's key. It is required under [RequireAgentKeys]. The agent can
	// report it with its claim code.
	KeyThumbprint string
}

// SignupStore persists self-signed-up agents. Implementations must make
// each method atomic, record events in the same transaction as the change,
// and pass storetest.RunSignup.
type SignupStore interface {
	// InsertSignup stores the unclaimed agent a, its claim state c, and its
	// signup session rec, together with ev, but only while the store holds
	// fewer than maxUnclaimed unclaimed agents, checked atomically with the
	// insert; otherwise it returns [ErrQuotaExceeded].
	InsertSignup(ctx context.Context, a Agent, c SignupClaim, rec SessionRecord, maxUnclaimed int, ev Event) error

	// ClaimAgent finds the enabled, unclaimed agent whose claim code hash is
	// code and whose ClaimBy is after c.At, and in one transaction: sets its
	// Owner, Scopes, and ClaimedAt from c; deletes its claim state, so the
	// code works once; revokes every session of the agent, and every
	// session delegated from one of them, at c.At; and inserts rec, with
	// rec.Agent set to the agent and rec.CurrentHash set to its pickup hash.
	// It checks rec.Parent as InsertSession does. It returns ErrNotFound
	// when no agent matches, and [ErrQuotaExceeded], changing nothing, when
	// c.MaxOwned is positive and Owner already owns that many enabled
	// agents, counted atomically with the claim. The stored event gets Agent set to the agent
	// and Count set to the number of sessions revoked; the returned int is
	// that number.
	ClaimAgent(ctx context.Context, code [32]byte, c Claim, rec SessionRecord, ev Event) (Agent, int, error)

	// ExpireUnclaimed deletes up to limit unclaimed agents whose ClaimBy is
	// at or before now, oldest deadline first. Each agent is deleted with
	// its claim state and every session of it, in one transaction, with an
	// event built from ev with Agent set to the agent and Count to the
	// number of sessions deleted. It returns the events it stored.
	ExpireUnclaimed(ctx context.Context, now time.Time, limit int, ev Event) ([]Event, error)

	// DeleteSignup finds the unclaimed agent whose claim code hash is code,
	// whatever its deadline or state, and deletes it with its claim state
	// and every session of it, in one transaction, with ev stored with
	// Agent set to the agent and Count to the number of sessions deleted.
	// It returns the deleted agent and that number, or ErrNotFound when no
	// unclaimed agent holds the code.
	DeleteSignup(ctx context.Context, code [32]byte, ev Event) (Agent, int, error)

	// AgentByClaimCode returns the unclaimed agent whose claim code has
	// hash code, without changing anything, or [ErrNotFound].
	AgentByClaimCode(ctx context.Context, code [32]byte) (Agent, error)
}

// SignupClaim is the stored claim state of an unclaimed agent.
type SignupClaim struct {
	// CodeHash is the SHA-256 of the claim code.
	CodeHash [32]byte
	// PickupHash becomes the token hash of the session that ClaimAgent
	// inserts, until the agent collects its new token.
	PickupHash [32]byte
}

// Claim describes a claim for [SignupStore.ClaimAgent].
type Claim struct {
	Owner  UserID
	Scopes []string
	At     time.Time
	// MaxOwned, when positive, caps the enabled agents Owner may own after
	// the claim, as maxOwned does for [Store.InsertAgent].
	MaxOwned int
}

// Errors returned by agent signup.
var (
	// ErrSignupRejected means signup is off, or the policy, a hook, or a
	// quota rejected the request. Use [ReasonOf] for logs. A refusal by a
	// quota also matches [ErrQuotaExceeded].
	ErrSignupRejected = errors.New("auth: agent signup rejected")
	// ErrClaimInvalid means the claim code is unknown, already used, or
	// past its deadline.
	ErrClaimInvalid = errors.New("auth: claim code is unknown, used, or expired")
	// ErrNotClaimed means no human has claimed the agent yet. Ask again
	// later.
	ErrNotClaimed = errors.New("auth: agent is not claimed yet")
)

// Reasons for rejected signups and claims, reported by [ReasonOf] and
// recorded with [EventAccessDenied] and [EventTokenRejected].
const (
	ReasonSignupDisabled Reason = "signup_disabled"
	ReasonTypeDenied     Reason = "type_denied"
	ReasonTypeUnverified Reason = "type_unverified"
	ReasonWorkRejected   Reason = "work_rejected"
	ReasonNotAdmitted    Reason = "not_admitted"
	ReasonQuotaExceeded  Reason = "quota_exceeded"
	ReasonClaimInvalid   Reason = "claim_invalid"
)

var errNoSignupStore = fmt.Errorf("%w: the store doesn't implement SignupStore", ErrInvalidInput)

// ClaimFreshFor is how recently the claimer must have authenticated.
const ClaimFreshFor = 10 * time.Minute

const (
	defaultClaimWindow  = 7 * 24 * time.Hour
	maxClaimWindow      = 30 * 24 * time.Hour
	defaultSignupIdle   = 24 * time.Hour
	defaultMaxUnclaimed = 10_000
	maxTypeLen          = 64
	unknownType         = "unknown"
	expireBatch         = 1000

	actionRegister = "agent.register"
	actionClaim    = "agent.claim"
	actionCollect  = "agent.collect_claim"
)

// WithSignup turns on agent self-signup with policy p. Signup is off
// without it. The store must implement [SignupStore].
//
// With signup on, [Principal.User] is empty for unclaimed agents. Check
// [Principal.Unclaimed] before you use User as a key.
func WithSignup(p SignupPolicy) Option { return func(s *Service) { s.signup = &p } }

// SignupSettings describes the signup policy in effect, as data. It
// leaves out the hooks, which are code, and says only whether each is set.
type SignupSettings struct {
	// Enabled is false when the service has no signup policy.
	Enabled bool
	// Paused is true when an override stopped new signups, or the service
	// hasn't loaded the override yet.
	Paused              bool
	Scopes              []string
	ClaimWindow         time.Duration
	SessionIdle         time.Duration
	MaxUnclaimed        int
	AllowTypes          []string
	DenyTypes           []string
	RequireVerifiedType bool
	HasVerifier         bool
	HasWorkCheck        bool
	HasAdmit            bool
}

// SignupSettings returns the signup policy in effect, with defaults
// filled in and any [SignupOverride] applied. Admin tools show it; it
// never contains secrets.
func (s *Service) SignupSettings(ctx context.Context) SignupSettings {
	p, paused := s.signupPolicy(ctx)
	out := settingsOf(p)
	out.Paused = paused
	return out
}

// SignupCodeSettings returns the signup policy as set in code, before any
// override: the most an override can allow.
func (s *Service) SignupCodeSettings() SignupSettings { return settingsOf(s.signup) }

// SignupOverridesOn reports whether the service applies a stored
// [SignupOverride].
func (s *Service) SignupOverridesOn() bool { return s.signup != nil && s.overrides != nil }

func settingsOf(p *SignupPolicy) SignupSettings {
	if p == nil {
		return SignupSettings{}
	}
	return SignupSettings{
		Enabled: true, Scopes: slices.Clone(p.Scopes), ClaimWindow: p.ClaimWindow, SessionIdle: p.SessionIdle,
		MaxUnclaimed: p.MaxUnclaimed, AllowTypes: slices.Clone(p.AllowTypes), DenyTypes: slices.Clone(p.DenyTypes),
		RequireVerifiedType: p.RequireVerifiedType, HasVerifier: p.Verifier != nil,
		HasWorkCheck: p.CheckWork != nil, HasAdmit: p.Admit != nil,
	}
}

// checkSignup validates and fills in the signup policy.
func (s *Service) checkSignup() error {
	p := s.signup
	if p == nil {
		return nil
	}
	if _, ok := s.store.(SignupStore); !ok {
		return errNoSignupStore
	}
	scopes, err := normalizeScopes(p.Scopes)
	if err != nil {
		return err
	}
	np := *p
	np.Scopes = scopes
	np.ClaimWindow = cmp.Or(np.ClaimWindow, defaultClaimWindow)
	np.SessionIdle = cmp.Or(np.SessionIdle, min(defaultSignupIdle, np.ClaimWindow))
	np.MaxUnclaimed = cmp.Or(np.MaxUnclaimed, defaultMaxUnclaimed)
	switch {
	case np.ClaimWindow < 0 || np.ClaimWindow > maxClaimWindow:
		return fmt.Errorf("%w: ClaimWindow must be up to 30 days", ErrInvalidInput)
	case np.SessionIdle < 0 || np.SessionIdle > np.ClaimWindow:
		return fmt.Errorf("%w: SessionIdle must be positive and at most ClaimWindow", ErrInvalidInput)
	case np.MaxUnclaimed < 0:
		return fmt.Errorf("%w: negative MaxUnclaimed", ErrInvalidInput)
	}
	for _, list := range []*[]string{&np.AllowTypes, &np.DenyTypes} {
		out := make([]string, 0, len(*list))
		for _, t := range *list {
			n, err := normalizeType(t)
			if err != nil {
				return err
			}
			out = append(out, n)
		}
		*list = out
	}
	s.signup = &np
	return nil
}

// normalizeType lowercases an agent type and checks its characters.
func normalizeType(t string) (string, error) {
	t = strings.ToLower(t)
	if t == "" || len(t) > maxTypeLen {
		return "", fmt.Errorf("%w: agent type must be 1 to %d characters", ErrInvalidInput, maxTypeLen)
	}
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return "", fmt.Errorf("%w: agent type may contain only a-z, 0-9, '.', '_', and '-'", ErrInvalidInput)
		}
	}
	return t, nil
}

// sandboxed returns the scopes in the current sandbox. The caller has
// checked that signup is on.
func (s *Service) sandboxed(ctx context.Context, scopes []string) []string {
	p, _ := s.signupPolicy(ctx)
	return slices.DeleteFunc(scopes, func(sc string) bool {
		_, found := slices.BinarySearch(p.Scopes, sc)
		return !found
	})
}

// inSandbox reports whether every scope is in the current sandbox. It is
// false while signup is off.
func (s *Service) inSandbox(ctx context.Context, scopes []string) bool {
	p, _ := s.signupPolicy(ctx)
	return p != nil && isSubset(scopes, p.Scopes)
}

// pickupHash returns the token hash of a claimed agent's new session until
// the agent collects it. No token string hashes to it, because it hashes
// bytes that contain a NUL, which no token does.
func pickupHash(signupToken string) [32]byte {
	h := token.Hash(signupToken)
	b := make([]byte, 0, 64)
	b = append(b, "tensile-auth/claim-pickup\x00"...)
	b = append(b, h[:]...)
	return sha256.Sum256(b)
}

// RegisterAgent signs up an agent with no human. It returns the agent's
// token for a signup session held to the sandbox, and a single-use claim
// code for the human who will claim it with [Service.ClaimAgent]. The agent
// is deleted at Agent.ClaimBy unless it is claimed first.
//
// It asks the limiter first, as "agent.register" keyed on the client only,
// then runs, in order, CheckWork, the type rules, Admit, the quotas set
// with [WithQuota], and MaxUnclaimed. Every rejection returns an error
// matching [ErrSignupRejected] and records an access_denied event; a quota
// refusal also matches [ErrQuotaExceeded].
func (s *Service) RegisterAgent(ctx context.Context, r SignupRequest) (Registration, error) {
	p, paused := s.signupPolicy(ctx)
	switch {
	case p == nil:
		return Registration{}, s.rejectSignup(ctx, ReasonSignupDisabled)
	case paused:
		return Registration{}, s.rejectSignup(ctx, ReasonSignupPaused)
	}
	rt := s.Runtime()
	if err := rt.Allow(ctx, actionRegister, ""); err != nil {
		return Registration{}, err
	}
	reg, err := s.register(ctx, p, r)
	rt.Report(ctx, actionRegister, "", err)
	return reg, err
}

func (s *Service) register(ctx context.Context, p *SignupPolicy, r SignupRequest) (Registration, error) {
	if err := validateName(r.Name); err != nil {
		return Registration{}, err
	}
	agentType, err := normalizeType(cmp.Or(r.Type, unknownType))
	if err != nil {
		return Registration{}, err
	}
	r.Type = agentType
	scopes, err := normalizeScopes(r.Scopes)
	if err != nil {
		return Registration{}, err
	}
	switch {
	case len(r.Scopes) == 0:
		scopes = slices.Clone(p.Scopes)
	case !isSubset(scopes, p.Scopes):
		return Registration{}, ErrScopeExceeded
	}
	if r.KeyThumbprint, err = s.bindKey("", r.KeyThumbprint); err != nil {
		return Registration{}, err
	}
	if p.CheckWork != nil && p.CheckWork(ctx, r) != nil {
		return Registration{}, s.rejectSignup(ctx, ReasonWorkRejected)
	}
	verified, err := s.checkType(ctx, p, r)
	if err != nil {
		return Registration{}, err
	}
	if p.Admit != nil {
		if p.Admit(ctx, r) != nil {
			return Registration{}, s.rejectSignup(ctx, ReasonNotAdmitted)
		}
	}
	if err := s.checkQuota(ctx, ActionRegisterAgent, Principal{}, ""); err != nil {
		if errors.Is(err, ErrQuotaExceeded) {
			err = signupRejected(ReasonQuotaExceeded)
		}
		return Registration{}, err
	}
	return s.insertSignup(ctx, p, r, scopes, verified)
}

// checkType applies the type rules and returns whether the type is
// verified.
func (s *Service) checkType(ctx context.Context, p *SignupPolicy, r SignupRequest) (bool, error) {
	if slices.Contains(p.DenyTypes, r.Type) || (len(p.AllowTypes) > 0 && !slices.Contains(p.AllowTypes, r.Type)) {
		return false, s.rejectSignup(ctx, ReasonTypeDenied)
	}
	verified := false
	if p.Verifier != nil && len(r.Attestation) > 0 {
		ok, err := p.Verifier.VerifyType(ctx, r.Type, r.Attestation)
		if err != nil {
			return false, fmt.Errorf("auth: verifying agent type: %w", err)
		}
		verified = ok
	}
	if p.RequireVerifiedType && !verified {
		return false, s.rejectSignup(ctx, ReasonTypeUnverified)
	}
	return verified, nil
}

func (s *Service) insertSignup(ctx context.Context, p *SignupPolicy, r SignupRequest, scopes []string, verified bool) (Registration, error) {
	agentID, err := s.newID("agt")
	if err != nil {
		return Registration{}, err
	}
	sessionID, err := s.newID("ses")
	if err != nil {
		return Registration{}, err
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindAgentSession)
	if err != nil {
		return Registration{}, err
	}
	code, err := token.Generate(s.rand, s.brand, token.KindClaimCode)
	if err != nil {
		return Registration{}, err
	}
	now := s.now()
	claimBy := now.Add(p.ClaimWindow)
	a := Agent{
		ID: AgentID(agentID), Name: r.Name, Scopes: scopes, CreatedAt: now,
		ClaimedType: r.Type, TypeVerified: verified, ClaimBy: claimBy,
	}
	rec := SessionRecord{
		ID: SessionID(sessionID), Kind: SessionAgent, Agent: a.ID, Depth: 1,
		Scopes: slices.Clone(scopes), CreatedAt: now, LastSeenAt: now,
		IdleTimeout: p.SessionIdle, ExpiresAt: claimBy, CurrentHash: token.Hash(secret),
		KeyThumbprint: r.KeyThumbprint,
	}
	c := SignupClaim{CodeHash: token.Hash(code), PickupHash: pickupHash(secret)}
	ev := Event{Client: ClientFrom(ctx), Kind: EventAgentRegistered, At: now, Agent: a.ID, Session: rec.ID}
	st, ok := s.store.(SignupStore)
	if !ok {
		return Registration{}, errNoSignupStore
	}
	switch err := st.InsertSignup(ctx, a, c, rec, p.MaxUnclaimed, ev); {
	case errors.Is(err, ErrQuotaExceeded):
		return Registration{}, s.rejectSignup(ctx, ReasonQuotaExceeded)
	case err != nil:
		return Registration{}, storeErr("insert signup", err)
	}
	s.emit(ctx, ev)
	return Registration{
		Agent: a, Token: newToken(secret, s.prefixLen), ClaimCode: newToken(code, s.prefixLen),
		Principal: principalOf(&rec),
	}, nil
}

func (s *Service) rejectSignup(ctx context.Context, reason Reason) error {
	s.recordFailure(ctx, Event{Kind: EventAccessDenied, Action: actionRegister, Reason: reason})
	return signupRejected(reason)
}

// signupRejected returns the error for a signup rejected for reason.
func signupRejected(reason Reason) error {
	err := &rejectedError{base: ErrSignupRejected, reason: reason}
	if reason == ReasonQuotaExceeded {
		err.also = ErrQuotaExceeded
	}
	return err
}

// ClaimAgent makes claimer's user the owner of the unclaimed agent whose
// claim code is code, with the scopes in spec. claimer must be a human
// session that authenticated within [ClaimFreshFor] with more than one
// factor ([Principal.MultiFactor]); otherwise ClaimAgent returns
// [ErrStepUpRequired]. The scopes must be a subset of claimer's.
//
// In one store transaction, the claim consumes the code, revokes every
// sandbox session of the agent, and creates the agent's new session,
// delegated from claimer as [Service.Delegate] would. The agent collects
// its token for that session with [Service.CollectClaim] within
// Policy.AgentIdle. A code that is unknown, used, or past its deadline
// returns [ErrClaimInvalid]. The email address rule of
// [Service.CreateAgent] applies.
func (s *Service) ClaimAgent(ctx context.Context, claimer Principal, code string, spec ClaimSpec) (Agent, error) {
	st, ok := s.store.(SignupStore)
	if !ok {
		return Agent{}, errNoSignupStore
	}
	if claimer.Session == "" || claimer.User == "" {
		return Agent{}, fmt.Errorf("%w: claimer is not an authenticated principal", ErrInvalidInput)
	}
	now := s.now()
	if err := s.Require(ctx, claimer, NeedClaimAgent); err != nil {
		return Agent{}, err
	}
	if err := s.checkEmailGate(ctx, claimer, ActionClaimAgent); err != nil {
		return Agent{}, err
	}
	rt := s.Runtime()
	if err := rt.Allow(ctx, actionClaim, claimer.User); err != nil {
		return Agent{}, err
	}
	a, err := s.claim(ctx, st, claimer, code, spec, now)
	if !errors.Is(err, ErrClaimInvalid) {
		rt.Report(ctx, actionClaim, claimer.User, err)
	}
	return a, err
}

func (s *Service) claim(ctx context.Context, st SignupStore, claimer Principal, code string, spec ClaimSpec, now time.Time) (Agent, error) {
	if kind, err := token.Parse(code, s.brand); err != nil || kind != token.KindClaimCode {
		return Agent{}, s.rejectClaim(ctx, claimer)
	}
	scopes, err := normalizeScopes(spec.Scopes)
	if err != nil {
		return Agent{}, err
	}
	if !isSubset(scopes, claimer.Scopes) {
		s.RecordAccessDenied(ctx, claimer, actionClaim, ReasonScopeExceeded)
		return Agent{}, ErrScopeExceeded
	}
	if !now.Before(claimer.ExpiresAt) {
		return Agent{}, ErrParentInactive
	}
	if claimer.Depth+1 > s.policy.MaxDepth {
		return Agent{}, ErrDepthExceeded
	}
	expires, err := s.delegateExpiry(now, claimer.ExpiresAt, spec.TTL)
	if err != nil {
		return Agent{}, err
	}
	if qerr := s.checkQuota(ctx, ActionClaimAgent, claimer, ""); qerr != nil {
		return Agent{}, qerr
	}
	// The claimer's own key binding is not the agent's key, so the new
	// session is bound only to the key that spec names.
	jkt, err := s.bindKey("", spec.KeyThumbprint)
	if err != nil {
		return Agent{}, err
	}
	id, err := s.newID("ses")
	if err != nil {
		return Agent{}, err
	}
	rec := SessionRecord{
		ID: SessionID(id), Kind: SessionAgent, User: claimer.User, Parent: claimer.Session,
		Depth: claimer.Depth + 1, Scopes: scopes, CreatedAt: now,
		AuthenticatedAt: claimer.AuthenticatedAt, Methods: slices.Clone(claimer.Methods),
		LastSeenAt: now, IdleTimeout: min(s.policy.AgentIdle, expires.Sub(now)), ExpiresAt: expires,
		KeyThumbprint: jkt,
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventAgentClaimed, At: now, User: claimer.User,
		Session: rec.ID, Parent: claimer.Session,
	}
	c := Claim{Owner: claimer.User, Scopes: scopes, At: now, MaxOwned: s.agentCap}
	a, n, err := st.ClaimAgent(ctx, token.Hash(code), c, rec, ev)
	switch {
	case errors.Is(err, ErrNotFound):
		return Agent{}, s.rejectClaim(ctx, claimer)
	case errors.Is(err, ErrQuotaExceeded):
		return Agent{}, s.overQuota(ctx, ActionClaimAgent, claimer)
	case err != nil:
		return Agent{}, storeErr("claim agent", err)
	}
	ev.Agent, ev.Count = a.ID, n
	s.emit(ctx, ev)
	return a, nil
}

func (s *Service) rejectClaim(ctx context.Context, claimer Principal) error {
	if s.limiter != nil {
		s.limiter.Report(ctx, Attempt{Action: actionClaim, Client: ClientFrom(ctx), User: claimer.User}, false)
	}
	s.RecordAccessDenied(ctx, claimer, actionClaim, ReasonClaimInvalid)
	return rejected(ErrClaimInvalid, ReasonClaimInvalid)
}

// CollectClaim exchanges a claimed agent's signup token for the token of
// the session that [Service.ClaimAgent] created. It works once: a second
// call counts as token reuse and revokes the collected session and every
// session delegated from it, so a thief who collects first is cut off when
// the agent tries.
//
// When the signup session is bound to a key, CollectClaim needs a
// [KeyProof] from that key that covers signupToken, even when the claimed
// session isn't bound; otherwise it checks the claimed session's binding.
//
// Before the agent is claimed, CollectClaim returns [ErrNotClaimed] for a
// valid signup token, so the agent can poll it. Every other failure matches
// [ErrUnauthenticated].
func (s *Service) CollectClaim(ctx context.Context, signupToken string) (Token, Principal, error) {
	if kind, err := token.Parse(signupToken, s.brand); err != nil || kind != token.KindAgentSession {
		return Token{}, Principal{}, s.rejectToken(ctx, actionCollect, ReasonMalformed, nil)
	}
	ph := pickupHash(signupToken)
	rec, match, err := s.store.SessionByHash(ctx, ph)
	switch {
	case errors.Is(err, ErrNotFound):
		_, _, err = s.lookup(ctx, signupToken, actionCollect, lookupAuth)
		if err == nil {
			err = ErrNotClaimed
		}
		return Token{}, Principal{}, err
	case err != nil:
		return Token{}, Principal{}, storeErr("find session", err)
	}
	now := s.now()
	if perr := s.checkPickup(ctx, &rec, match, ph, now); perr != nil {
		return Token{}, Principal{}, perr
	}
	if kerr := s.checkCollectKey(ctx, &rec, signupToken); kerr != nil {
		return Token{}, Principal{}, kerr
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindAgentSession)
	if err != nil {
		return Token{}, Principal{}, err
	}
	ev := Event{Client: ClientFrom(ctx), Kind: EventSessionRotated, At: now, User: rec.User, Agent: rec.Agent, Session: rec.ID}
	swap := Swap{Old: ph, Next: token.Hash(secret), GraceUntil: now}
	err = s.store.SwapToken(ctx, rec.ID, swap, ev)
	switch {
	case errors.Is(err, ErrRotateConflict):
		s.handleReuse(ctx, &rec, now) // two collections at once
		return Token{}, Principal{}, unauthenticated(ReasonReused)
	case err != nil:
		return Token{}, Principal{}, storeErr("swap token", err)
	}
	s.emit(ctx, ev)
	s.touch(ctx, &rec, now)
	return newToken(secret, s.prefixLen), principalOf(&rec), nil
}

// checkCollectKey checks the [KeyProof] in ctx against the key binding
// that governs collecting rec with signupToken: the signup session's when
// it is bound, or else rec's. A thief holding a bound signup token then
// can't collect the claimed session's token without the agent's key, even
// when the claimed session itself is unbound. Once the signup session is
// deleted, which happens only after its claim deadline, rec's binding
// governs.
func (s *Service) checkCollectKey(ctx context.Context, rec *SessionRecord, signupToken string) error {
	bound := rec
	su, _, err := s.store.SessionByHash(ctx, token.Hash(signupToken))
	switch {
	case err == nil && su.Agent == rec.Agent && su.KeyThumbprint != "":
		bound = &su
	case err != nil && !errors.Is(err, ErrNotFound):
		return storeErr("find session", err)
	}
	return s.checkKey(ctx, bound, signupToken, actionCollect)
}

// checkPickup returns an error unless rec, found by its pickup hash, can be
// collected. Finding it by any hash but the current one is reuse.
func (s *Service) checkPickup(ctx context.Context, rec *SessionRecord, match HashMatch, ph [32]byte, now time.Time) error {
	reason := s.check(rec, match, ph, token.KindAgentSession, now)
	if reason == ReasonNone && match != MatchCurrent {
		reason = ReasonReused
	}
	if reason == ReasonReused {
		s.handleReuse(ctx, rec, now)
		return unauthenticated(reason)
	}
	if reason != ReasonNone {
		return s.rejectToken(ctx, actionCollect, reason, rec)
	}
	return nil
}

// ExpireUnclaimed deletes every unclaimed agent past its claim deadline,
// with every session it holds, and records an agent_expired event for each.
// It returns how many agents it deleted. [Service.Run] calls it once per
// minute; call it yourself if you don't run Run. It does nothing when the
// store isn't a [SignupStore].
func (s *Service) ExpireUnclaimed(ctx context.Context) (int, error) {
	st, ok := s.store.(SignupStore)
	if !ok {
		return 0, nil
	}
	now := s.now()
	total := 0
	for {
		evs, err := st.ExpireUnclaimed(ctx, now, expireBatch, Event{Kind: EventAgentExpired, At: now})
		for i := range evs {
			s.emit(ctx, evs[i])
		}
		total += len(evs)
		if err != nil {
			return total, storeErr("expire unclaimed agents", err)
		}
		if len(evs) < expireBatch {
			return total, nil
		}
	}
}
