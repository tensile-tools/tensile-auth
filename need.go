package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Assurance says how strongly the human behind a session proved who they
// are. Levels are ordered: a higher level satisfies every need for a lower
// one.
type Assurance uint8

// Assurance levels, weakest first.
const (
	// AssuranceNone is an agent session, a personal access token, or an
	// OAuth token: none of them carries a human proof of its own.
	AssuranceNone Assurance = iota
	// AssuranceRecovering is a human session whose only factor is a
	// recovery code, alone or with a federated sign-in. See
	// [Principal.RecoveryOnly].
	AssuranceRecovering
	// AssuranceSingle is a human session with one factor, such as a
	// federated sign-in, or a session the application started without
	// proofs.
	AssuranceSingle
	// AssuranceMulti is a human session with a passkey, which verifies the
	// user itself, or with TOTP and another factor.
	AssuranceMulti
)

var assuranceNames = [...]string{"none", "recovering", "single", "multi"}

// String returns the level's name: none, recovering, single, or multi.
func (a Assurance) String() string {
	if int(a) < len(assuranceNames) {
		return assuranceNames[a]
	}
	return fmt.Sprintf("Assurance(%d)", a)
}

// MarshalText encodes the level as its name.
func (a Assurance) MarshalText() ([]byte, error) {
	if int(a) >= len(assuranceNames) {
		return nil, fmt.Errorf("%w: assurance %d", ErrInvalidInput, a)
	}
	return []byte(assuranceNames[a]), nil
}

// UnmarshalText decodes a level from its name.
func (a *Assurance) UnmarshalText(b []byte) error {
	i := slices.Index(assuranceNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("%w: unknown assurance %q", ErrInvalidInput, b)
	}
	*a = Assurance(i) //nolint:gosec // G115: i indexes assuranceNames, which has 4 entries.
	return nil
}

// Assurance returns how strongly the human behind p proved who they are in
// this session. Agents, personal access tokens, and OAuth tokens are
// always [AssuranceNone], even though they inherit their human's methods.
func (p Principal) Assurance() Assurance {
	switch {
	case p.IsAgent() || (p.Kind != 0 && p.Kind != SessionHuman):
		return AssuranceNone
	case p.RecoveryOnly():
		return AssuranceRecovering
	case p.MultiFactor():
		return AssuranceMulti
	}
	return AssuranceSingle
}

// Need declares what an operation requires of its caller. The library's
// own sensitive operations each check one, and applications declare their
// own and check them with [Service.Require]. [WithNeeds] tightens any of
// them by Action.
type Need struct {
	// Action names the operation in the audit log and in [WithNeeds], for
	// example "create_pat", "repo.delete", or a route pattern such as
	// "DELETE /repos/{id}". It is 1 to 128 bytes without control
	// characters.
	Action string
	// Assurance is the minimum level.
	Assurance Assurance
	// Within is how recent the human's proof must be. Zero means any age.
	// A need with Within set refuses agents and tokens, which are never
	// fresh.
	Within time.Duration
	// Human refuses agents, personal access tokens, and OAuth tokens.
	Human bool
	// Scopes lists scopes the principal must all hold.
	Scopes []string
	// HoldAfterRecovery refuses the operation for a while after a recovery
	// code is used on the account, from any of its sessions: see
	// [WithRecoveryHold]. The library sets it for operations that create
	// credentials that outlive a session.
	HoldAfterRecovery bool
	// Purpose, when set, makes the need pass only through an elevation for
	// this purpose from [Service.Elevate]: plain step-up doesn't count.
	// Within then defaults to 10 minutes.
	Purpose Purpose
	// Bridged lets a session from the application's own login
	// ([Principal.BridgedOnly]) meet the need. Without it, every need at
	// AssuranceRecovering or above refuses such a session with
	// [ErrStrongerFactorRequired]. The library sets it only for approving
	// an OAuth grant. A need from [WithNeeds] keeps it only when both set
	// it.
	Bridged bool
	// ApprovalTTL is how long an approval for this need waits for its
	// person, and then how long the granted approval waits for the agent
	// to redeem it: from [MinApprovalTTL] to [MaxApprovalTTL], or zero for
	// [ApprovalTTL], 5 minutes. Raise it for an agent that runs in the
	// background and checks back later. A need from [WithNeeds] keeps the
	// shorter of the two.
	ApprovalTTL time.Duration
}

// tighten returns the stricter of n and o for every field.
func (n Need) tighten(o Need) Need {
	n.Assurance = max(n.Assurance, o.Assurance)
	switch {
	case n.Within == 0:
		n.Within = o.Within
	case o.Within > 0:
		n.Within = min(n.Within, o.Within)
	}
	n.Human = n.Human || o.Human
	n.HoldAfterRecovery = n.HoldAfterRecovery || o.HoldAfterRecovery
	n.Bridged = n.Bridged && o.Bridged
	switch {
	case n.ApprovalTTL == 0:
		n.ApprovalTTL = o.ApprovalTTL
	case o.ApprovalTTL > 0:
		n.ApprovalTTL = min(n.ApprovalTTL, o.ApprovalTTL)
	}
	if n.Purpose.IsZero() {
		n.Purpose = o.Purpose
	}
	n.Scopes = slices.Compact(slices.Sorted(slices.Values(slices.Concat(n.Scopes, o.Scopes))))
	return n
}

func (n Need) validate() error {
	if n.Action == "" || len(n.Action) > maxScopeLen || strings.ContainsFunc(n.Action, unicode.IsControl) {
		return fmt.Errorf("%w: need action %q must be 1 to %d bytes without control characters", ErrInvalidInput, n.Action, maxScopeLen)
	}
	if n.Within < 0 || int(n.Assurance) >= len(assuranceNames) {
		return fmt.Errorf("%w: need %q: negative Within or unknown Assurance", ErrInvalidInput, n.Action)
	}
	if _, err := normalizeScopes(n.Scopes); err != nil {
		return err
	}
	if err := validApprovalTTL(n.ApprovalTTL); err != nil {
		return err
	}
	if !n.Purpose.IsZero() {
		return n.Purpose.validate()
	}
	return nil
}

// WithNeeds tightens needs by their Action: the library's own, such as
// [NeedCreatePAT], and an application's. Each field becomes the stricter
// of the two, so a need can be raised but never lowered. For example,
// WithNeeds(auth.Need{Action: auth.ActionCreatePAT, Assurance:
// auth.AssuranceMulti}) requires a passkey or two factors to create a
// personal access token. [New] rejects a need without an Action.
func WithNeeds(needs ...Need) Option {
	return func(s *Service) {
		if s.needs == nil {
			s.needs = map[string]Need{}
		}
		for _, n := range needs {
			if cur, ok := s.needs[n.Action]; ok {
				n = cur.tighten(n)
			}
			s.needs[n.Action] = n
		}
	}
}

// The library's own needs. [WithNeeds] tightens them by Action.
var (
	// NeedCreatePAT is checked by [Service.CreatePAT].
	NeedCreatePAT = Need{Action: ActionCreatePAT, Assurance: AssuranceSingle, Within: PATFreshFor, Human: true, HoldAfterRecovery: true}
	// NeedGrant is checked by [Service.Grant].
	// A session from the application's own login can meet it.
	NeedGrant = Need{Action: ActionGrant, Assurance: AssuranceSingle, Within: GrantFreshFor, Human: true, HoldAfterRecovery: true, Bridged: true}
	// NeedClaimAgent is checked by [Service.ClaimAgent].
	NeedClaimAgent = Need{Action: ActionClaimAgent, Assurance: AssuranceMulti, Within: ClaimFreshFor, Human: true, HoldAfterRecovery: true}
	// NeedSignupOverride is checked when a human changes the signup
	// overrides.
	NeedSignupOverride = Need{Action: ActionSignupOverride, Assurance: AssuranceMulti, Within: SignupOverrideFreshFor, Human: true}
)

// Actions of the library's own needs, in access_denied events.
const (
	// ActionGrant is [Service.Grant].
	ActionGrant = "oauth.grant"
	// ActionSignupOverride is [Service.SetSignupOverride].
	ActionSignupOverride = "signup.override"
)

// Problem codes for refusals that [Service.Require] returns.
const (
	// CodeStepUpRequired means the session is strong enough but not
	// recent: step up with any factor in the challenge and retry.
	CodeStepUpRequired ProblemCode = "step_up_required"
	// CodeStrongerFactorRequired means the session's factors are weaker
	// than the need, however recent: step up with a factor in the
	// challenge, or add one first.
	CodeStrongerFactorRequired ProblemCode = "stronger_factor_required"
	// CodeHumanRequired means an agent, a personal access token, or an
	// OAuth token tried an operation only a human session may do.
	CodeHumanRequired ProblemCode = "human_required"
	// CodeScopeMissing means the principal lacks a scope the need lists.
	CodeScopeMissing ProblemCode = "scope_missing"
)

// Reasons recorded with [EventAccessDenied] for refusals.
const (
	// ReasonNotHuman means an agent or token tried a human-only operation.
	ReasonNotHuman Reason = "not_human"
	// ReasonWeakFactor means the session's factors were below the need's
	// assurance, other than [ReasonRecoveryOnly].
	ReasonWeakFactor Reason = "weak_factor"
	// ReasonBridged means a session from the application's own login
	// ([Principal.BridgedOnly]) tried an operation whose need doesn't set
	// [Need.Bridged].
	ReasonBridged Reason = "bridged"
)

// ErrScopeMissing means the principal lacks a scope that an operation's
// [Need] lists.
var ErrScopeMissing = errors.New("auth: a required scope is missing")

// Refusal is the error [Service.Require] returns when a principal falls
// short of a need. It says what would turn the refusal into a success:
// [Describe] turns it into a [Problem] with a [Challenge]. A refusal with
// CodeStepUpRequired, CodeStrongerFactorRequired, or CodeHumanRequired
// matches [ErrStepUpRequired]; CodeStrongerFactorRequired also matches
// [ErrStrongerFactorRequired]; CodeScopeMissing matches
// [ErrScopeMissing]; CodeEmailUnverified matches [ErrEmailUnverified].
type Refusal struct { //nolint:errname // auth.RefusalError would stutter; a refusal is what it is.
	// Code says which part of the need failed.
	Code ProblemCode
	// Need is the need after [WithNeeds] tightened it.
	Need Need
	// SatisfyWith lists the factors this account has that would meet the
	// need with a step-up, strongest first: passkey, totp, password,
	// recovery. It is empty when none would, for example for an agent, or
	// for a recovering account with no passkey yet.
	SatisfyWith []Method
	// Missing lists the scopes the principal lacks, for CodeScopeMissing.
	Missing []string
	// Until is when a [CodeRecoveryHold] refusal ends, and RetryAfter how
	// long that is from the refusal.
	Until      time.Time
	RetryAfter time.Duration
}

func (r *Refusal) Error() string { return "auth: " + r.Need.Action + ": " + string(r.Code) }

// Is reports whether target is one of the sentinels that r matches.
func (r *Refusal) Is(target error) bool {
	switch r.Code { //nolint:exhaustive // only refusal codes apply; ProblemCode is open.
	case CodeStrongerFactorRequired:
		return target == ErrStrongerFactorRequired || target == ErrStepUpRequired
	case CodeStepUpRequired, CodeHumanRequired:
		return target == ErrStepUpRequired
	case CodeScopeMissing:
		return target == ErrScopeMissing
	case CodeEmailUnverified:
		return target == ErrEmailUnverified
	}
	return false
}

// Problem describes the refusal for a client.
func (r *Refusal) Problem() Problem {
	p := Problem{Code: r.Code, Status: 403, Challenge: &Challenge{
		Action: r.Need.Action, Assurance: r.Need.Assurance, Human: r.Need.Human,
		WithinSeconds: int(r.Need.Within / time.Second), SatisfyWith: r.SatisfyWith,
	}}
	if !r.Need.Purpose.IsZero() {
		purpose := r.Need.Purpose
		p.Challenge.Purpose = &purpose
	}
	if p.Challenge.SatisfyWith == nil {
		p.Challenge.SatisfyWith = []Method{}
	}
	stepUp := "Confirm it's you with " + factorList(r.SatisfyWith) + ", then try again."
	switch r.Code { //nolint:exhaustive // only refusal codes apply; ProblemCode is open.
	case CodeStepUpRequired:
		p.Title = "Confirm it's you"
		p.Detail = "This needs a recent check that it's you."
		if r.Need.Within > 0 {
			p.Detail = fmt.Sprintf("This needs a check from the last %s.", humanDuration(r.Need.Within))
		}
		p.Fix = stepUp
	case CodeStrongerFactorRequired:
		p.Title = "Use a stronger sign-in method"
		p.Detail = "This needs a passkey, or an authenticator app together with another factor."
		p.Fix = stepUp
		if len(r.SatisfyWith) == 0 {
			p.Fix = "Add a passkey to your account, then try again."
		}
	case CodeHumanRequired:
		p.Title = "A person must do this"
		p.Detail = "Agents and tokens can't do this. The person responsible for them must do it in a signed-in browser session."
		p.Fix = "Ask the person responsible for this agent or token to do it."
	case CodeRecoveryHold:
		p.Challenge = nil
		p.Title = "Held after a recovery sign-in"
		p.Detail = "A recovery code was used on this account, so creating tokens, approving apps, and claiming agents is held until " +
			r.Until.UTC().Format("15:04 UTC") + "."
		p.Fix = "Try again after " + r.Until.UTC().Format("15:04 UTC") +
			". If you didn't use a recovery code, choose “That wasn't me” on another signed-in device."
		p.RetryAfter = int((r.RetryAfter + time.Second - 1) / time.Second)
	case CodeSetupIncomplete:
		p.Challenge = nil
		p.Title = "Finish setting up your account"
		p.Detail = "This needs a second factor and a way to recover your account."
		p.Fix = "Save your recovery codes and type one back, and add a passkey or an authenticator app, then try again."
	case CodeEmailUnverified:
		p.Challenge = nil
		p.Title = "Confirm your email address"
		p.Detail = "Agents need an account whose email address is confirmed."
		p.Fix = "Open the link in the confirmation message, or ask for another one, then try again."
	case CodeScopeMissing:
		p.Title = "Missing permission"
		p.Detail = "This needs the scopes " + quoteList(r.Missing) + "."
		p.Fix = "Use a session or token that has these scopes."
		p.Challenge.Scopes = r.Missing
	default:
		p.Title = "Not allowed"
	}
	return p
}

// Require checks p against n after [WithNeeds] tightened it, and returns
// nil or a [*Refusal]. Every refusal is recorded as an [EventAccessDenied]
// with n.Action as its action. The checks run in order: Human, then
// Scopes, then Assurance, then Within, and the first that fails names the
// refusal, so the remedy it offers is the one that can work.
func (s *Service) Require(ctx context.Context, p Principal, n Need) error {
	if err := n.validate(); err != nil {
		return err
	}
	return s.require(ctx, p, s.need(n))
}

// RequireAgentPart checks p against [AgentPart] of n after [WithNeeds]
// tightened n, and returns nil or a [*Refusal] as [Service.Require] does.
// It tightens n first and strips the parts only a person can meet second,
// so the agent meets the scopes and the recovery hold of the floor, but a
// floor that marks the action Human doesn't refuse it. Use it before you
// ask for or redeem an approval yourself. Don't pass AgentPart(n) to
// [Service.Require]: Require tightens again and puts the Human floor back.
func (s *Service) RequireAgentPart(ctx context.Context, p Principal, n Need) error {
	if err := n.validate(); err != nil {
		return err
	}
	return s.require(ctx, p, AgentPart(s.need(n)))
}

// require checks p against n, which the caller has already tightened with
// [WithNeeds]. It never tightens n again.
func (s *Service) require(ctx context.Context, p Principal, n Need) error {
	if !n.Purpose.IsZero() && n.Within == 0 {
		n.Within = defaultPurposeWithin
	}
	view, err := s.viewFor(ctx, p, n)
	if err != nil {
		return err
	}
	if view, err = s.capPassword(ctx, view); err != nil {
		return err
	}
	r, reason := s.checkNeed(view, n)
	if r == nil {
		err := s.checkGate(ctx, view, n)
		if errors.As(err, &r) {
			s.RecordAccessDenied(ctx, p, n.Action, ReasonSetupIncomplete)
			return err
		}
		if err != nil {
			return err
		}
		err = s.checkHold(ctx, p, n)
		if errors.As(err, &r) {
			s.RecordAccessDenied(ctx, p, n.Action, ReasonRecoveryHold)
		}
		return err
	}
	s.RecordAccessDenied(ctx, p, n.Action, reason)
	if r.Code == CodeStepUpRequired || r.Code == CodeStrongerFactorRequired {
		r.SatisfyWith = s.satisfyWith(ctx, p, n)
	}
	return r
}

// Meets reports whether p meets n after [WithNeeds] tightened it, without
// recording anything. Use it to decide what to show, for example whether
// to offer a step-up before an action; enforce with [Service.Require].
// A store error counts as not meeting the need.
func (s *Service) Meets(ctx context.Context, p Principal, n Need) bool {
	n = s.need(n)
	if !n.Purpose.IsZero() && n.Within == 0 {
		n.Within = defaultPurposeWithin
	}
	view, err := s.viewFor(ctx, p, n)
	if err != nil {
		return false
	}
	if view, err = s.capPassword(ctx, view); err != nil {
		return false
	}
	if r, _ := s.checkNeed(view, n); r != nil {
		return false
	}
	return s.checkGate(ctx, view, n) == nil && s.checkHold(ctx, p, n) == nil
}

// checkHold returns a [CodeRecoveryHold] refusal when n holds after a
// recovery and p's account is held, or a store error.
func (s *Service) checkHold(ctx context.Context, p Principal, n Need) error {
	if !n.HoldAfterRecovery {
		return nil
	}
	until, err := s.recoveryHoldUntil(ctx, p.User)
	if err != nil || until.IsZero() {
		return err
	}
	return &Refusal{Code: CodeRecoveryHold, Need: n, Until: until, RetryAfter: until.Sub(s.now())}
}

func (s *Service) checkNeed(p Principal, n Need) (*Refusal, Reason) {
	r := &Refusal{Need: n}
	var reason Reason
	switch a := p.Assurance(); {
	case n.Human && a == AssuranceNone:
		r.Code, reason = CodeHumanRequired, ReasonNotHuman
	case len(n.Scopes) > 0 && !holdsAll(p, n.Scopes):
		r.Code, reason = CodeScopeMissing, ReasonScopeMissing
		for _, sc := range n.Scopes {
			if !p.Has(sc) {
				r.Missing = append(r.Missing, sc)
			}
		}
	case a < n.Assurance && a == AssuranceRecovering:
		r.Code, reason = CodeStrongerFactorRequired, ReasonRecoveryOnly
	case a < n.Assurance:
		r.Code, reason = CodeStrongerFactorRequired, ReasonWeakFactor
	default:
		return s.checkSession(p, n, r)
	}
	return r, reason
}

// checkSession checks what checkNeed leaves after the assurance level: a
// bridged session meets only needs that set Bridged, and the proof must
// be recent enough.
func (s *Service) checkSession(p Principal, n Need, r *Refusal) (*Refusal, Reason) {
	switch {
	case n.Assurance > AssuranceNone && !n.Bridged && p.BridgedOnly():
		r.Code = CodeStrongerFactorRequired
		return r, ReasonBridged
	case n.Within > 0 && !p.Fresh(s.now(), n.Within):
		r.Code = CodeStepUpRequired
		return r, ReasonNotFresh
	}
	return nil, ReasonNone
}

// viewFor returns p as n sees it: through its elevation when n has a
// purpose.
func (s *Service) viewFor(ctx context.Context, p Principal, n Need) (Principal, error) {
	if n.Purpose.IsZero() {
		return p, nil
	}
	return s.purposeView(ctx, p, n.Purpose)
}

// need returns n tightened by the need [WithNeeds] set for its action.
func (s *Service) need(n Need) Need {
	if o, ok := s.needs[n.Action]; ok {
		return n.tighten(o)
	}
	return n
}

// Need returns the need the service checks for action, starting from
// base: base tightened by [WithNeeds]. Factor packages call it to report
// their effective needs.
func (s *Service) Need(base Need) Need { return s.need(base) }

func holdsAll(p Principal, scopes []string) bool {
	for _, sc := range scopes {
		if !p.Has(sc) {
			return false
		}
	}
	return true
}

// satisfyWith lists the factors p's human has that would meet n after a
// step-up. Store errors leave a factor out: the list is a hint, and the
// step-up itself checks again. A password is listed only for an account
// that isn't strong, because the password cap refuses it otherwise.
func (s *Service) satisfyWith(ctx context.Context, p Principal, n Need) []Method {
	fs, ok := s.store.(FactorStore)
	if !ok || p.User == "" {
		return nil
	}
	var out []Method
	if creds, err := fs.ListCredentials(ctx, p.User); err == nil && len(creds) > 0 {
		out = append(out, MethodPasskey)
	} else if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "listing passkeys for a challenge failed", slog.String("error", err.Error()))
	}
	if t, err := fs.TOTP(ctx, p.User); err == nil && !t.ConfirmedAt.IsZero() && t.DisabledAt.IsZero() {
		with := p
		with.Methods = mergeMethods(p.Methods, []Method{MethodTOTP})
		if with.Assurance() >= n.Assurance {
			out = append(out, MethodTOTP)
		}
	}
	if n.Assurance <= AssuranceSingle && s.offersPassword(ctx, p.User) {
		out = append(out, MethodPassword)
	}
	if n.Assurance <= AssuranceRecovering {
		if left, err := fs.CountRecoveryCodes(ctx, p.User); err == nil && left > 0 {
			out = append(out, MethodRecovery)
		}
	}
	return out
}

// offersPassword reports whether u has a usable password and an account
// known not to be strong, so a password step-up would work.
func (s *Service) offersPassword(ctx context.Context, u UserID) bool {
	strong, err := s.strongAccount(ctx, u)
	return err == nil && !strong && s.hasPassword(ctx, u)
}

// hasPassword reports whether u has a usable password. A store error
// counts as none.
func (s *Service) hasPassword(ctx context.Context, u UserID) bool {
	es, ok := s.store.(EmailStore)
	if !ok {
		return false
	}
	pw, err := es.Password(ctx, u)
	return err == nil && pw.Hash != PasswordInvalid
}

// defaultPurposeWithin is how recent an elevation must be for a need with
// a purpose and no Within.
const defaultPurposeWithin = 10 * time.Minute
