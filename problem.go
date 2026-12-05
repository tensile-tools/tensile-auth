package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProblemCode is a stable, machine-readable name for a kind of failure.
// Clients branch on it; its text never changes meaning.
type ProblemCode string

// ProblemTypePrefix starts every [Problem] Type. The URN names the problem
// without depending on a domain.
const ProblemTypePrefix = "urn:tensile:auth:problem:"

// Problem codes for errors that aren't refusals. See also the codes that
// [Refusal] uses.
const (
	CodeUnauthenticated ProblemCode = "unauthenticated"
	CodeFactorRejected  ProblemCode = "factor_rejected"
	CodeThrottled       ProblemCode = "throttled"
	CodeInvalidRequest  ProblemCode = "invalid_request"
	CodeNotFound        ProblemCode = "not_found"
	CodeConflict        ProblemCode = "conflict"
	CodeFactorExists    ProblemCode = "factor_exists"
	CodeScopeExceeded   ProblemCode = "scope_exceeded"
	CodeExpiryExceeded  ProblemCode = "expiry_exceeded"
	CodeDepthExceeded   ProblemCode = "depth_exceeded"
	CodeParentInactive  ProblemCode = "parent_inactive"
	CodeAgentInactive   ProblemCode = "agent_inactive"
	CodeNotAgentOwner   ProblemCode = "not_agent_owner"
	CodeNotRotatable    ProblemCode = "not_rotatable"
	CodeKeyRequired     ProblemCode = "key_required"
	CodeQuotaExceeded   ProblemCode = "quota_exceeded"
	CodeSignupRejected  ProblemCode = "signup_rejected"
	CodeClaimInvalid    ProblemCode = "claim_invalid"
	CodeNotClaimed      ProblemCode = "not_claimed"
	CodeUnavailable     ProblemCode = "unavailable"
	CodeInternal        ProblemCode = "internal"
)

// Problem describes a failure for a client, in the shape of RFC 9457
// problem details: application/problem+json with the extension members
// code, fix, retry_after, and challenge. [Describe] builds one for every
// error the library returns. Before a person is identified, problems are
// generic, so they never reveal whether an account, passkey, or token
// exists.
type Problem struct {
	// Type is ProblemTypePrefix followed by Code.
	Type string `json:"type"`
	// Title is a short summary for people, in sentence case.
	Title string `json:"title"`
	// Status is the HTTP status code.
	Status int `json:"status"`
	// Code is the stable name to branch on.
	Code ProblemCode `json:"code"`
	// Detail explains this occurrence for people.
	Detail string `json:"detail,omitempty"`
	// Fix tells the person what to do next.
	Fix string `json:"fix,omitempty"`
	// RetryAfter is how many seconds to wait before retrying, for
	// CodeThrottled.
	RetryAfter int `json:"retry_after,omitempty"`
	// Challenge says how to satisfy a refused need, for the codes that
	// [Refusal] uses.
	Challenge *Challenge `json:"challenge,omitempty"`
}

// Challenge says what would turn a refused request into a success: the
// need that failed, and the factors this account has that would meet it.
type Challenge struct {
	// Action names the operation.
	Action string `json:"action"`
	// Assurance is the minimum level the operation needs.
	Assurance Assurance `json:"assurance"`
	// WithinSeconds is how recent the human's proof must be, or 0 for any
	// age.
	WithinSeconds int `json:"within_seconds,omitempty"`
	// Human is true when agents and tokens can't do the operation.
	Human bool `json:"human,omitempty"`
	// Scopes lists the scopes that were missing.
	Scopes []string `json:"scopes,omitempty"`
	// SatisfyWith lists the factors the account has that would meet the
	// need, strongest first. It is empty when none would.
	SatisfyWith []Method `json:"satisfy_with"`
	// Begin is where to start the step-up, when the application set one.
	Begin string `json:"begin,omitempty"`
	// Approval is set when an agent was refused a need its human can meet:
	// the human approves at URL, and the agent retries with the approval's
	// ID in the Tensile-Approval header.
	Approval *ChallengeApproval `json:"approval,omitempty"`
	// Purpose is set when only an elevation for this purpose satisfies the
	// need: step up with [Service.Elevate], not a plain step-up.
	Purpose *Purpose `json:"purpose,omitempty"`
}

// ChallengeApproval is the approval an agent can wait for instead of
// stopping at a refusal.
type ChallengeApproval struct {
	ID string `json:"id"`
	// URL is the page where the person approves: absolute when the
	// application configured one.
	URL              string `json:"url,omitempty"`
	Summary          string `json:"summary"`
	ExpiresInSeconds int    `json:"expires_in"`
	// WaitHint is the Prefer header value (RFC 7240) to send with the
	// retry so the server holds it until the person decides, for example
	// "wait=60".
	WaitHint string `json:"wait_hint,omitempty"`
}

// describer is an error that knows its own [Problem].
type describer interface{ Problem() Problem }

type describedError struct {
	msg string
	p   Problem
}

func (e *describedError) Error() string    { return e.msg }
func (e *describedError) Problem() Problem { return e.p }

// NewError returns an error with message msg that [Describe] turns into p.
// Packages built on this library use it for their sentinel errors, so
// their failures reach clients in the same shape.
func NewError(msg string, p Problem) error { return &describedError{msg: msg, p: p} }

// Describe returns the [Problem] for err. Every error the library returns
// maps to a specific problem; any other error becomes a 500 with
// CodeInternal and no detail, so internal messages never reach a client.
// It returns the zero Problem for a nil error.
//
// Describe is for errors from serving a request, which go to the client.
// Setup errors, from building the service and its parts at start, aren't
// for clients: for example passkey.ErrConfig, password.ErrConfig,
// federation.ErrConfig, an error from [New], and the error from
// authhttp's Mux.Check. Their messages name the field and the fix. Log
// them as they are and stop the server. Never pass them to Describe: it
// has no problems for them, so most become a bare internal problem that
// hides the cause.
func Describe(err error) Problem {
	if err == nil {
		return Problem{}
	}
	p := describe(err)
	p.Type = ProblemTypePrefix + string(p.Code)
	return p
}

//nolint:gocyclo,cyclop,funlen // one flat table of errors is clearer than splitting it.
func describe(err error) Problem {
	var d describer
	if errors.As(err, &d) {
		return d.Problem()
	}
	pr := func(status int, code ProblemCode, title, fix string) Problem {
		return Problem{Status: status, Code: code, Title: title, Fix: fix}
	}
	switch {
	case errors.Is(err, ErrThrottled):
		p := pr(429, CodeThrottled, "Too many attempts", "Wait, then try again.")
		if wait := RetryAfter(err); wait > 0 {
			p.RetryAfter = int((wait + time.Second - 1) / time.Second)
			p.Fix = fmt.Sprintf("Wait %s, then try again.", humanDuration(time.Duration(p.RetryAfter)*time.Second))
		}
		return p
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrTokenReused), errors.Is(err, ErrProofReplayed):
		return pr(401, CodeUnauthenticated, "Sign in to continue", "Sign in again.")
	case errors.Is(err, ErrClaimInvalid):
		return pr(401, CodeClaimInvalid, "That claim code doesn't work", "Check the code, or ask the agent to sign up again for a new one.")
	case errors.Is(err, ErrFactorRejected):
		return pr(401, CodeFactorRejected, "That didn't work", "Check it and try again, or use another way to sign in.")
	case errors.Is(err, ErrStrongerFactorRequired):
		return (&Refusal{Code: CodeStrongerFactorRequired, Need: Need{Assurance: AssuranceSingle, Human: true}}).Problem()
	case errors.Is(err, ErrStepUpRequired):
		return (&Refusal{Code: CodeStepUpRequired, Need: Need{Assurance: AssuranceSingle, Human: true}}).Problem()
	case errors.Is(err, ErrScopeMissing):
		return pr(403, CodeScopeMissing, "Missing permission", "Use a session or token that has the scopes this needs.")
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrKeyRequired), errors.Is(err, ErrNotRotatable),
		errors.Is(err, ErrExpiryExceeded), errors.Is(err, ErrDepthExceeded):
		code := CodeInvalidRequest
		switch {
		case errors.Is(err, ErrKeyRequired):
			code = CodeKeyRequired
		case errors.Is(err, ErrNotRotatable):
			code = CodeNotRotatable
		case errors.Is(err, ErrExpiryExceeded):
			code = CodeExpiryExceeded
		case errors.Is(err, ErrDepthExceeded):
			code = CodeDepthExceeded
		}
		p := pr(400, code, "Check the request", "Fix the request and send it again.")
		p.Detail = strings.TrimPrefix(err.Error(), "auth: ")
		return p
	case errors.Is(err, errAgentScopeExceeded):
		p := pr(403, CodeScopeExceeded, "More access than allowed", "Ask only for scopes the agent is allowed, or allow the agent more scopes.")
		p.Detail = "The agent isn't allowed every scope you asked for."
		return p
	case errors.Is(err, ErrScopeExceeded):
		return pr(403, CodeScopeExceeded, "More access than allowed", "Ask only for scopes the parent session or approving person holds.")
	case errors.Is(err, ErrNotFound):
		return pr(404, CodeNotFound, "Not found", "Check the ID. It may have been revoked or deleted.")
	case errors.Is(err, ErrNotAgentOwner):
		return pr(404, CodeNotAgentOwner, "Not found", "Check the agent ID.")
	case errors.Is(err, ErrParentInactive):
		return pr(409, CodeParentInactive, "That session has ended", "Sign in again, then retry.")
	case errors.Is(err, ErrAgentInactive):
		return pr(409, CodeAgentInactive, "That agent is disabled", "Ask its owner to enable it, or use another agent.")
	case errors.Is(err, ErrFactorExists):
		return pr(409, CodeFactorExists, "Already set up", "Use the one you have, or remove it first.")
	case errors.Is(err, ErrConflict), errors.Is(err, ErrRotateConflict):
		return pr(409, CodeConflict, "Changed at the same time", "Reload and try again.")
	case errors.Is(err, ErrQuotaExceeded):
		return pr(403, CodeQuotaExceeded, "Limit reached", "Revoke something you no longer use, or ask for a higher limit.")
	case errors.Is(err, ErrSignupRejected), errors.Is(err, ErrOverridesOff), errors.Is(err, ErrWidens):
		return pr(403, CodeSignupRejected, "Signup refused", "This server doesn't accept that signup.")
	case errors.Is(err, ErrNotClaimed):
		p := pr(409, CodeNotClaimed, "Not claimed yet", "Wait for a person to claim this agent, then try again.")
		p.RetryAfter = 5
		return p
	case errors.Is(err, ErrQuotaUnavailable):
		return pr(503, CodeUnavailable, "Try again shortly", "Try again in a few seconds.")
	}
	return pr(500, CodeInternal, "Something went wrong", "Try again. If it keeps happening, contact the server's administrator.")
}

// factorList names factors for people: "a passkey or an authenticator
// app". It falls back to "a passkey".
func factorList(ms []Method) string {
	names := make([]string, 0, len(ms))
	for _, m := range ms {
		switch m {
		case MethodPasskey:
			names = append(names, "a passkey")
		case MethodTOTP:
			names = append(names, "an authenticator app")
		case MethodRecovery:
			names = append(names, "a recovery code")
		case MethodPassword:
			names = append(names, "your password")
		case MethodFederated, MethodExternal:
			names = append(names, "your sign-in provider")
		case MethodBridged:
			// Never offered: a step-up needs a factor of the account.
		}
	}
	switch len(names) {
	case 0:
		return "a passkey"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

func quoteList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = "“" + s + "”"
	}
	return strings.Join(q, ", ")
}

// humanDuration writes d for people: "10 minutes", "30 seconds", "1 hour".
func humanDuration(d time.Duration) string {
	unit := func(n int, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int(d/time.Minute), "minute")
	}
	return unit(int((d+time.Second-1)/time.Second), "second")
}
