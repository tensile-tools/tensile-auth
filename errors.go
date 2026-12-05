package auth

import "errors"

// ErrUnauthenticated is returned for every token that cannot be used:
// malformed, unknown, expired, idle, revoked or reused. Callers must treat all
// of these the same way in responses. Use [ReasonOf] only for logs and
// metrics.
var ErrUnauthenticated = errors.New("auth: unauthenticated")

// ErrTokenReused means a rotated-out token was presented after its grace
// window. The whole session tree has been revoked. An error matching
// ErrTokenReused also matches [ErrUnauthenticated].
var ErrTokenReused = errors.New("auth: token reused")

// Errors returned when a request to start or delegate a session is invalid.
var (
	ErrScopeExceeded  = errors.New("auth: requested scope exceeds what the parent holds")
	ErrExpiryExceeded = errors.New("auth: requested lifetime exceeds what the parent allows")
	ErrDepthExceeded  = errors.New("auth: delegation chain too deep")
	ErrParentInactive = errors.New("auth: parent session is revoked or expired")
	ErrAgentInactive  = errors.New("auth: agent is disabled")
	ErrNotAgentOwner  = errors.New("auth: agent belongs to a different user")
	ErrInvalidInput   = errors.New("auth: invalid input")
)

// errAgentScopeExceeded is [ErrScopeExceeded] for a delegation that asks
// for a scope the parent holds but the agent isn't allowed. Its message
// names the agent's allowed scopes, the limit the caller must change.
var errAgentScopeExceeded = &rejectedError{
	base:   errors.New("auth: requested scope is outside the agent's allowed scopes (AgentSpec.Scopes)"),
	also:   ErrScopeExceeded,
	reason: ReasonScopeExceeded,
}

// Errors returned by session management calls.
var (
	// ErrNotFound means a session or agent does not exist. Management calls
	// only; Authenticate never returns it.
	ErrNotFound = errors.New("auth: not found")
	// ErrNotRotatable means the token belongs to an agent session. Agent
	// sessions are short-lived and are re-delegated instead of rotated.
	ErrNotRotatable = errors.New("auth: agent sessions cannot be rotated")
	// ErrRotateConflict means another request rotated the same token first.
	// Keep using the old token: it stays valid for Policy.RotateGrace.
	ErrRotateConflict = errors.New("auth: token was rotated concurrently")
	// ErrResourceMismatch means a refresh named a resource other than the
	// one its grant was issued for. A grant's resource never changes.
	ErrResourceMismatch = errors.New("auth: the grant is for a different resource")
)

// Reason explains why authentication failed. It is for logs and metrics
// only and must never be sent to a client.
type Reason string

// Reasons reported by [ReasonOf].
const (
	ReasonNone         Reason = ""
	ReasonMalformed    Reason = "malformed"
	ReasonUnknown      Reason = "unknown"
	ReasonKindMismatch Reason = "kind_mismatch"
	ReasonExpired      Reason = "expired"
	ReasonIdle         Reason = "idle"
	ReasonRevoked      Reason = "revoked"
	ReasonAgentRevoked Reason = "agent_revoked"
	ReasonReused       Reason = "reused"
	// ReasonClientMismatch means an OAuth token was presented by a client
	// other than the one it was issued to.
	ReasonClientMismatch Reason = "client_mismatch"
	// ReasonAudienceMismatch means a token bound to a resource was
	// presented somewhere else, or a refresh named another resource.
	ReasonAudienceMismatch Reason = "audience_mismatch"
)

// ReasonOf returns the reason behind an authentication failure, or
// ReasonNone if err is not one.
func ReasonOf(err error) Reason {
	var u *unauthenticatedError
	if errors.As(err, &u) {
		return u.reason
	}
	var f *factorError
	if errors.As(err, &f) {
		return f.reason
	}
	var r *rejectedError
	if errors.As(err, &r) {
		return r.reason
	}
	return ReasonNone
}

type unauthenticatedError struct {
	reason Reason
}

func (e *unauthenticatedError) Error() string {
	if e.reason == ReasonReused {
		return ErrTokenReused.Error()
	}
	return ErrUnauthenticated.Error()
}

func (e *unauthenticatedError) Is(target error) bool {
	return target == ErrUnauthenticated || (e.reason == ReasonReused && target == ErrTokenReused)
}

func unauthenticated(r Reason) error {
	return &unauthenticatedError{reason: r}
}

// rejectedError matches base, and also when it's set, and carries a
// reason for [ReasonOf].
type rejectedError struct {
	base   error
	also   error
	reason Reason
}

func (e *rejectedError) Error() string { return e.base.Error() }

func (e *rejectedError) Is(target error) bool {
	return target == e.base || (e.also != nil && target == e.also)
}

func rejected(base error, r Reason) error { return &rejectedError{base: base, reason: r} }
