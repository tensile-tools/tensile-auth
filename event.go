package auth

import (
	"context"
	"time"
)

// EventKind names something that happened to a session or agent.
type EventKind string

// Event kinds passed to the observer.
const (
	EventSessionStarted   EventKind = "session_started"
	EventSessionDelegated EventKind = "session_delegated"
	EventSessionRotated   EventKind = "session_rotated"
	EventSessionRevoked   EventKind = "session_revoked"
	EventUserRevoked      EventKind = "user_revoked"
	EventAgentCreated     EventKind = "agent_created"
	EventAgentRevoked     EventKind = "agent_revoked"
	EventTokenReused      EventKind = "token_reused"
	EventSessionSteppedUp EventKind = "session_stepped_up"
	// EventAgentRegistered is an agent that signed itself up.
	EventAgentRegistered EventKind = "agent_registered"
	// EventAgentClaimed is a human claiming an agent. Count is the number
	// of sandbox sessions revoked.
	EventAgentClaimed EventKind = "agent_claimed"
	// EventAgentExpired is an unclaimed agent deleted at its claim
	// deadline. Count is the number of sessions deleted with it.
	EventAgentExpired EventKind = "agent_expired"
	// EventTokenLeaked is a token that a secret scanner found in public.
	// The service revoked the token's session and every session delegated
	// from it; Count is how many were newly revoked, and Source says where
	// the token was found.
	EventTokenLeaked EventKind = "token_leaked"
)

// Event kinds for failed attempts. They describe no change, so the
// service records them with [Store.RecordEvent], and passes every attempt
// to the observer. To bound what an attacker can write to the store, it
// writes events only within [FailureLimits] and counts the other attempts
// in summaries: events with Until set that stand for Count attempts
// between At and Until. Action and Client are cut to 128 bytes.
const (
	// EventFactorRejected is a passkey, recovery code, TOTP code, or
	// registration that didn't verify, or a signed request, such as a
	// secret-scanning alert, whose signature didn't. Reason says why.
	EventFactorRejected EventKind = "factor_rejected"
	// EventAttemptThrottled is an attempt the limiter delayed.
	EventAttemptThrottled EventKind = "attempt_throttled"
	// EventTokenRejected is a request with a session token that didn't
	// authenticate. Reason says why.
	EventTokenRejected EventKind = "token_rejected"
	// EventAccessDenied is an authenticated request or delegation that
	// lacked a permission. Reason says which.
	EventAccessDenied EventKind = "access_denied"
	// EventFailuresSkipped is a summary of failed attempts of mixed kinds:
	// those against one user, when more keys skipped attempts than
	// FailureLimits.Summaries, or those of anyone, beyond that or once
	// FailureLimits.Keys is reached. Reason is [ReasonMerged] when a store
	// outage forced summaries together.
	EventFailuresSkipped EventKind = "failures_skipped"
)

// Reasons recorded with [EventAccessDenied], and [ReasonMerged].
const (
	ReasonScopeMissing Reason = "scope_missing"
	ReasonNotFresh     Reason = "not_fresh"
	// ReasonRecoveryOnly means the session was fresh, but a recovery code
	// was its only factor: see [Principal.RecoveryOnly].
	ReasonRecoveryOnly  Reason = "recovery_only"
	ReasonCrossOrigin   Reason = "cross_origin"
	ReasonScopeExceeded Reason = "scope_exceeded"
	ReasonNotAgentOwner Reason = "not_agent_owner"
	// ReasonMerged marks a failures_skipped event that holds summaries
	// merged because the store was unavailable for longer than the queue
	// of unwritten events can cover. Their counts survive; who and where
	// don't.
	ReasonMerged Reason = "merged"
)

// Event describes a completed change. It never contains a token.
type Event struct {
	// Seq orders events in the audit log. The store assigns it, so it is
	// set only on events read back with [Service.Events]. On Postgres,
	// concurrent transactions can commit out of Seq order, so a reader that
	// pages with EventFilter.AfterSeq can miss an event that commits late:
	// use Seq for display and paging, not for exactly-once processing.
	Seq     int64
	Kind    EventKind
	At      time.Time
	User    UserID
	Agent   AgentID
	Session SessionID
	Parent  SessionID
	// Count is the number of sessions affected, for revocations. For a
	// failure event, it's the number of attempts the event stands for: 1,
	// or more for a summary.
	Count int
	// Factor identifies the credential or factor involved, if any.
	Factor string
	// Methods lists the methods a session was started or stepped up with.
	Methods []Method
	// Action names the attempted operation for failure events, for example
	// "passkey.finish_login" or "GET /repos".
	Action string
	// Reason says why an attempt failed. It's empty for changes.
	Reason Reason
	// Client is the key the application set with [WithClient], such as an
	// IP address, or empty.
	Client string
	// Source is where a leaked token was found, for token_leaked events:
	// the URL the secret scanner reported, or the kind of place when it
	// gave none. It's cut to 512 bytes of valid UTF-8 without control
	// characters. Display it as text, never as a link that you follow
	// automatically.
	Source string
	// Until is set only on summaries of failed attempts: the time of the
	// last attempt counted. At is the first.
	Until time.Time
	// Detail carries structured data for some kinds, as JSON: for
	// signup_settings_changed, the new override. It's empty for most.
	Detail string
	// Pos is the event's position in the audit hash chain, or 0 until it
	// is sealed. See [Service.SealAudit].
	Pos int64
	// Hash is the event's chain hash, set once it is sealed.
	Hash [32]byte
	// Actor is who made the change on someone else's behalf, set with
	// [WithActor], or empty.
	Actor Actor
}

// Observer receives events after the change has been stored. It runs
// synchronously on the calling goroutine and cannot fail the operation: a
// panic is recovered and logged. Keep it fast, or hand events to a queue.
//
// The observer is for metrics, notifications and best-effort audit logs. A
// durable audit trail belongs in the store, written in the same transaction
// as the change.
type Observer func(context.Context, Event)
