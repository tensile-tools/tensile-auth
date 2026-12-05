package auth

import (
	"context"
	"time"
)

// Store persists sessions, agents, and the audit log. Implementations must
// make each method atomic. Package storetest checks the contract; every
// implementation must pass storetest.Run.
//
// Hashes are SHA-256 digests of tokens. A Store never sees a raw token.
//
// Every method that changes sessions or agents takes the [Event] that
// describes the change, and must append it to the audit log in the same
// transaction as the change, so the log never records a change that didn't
// happen or misses one that did. A method that fails appends nothing.
type Store interface {
	// InsertSession stores a new session. If r.Parent is set, the insert
	// must fail with ErrParentInactive when the parent is missing or
	// revoked, checked atomically with the insert. If r.Agent is set, it
	// must fail with ErrAgentInactive when the agent is missing or disabled,
	// also atomically.
	InsertSession(ctx context.Context, r SessionRecord, ev Event) error

	// SessionByHash finds the session whose current, previous, or retired
	// token hash is h, and says which one matched. It returns ErrNotFound
	// when nothing matches.
	SessionByHash(ctx context.Context, h [32]byte) (SessionRecord, HashMatch, error)

	// Touch records that the session was used at seen. It never moves
	// LastSeenAt backwards. It returns ErrNotFound for an unknown session.
	// Touch is not audited.
	Touch(ctx context.Context, id SessionID, seen time.Time) error

	// SwapToken replaces the current hash with swap.Next, but only if it
	// still equals swap.Old (compare-and-swap); otherwise it returns
	// ErrRotateConflict. On success the old hash becomes the previous hash,
	// valid until swap.GraceUntil, and any earlier previous hash is retired.
	// The session's AuthenticatedAt and Methods move to
	// PreviousAuthenticatedAt and PreviousMethods; AuthenticatedAt is then
	// replaced by swap.AuthenticatedAt when that is set, and Methods by
	// swap.Methods when that is non-nil.
	SwapToken(ctx context.Context, id SessionID, swap Swap, ev Event) error

	// RevokeTree revokes the session and every session delegated from it,
	// at any depth, at ev.At, and returns how many were newly revoked. It
	// returns ErrNotFound when the root does not exist. The stored event
	// gets Count set to the result, and User set to the root's user when
	// ev.User is empty.
	RevokeTree(ctx context.Context, root SessionID, ev Event) (int, error)

	// RevokeUser revokes every live session of u, and every session
	// delegated from one of them, at ev.At, and returns how many were newly
	// revoked. The stored event gets Count set to the result.
	RevokeUser(ctx context.Context, u UserID, ev Event) (int, error)

	// RevokeAgent disables the agent, so InsertSession rejects new sessions
	// for it, and revokes every live session of the agent and every session
	// delegated from one of them, all at ev.At and in one transaction. It
	// returns how many sessions were newly revoked, or ErrNotFound for an
	// unknown agent. The stored event gets Count set to the result, and User
	// set to the agent's owner when ev.User is empty.
	RevokeAgent(ctx context.Context, id AgentID, ev Event) (int, error)

	// InsertAgent stores a new agent. When maxOwned is positive, it stores
	// the agent only while a.Owner owns fewer than maxOwned enabled agents,
	// counted atomically with the insert, so concurrent inserts can't pass
	// the cap together; otherwise it returns [ErrQuotaExceeded].
	InsertAgent(ctx context.Context, a Agent, maxOwned int, ev Event) error

	// Agent returns the agent with the given ID, or ErrNotFound.
	Agent(ctx context.Context, id AgentID) (Agent, error)

	// ListSessions returns every session, live or not, whose User is u.
	ListSessions(ctx context.Context, u UserID) ([]SessionRecord, error)

	// DeleteExpired deletes sessions whose ExpiresAt is before the given
	// time, and returns how many were deleted. It doesn't delete audit
	// events.
	DeleteExpired(ctx context.Context, before time.Time) (int, error)

	// ListEvents returns audit events matching f in ascending Seq order,
	// or descending when f.Descending is set.
	ListEvents(ctx context.Context, f EventFilter) ([]Event, error)

	// RecordEvent appends an event that describes no change, such as a
	// failed attempt.
	RecordEvent(ctx context.Context, ev Event) error

	// SealEvents adds unsealed events to the audit hash chain. In one
	// transaction, serialized against every other SealEvents call, it reads
	// the chain head and up to limit unsealed events in Seq order, calls
	// seal with them, and stores the links seal returns. It returns how
	// many events it sealed. Events read back must have the same field
	// values that ListEvents returns, because the chain hashes them.
	SealEvents(ctx context.Context, limit int, seal func(head ChainHead, evs []Event) ([]ChainLink, error)) (int, error)

	// ChainEvents returns up to limit sealed events with Pos greater than
	// after, in Pos order.
	ChainEvents(ctx context.Context, after int64, limit int) ([]Event, error)

	// ListUsers returns a summary of every user who has a stored session
	// or owns an agent, ordered by UserID, with IDs greater than f.After,
	// at most f.Limit. A session counts as live when it isn't revoked and
	// now is before its ExpiresAt.
	ListUsers(ctx context.Context, f UserFilter, now time.Time) ([]UserSummary, error)

	// ListAgents returns agents ordered by ID, with IDs greater than
	// f.After, at most f.Limit, owned by f.Owner when it's set, only
	// unclaimed ones when f.Unclaimed is set, and only disabled ones when
	// f.Disabled is set. It also returns unclaimed
	// agents' fields, such as ClaimBy.
	ListAgents(ctx context.Context, f AgentFilter) ([]Agent, error)

	// Counts returns totals for an admin overview. A session is live as
	// for ListUsers. EventsSince counts events with At at or after since.
	Counts(ctx context.Context, now, since time.Time) (Counts, error)
}

// Counts are totals for an admin overview, from [Store.Counts].
type Counts struct {
	// Users who have a stored session or own an agent.
	Users int
	// LiveSessions aren't revoked and haven't reached their ExpiresAt.
	LiveSessions int
	// ActiveAgents are claimed or created by a user, and not disabled.
	ActiveAgents int
	// UnclaimedAgents signed themselves up, aren't claimed, and aren't
	// disabled.
	UnclaimedAgents int
	// DisabledAgents are disabled, claimed or not.
	DisabledAgents int
	// EventsSince is the number of audit events since the time passed.
	EventsSince int
}

// Swap describes a token rotation for [Store.SwapToken].
type Swap struct {
	Old, Next  [32]byte
	GraceUntil time.Time
	// At is when the new token is issued; the store records it as the
	// session's RotatedAt.
	At time.Time
	// AuthenticatedAt, when set, replaces the session's AuthenticatedAt.
	AuthenticatedAt time.Time
	// Methods, when non-nil, replaces the session's Methods.
	Methods []Method
}

// EventFilter selects audit events for [Store.ListEvents] and
// [Service.Events].
type EventFilter struct {
	// User limits the result to events about this user. Empty means every
	// user.
	User UserID
	// AfterSeq returns only events with a larger Seq, for paging.
	AfterSeq int64
	// Kinds limits the result to these kinds. Empty means every kind.
	Kinds []EventKind
	// Agent limits the result to events about this agent. Empty means
	// every agent.
	Agent AgentID
	// Actor limits the result to events whose Actor.User is this user.
	// Empty means every event, with or without an actor.
	Actor UserID
	// BeforeSeq, when positive, returns only events with a smaller Seq,
	// for paging with Descending.
	BeforeSeq int64
	// Descending returns the newest events first.
	Descending bool
	// Limit is the most events to return. Stores may assume 1 to 1,000.
	Limit int
}

// UserFilter selects users for [Store.ListUsers] and [Service.Users].
type UserFilter struct {
	// After returns only users with a greater ID, for paging.
	After UserID
	// Limit is the most users to return. Stores may assume 1 to 1,000.
	Limit int
}

// UserSummary describes a user the library knows about through their
// sessions and agents. The application owns the user's account.
type UserSummary struct {
	User UserID
	// LiveSessions counts the user's sessions, human and agent, that
	// aren't revoked or past their absolute expiry. Sessions that are idle
	// count until they're used.
	LiveSessions int
	// Agents counts the enabled agents the user owns.
	Agents int
	// LastSeenAt is the latest LastSeenAt of the user's stored sessions,
	// or zero when there are none.
	LastSeenAt time.Time
}

// AgentFilter selects agents for [Store.ListAgents] and [Service.Agents].
type AgentFilter struct {
	// Owner limits the result to agents this user owns. Empty means every
	// owner.
	Owner UserID
	// Unclaimed limits the result to agents that signed themselves up and
	// that no human has claimed. Don't set it together with Owner.
	Unclaimed bool
	// Disabled limits the result to disabled agents, claimed or not.
	Disabled bool
	// After returns only agents with a greater ID, for paging.
	After AgentID
	// Limit is the most agents to return. Stores may assume 1 to 1,000.
	Limit int
}

// SessionKind says what a session is: a human's sign-in, an agent's
// delegated session, or a token issued to a script or an OAuth client.
type SessionKind uint8

// Session kinds. Only SessionHuman sessions rotate, step up, or count as
// fresh.
const (
	SessionHuman SessionKind = iota + 1
	SessionAgent
	// SessionPAT is a personal access token, created with
	// [Service.CreatePAT].
	SessionPAT
	// SessionOAuth is an OAuth access token, created with [Service.Grant]
	// or [Service.RefreshGrant].
	SessionOAuth
	// SessionRefresh is an OAuth refresh token. It never authenticates a
	// request; it only obtains new access tokens.
	SessionRefresh
)

// SessionRecord is the stored form of a session. Only Store implementations
// should handle it directly; applications use [Principal] and [SessionInfo].
type SessionRecord struct {
	ID     SessionID
	Kind   SessionKind
	User   UserID
	Agent  AgentID
	Parent SessionID
	// Name is the name of a personal access token, or empty.
	Name string
	// Client is the OAuth client of an OAuth token, or empty.
	Client          string
	Depth           int
	Scopes          []string
	CreatedAt       time.Time
	AuthenticatedAt time.Time
	Methods         []Method
	LastSeenAt      time.Time
	IdleTimeout     time.Duration
	ExpiresAt       time.Time
	RevokedAt       time.Time // zero while live

	CurrentHash        [32]byte
	PreviousHash       [32]byte // zero when there is none
	PreviousValidUntil time.Time
	// PreviousAuthenticatedAt is the AuthenticatedAt that the previous token
	// carries during its grace window, so stepping up elevates only the new
	// token.
	PreviousAuthenticatedAt time.Time
	// PreviousMethods is the Methods that the previous token carries during
	// its grace window.
	PreviousMethods []Method
	// KeyThumbprint is the RFC 7638 JWK SHA-256 thumbprint, base64url
	// without padding, of the key an agent session is bound to, or empty
	// for an unbound session. See [DelegateSpec].
	KeyThumbprint string
	// Device labels the device the session signed in from, for example
	// "Chrome on macOS", and UserAgent is the user agent it came from, at
	// most 256 bytes. Both are empty for sessions that didn't record them.
	Device    string
	UserAgent string
	// RotatedAt is when the current token was issued: the session's start,
	// or its last rotation or step-up.
	RotatedAt time.Time
	// Resource is the resource (RFC 8707) an OAuth grant and its tokens
	// are for, such as an MCP server's URI, or empty. See
	// [GrantSpec.Resource].
	Resource string
}

// HashMatch says which of a session's token hashes matched a lookup.
type HashMatch uint8

// Hash match results.
const (
	MatchCurrent HashMatch = iota + 1
	MatchPrevious
	MatchRetired
)

// Agent is a delegated identity owned by a human. Sessions for it are
// created with [Service.Delegate].
//
// An agent that signed itself up with [Service.RegisterAgent] has no owner
// until a human claims it with [Service.ClaimAgent].
type Agent struct {
	ID AgentID
	// Owner is the responsible human. It is empty while the agent is
	// unclaimed.
	Owner      UserID
	Name       string
	Scopes     []string // the most any session of this agent may hold
	CreatedAt  time.Time
	DisabledAt time.Time // zero while enabled
	// ClaimedType is the agent type reported at signup, for example
	// "claude-code". It is a self-reported label: don't trust it unless
	// TypeVerified is true.
	ClaimedType string
	// TypeVerified is true only when the [TypeVerifier] accepted an
	// attestation for ClaimedType.
	TypeVerified bool
	// ClaimBy is the claim deadline of an unclaimed agent, after which it
	// is deleted. It is zero for agents created by [Service.CreateAgent].
	ClaimBy time.Time
	// ClaimedAt is when a human claimed the agent, or zero.
	ClaimedAt time.Time
}

// Unclaimed reports whether the agent signed itself up and no human has
// claimed it yet.
func (a Agent) Unclaimed() bool { return a.Owner == "" }

// SessionInfo describes a session for display, for example on a "your
// sessions" page. It contains no secrets.
type SessionInfo struct {
	ID         SessionID
	Kind       SessionKind
	Agent      AgentID
	Parent     SessionID
	Name       string // personal access tokens only
	Client     string // OAuth tokens only
	Depth      int
	Scopes     []string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	RevokedAt  time.Time
	// AuthenticatedAt is when the human last proved who they are,
	// inherited by delegated sessions.
	AuthenticatedAt time.Time
	// Methods lists how the human proved who they are, sorted.
	Methods []Method
	// IdleTimeout is how long the session may go unused before it stops
	// working.
	IdleTimeout time.Duration
	// KeyThumbprint is the thumbprint of the key the session is bound to,
	// or empty. See [DelegateSpec].
	KeyThumbprint string
	// Device and UserAgent describe where a human session signed in, from
	// [StartOptions].
	Device    string
	UserAgent string
	// RotatedAt is when the current token was issued.
	RotatedAt time.Time
	// Resource is the resource an OAuth token is for, or empty.
	Resource string
}
