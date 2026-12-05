package authadmin

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// The JSON shapes of the API. Each has a schema of the same name in
// openapi.json, and TestOpenAPIMatchesJSON keeps them in step.

type userJSON struct {
	ID           auth.UserID  `json:"id"`
	Profile      *profileJSON `json:"profile,omitempty"`
	LiveSessions int          `json:"live_sessions"`
	Agents       int          `json:"active_agents"`
	LastSeenAt   *time.Time   `json:"last_seen_at,omitempty"`
}

type sessionJSON struct {
	ID                 auth.SessionID    `json:"id"`
	Kind               string            `json:"kind"`
	Name               string            `json:"name,omitempty"`
	ClientID           string            `json:"client_id,omitempty"`
	Resource           string            `json:"resource,omitempty"`
	UserID             auth.UserID       `json:"user_id"`
	AgentID            auth.AgentID      `json:"agent_id,omitempty"`
	ParentID           auth.SessionID    `json:"parent_id,omitempty"`
	Depth              int               `json:"depth"`
	Scopes             []string          `json:"scopes"`
	Methods            []auth.Method     `json:"methods"`
	State              auth.SessionState `json:"state"`
	CreatedAt          time.Time         `json:"created_at"`
	AuthenticatedAt    time.Time         `json:"authenticated_at"`
	LastSeenAt         time.Time         `json:"last_seen_at"`
	ExpiresAt          time.Time         `json:"expires_at"`
	IdleTimeoutSeconds int64             `json:"idle_timeout_seconds"`
	RevokedAt          *time.Time        `json:"revoked_at,omitempty"`
}

// Agent states. The set is open: clients must accept values they don't
// know, such as a state for agents that no human has claimed.
const (
	agentActive    = "active"
	agentDisabled  = "disabled"
	agentUnclaimed = "unclaimed"
)

type agentJSON struct {
	ID           auth.AgentID `json:"id"`
	OwnerID      auth.UserID  `json:"owner_id,omitempty"`
	Name         string       `json:"name"`
	Scopes       []string     `json:"scopes"`
	State        string       `json:"state"`
	CreatedAt    time.Time    `json:"created_at"`
	DisabledAt   *time.Time   `json:"disabled_at,omitempty"`
	ClaimedType  string       `json:"claimed_type,omitempty"`
	TypeVerified bool         `json:"type_verified"`
	ClaimBy      *time.Time   `json:"claim_by,omitempty"`
	ClaimedAt    *time.Time   `json:"claimed_at,omitempty"`
}

type actorJSON struct {
	UserID    auth.UserID    `json:"user_id"`
	AgentID   auth.AgentID   `json:"agent_id,omitempty"`
	SessionID auth.SessionID `json:"session_id,omitempty"`
}

type eventJSON struct {
	Seq       int64          `json:"seq"`
	Kind      auth.EventKind `json:"kind"`
	At        time.Time      `json:"at"`
	Until     *time.Time     `json:"until,omitempty"`
	UserID    auth.UserID    `json:"user_id,omitempty"`
	AgentID   auth.AgentID   `json:"agent_id,omitempty"`
	SessionID auth.SessionID `json:"session_id,omitempty"`
	ParentID  auth.SessionID `json:"parent_id,omitempty"`
	Count     int            `json:"count,omitempty"`
	Factor    string         `json:"factor,omitempty"`
	Methods   []auth.Method  `json:"methods,omitempty"`
	Action    string         `json:"action,omitempty"`
	Reason    auth.Reason    `json:"reason,omitempty"`
	Client    string         `json:"client,omitempty"`
	Source    string         `json:"source,omitempty"`
	Actor     *actorJSON     `json:"actor,omitempty"`
}

type alertJSON struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Severity  string         `json:"severity"`
	Message   string         `json:"message"`
	UserID    auth.UserID    `json:"user_id,omitempty"`
	AgentID   auth.AgentID   `json:"agent_id,omitempty"`
	SessionID auth.SessionID `json:"session_id,omitempty"`
	Client    string         `json:"client,omitempty"`
	Source    string         `json:"source,omitempty"`
	Count     int            `json:"count"`
	FirstAt   time.Time      `json:"first_at"`
	LastAt    time.Time      `json:"last_at"`
	FirstSeq  int64          `json:"first_seq,omitempty"`
	LastSeq   int64          `json:"last_seq,omitempty"`
	// AgentIDs lists up to 10 agents, for alerts about agent state.
	AgentIDs []auth.AgentID `json:"agent_ids,omitempty"`
}

// signupSettingsJSON is the agent self-signup policy in effect, and,
// when overrides are on, the code ceiling and the stored override.
type signupSettingsJSON struct {
	settingsJSON
	Source   string        `json:"source"`
	Code     *settingsJSON `json:"code,omitempty"`
	Override *overrideJSON `json:"override,omitempty"`
	Version  *int64        `json:"version,omitempty"`
}

// settingsJSON is a signup policy.
type settingsJSON struct {
	Enabled             bool            `json:"enabled"`
	Paused              bool            `json:"paused"`
	Scopes              []string        `json:"scopes"`
	ClaimWindowSeconds  int64           `json:"claim_window_seconds"`
	SessionIdleSeconds  int64           `json:"session_idle_seconds"`
	MaxUnclaimed        int             `json:"max_unclaimed"`
	AllowTypes          []string        `json:"allow_types"`
	DenyTypes           []string        `json:"deny_types"`
	RequireVerifiedType bool            `json:"require_verified_type"`
	Hooks               signupHooksJSON `json:"hooks"`
}

// overrideJSON is a signup override. A null scopes keeps the code
// sandbox; an empty list empties it.
type overrideJSON struct {
	Paused              bool     `json:"paused"`
	MaxUnclaimed        int      `json:"max_unclaimed"`
	ClaimWindowSeconds  int64    `json:"claim_window_seconds"`
	Scopes              []string `json:"scopes"`
	DenyTypes           []string `json:"deny_types"`
	RequireVerifiedType bool     `json:"require_verified_type"`
}

type signupHooksJSON struct {
	Verifier  bool `json:"verifier"`
	WorkCheck bool `json:"work_check"`
	Admit     bool `json:"admit"`
}

// Response envelopes.

type userListJSON struct {
	Users      []userJSON `json:"users"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

type userBodyJSON struct {
	User userJSON `json:"user"`
}

type sessionListJSON struct {
	Sessions []sessionJSON `json:"sessions"`
}

type sessionTreeJSON struct {
	Session     sessionJSON   `json:"session"`
	Descendants []sessionJSON `json:"descendants"`
}

type agentListJSON struct {
	Agents     []agentJSON `json:"agents"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

type agentBodyJSON struct {
	Agent    agentJSON     `json:"agent"`
	Sessions []sessionJSON `json:"sessions"`
}

type eventListJSON struct {
	Events     []eventJSON `json:"events"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

type alertListJSON struct {
	Alerts    []alertJSON `json:"alerts"`
	Since     time.Time   `json:"since"`
	Scanned   int         `json:"scanned"`
	Truncated bool        `json:"truncated"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func strs(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

func toUser(u *auth.UserSummary, profiles map[auth.UserID]Profile) userJSON {
	p, ok := profiles[u.User]
	return userJSON{
		ID: u.User, Profile: toProfile(p, ok), LiveSessions: u.LiveSessions, Agents: u.Agents,
		LastSeenAt: optTime(u.LastSeenAt),
	}
}

// sessionKinds names session kinds in responses.
var sessionKinds = map[auth.SessionKind]string{
	auth.SessionHuman: "human", auth.SessionAgent: "agent", auth.SessionPAT: "pat",
	auth.SessionOAuth: "oauth", auth.SessionRefresh: "oauth_refresh",
}

func toSession(s *auth.SessionInfo, user auth.UserID, now time.Time) sessionJSON {
	kind := sessionKinds[s.Kind]
	if kind == "" {
		kind = "human"
	}
	methods := slices.Clone(s.Methods)
	if methods == nil {
		methods = []auth.Method{}
	}
	return sessionJSON{
		ID: s.ID, Kind: kind, Name: s.Name, ClientID: s.Client, Resource: s.Resource, UserID: user, AgentID: s.Agent, ParentID: s.Parent, Depth: s.Depth,
		Scopes: strs(s.Scopes), Methods: methods, State: s.State(now),
		CreatedAt: s.CreatedAt.UTC(), AuthenticatedAt: s.AuthenticatedAt.UTC(), LastSeenAt: s.LastSeenAt.UTC(),
		ExpiresAt: s.ExpiresAt.UTC(), IdleTimeoutSeconds: int64(s.IdleTimeout / time.Second),
		RevokedAt: optTime(s.RevokedAt),
	}
}

func toSessions(infos []auth.SessionInfo, user auth.UserID, now time.Time) []sessionJSON {
	out := make([]sessionJSON, 0, len(infos))
	for i := range infos {
		out = append(out, toSession(&infos[i], user, now))
	}
	return out
}

func toAgent(a *auth.Agent) agentJSON {
	state := agentActive
	switch {
	case !a.DisabledAt.IsZero():
		state = agentDisabled
	case a.Unclaimed():
		state = agentUnclaimed
	}
	return agentJSON{
		ID: a.ID, OwnerID: a.Owner, Name: a.Name, Scopes: strs(a.Scopes), State: state,
		CreatedAt: a.CreatedAt.UTC(), DisabledAt: optTime(a.DisabledAt),
		ClaimedType: a.ClaimedType, TypeVerified: a.TypeVerified,
		ClaimBy: optTime(a.ClaimBy), ClaimedAt: optTime(a.ClaimedAt),
	}
}

func toEvent(e *auth.Event) eventJSON {
	out := eventJSON{
		Seq: e.Seq, Kind: e.Kind, At: e.At.UTC(), Until: optTime(e.Until), UserID: e.User, AgentID: e.Agent,
		SessionID: e.Session, ParentID: e.Parent, Count: e.Count, Factor: e.Factor,
		Methods: slices.Clone(e.Methods), Action: e.Action, Reason: e.Reason, Client: e.Client,
		Source: e.Source,
	}
	if !e.Actor.IsZero() {
		out.Actor = &actorJSON{UserID: e.Actor.User, AgentID: e.Actor.Agent, SessionID: e.Actor.Session}
	}
	return out
}

// Cursors are opaque to clients: base64url of "<route>:<value>". The route
// prefix rejects a cursor from another route.
const (
	cursorUsers      = "users"
	cursorAgents     = "agents"
	cursorEventsAsc  = "events.asc"
	cursorEventsDesc = "events.desc"
)

func encodeCursor(route, value string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(route + ":" + value))
}

// decodeCursor returns the route and value of a cursor.
func decodeCursor(c string) (route, value string, err error) {
	raw, decErr := base64.RawURLEncoding.DecodeString(c)
	route, value, ok := strings.Cut(string(raw), ":")
	if decErr != nil || !ok || value == "" {
		return "", "", badCursor()
	}
	return route, value, nil
}

// cursorFor decodes a cursor that must come from route, or returns "" when
// c is empty.
func cursorFor(c, route string) (string, error) {
	if c == "" {
		return "", nil
	}
	got, value, err := decodeCursor(c)
	if err != nil || got != route {
		return "", badCursor()
	}
	return value, nil
}

func seqCursor(value string) (int64, error) {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return 0, badCursor()
	}
	return n, nil
}

func badCursor() *Error {
	return &Error{
		Status: 400, Code: CodeInvalidCursor,
		Message: "The cursor is malformed or from another route. Pass next_cursor from the previous page of the same route unchanged.",
	}
}

type meJSON struct {
	UserID             auth.UserID    `json:"user_id,omitempty"`
	Profile            *profileJSON   `json:"profile,omitempty"`
	Kind               string         `json:"kind"`
	AgentID            auth.AgentID   `json:"agent_id,omitempty"`
	SessionID          auth.SessionID `json:"session_id"`
	Depth              int            `json:"depth"`
	Scopes             []string       `json:"scopes"`
	Methods            []auth.Method  `json:"methods"`
	MultiFactor        bool           `json:"multi_factor"`
	AuthenticatedAt    time.Time      `json:"authenticated_at"`
	ExpiresAt          time.Time      `json:"expires_at"`
	ChangesUntil       *time.Time     `json:"changes_until,omitempty"`
	SignupChangesUntil *time.Time     `json:"signup_changes_until,omitempty"`
}

// toMe describes p. ChangesUntil is when p stops passing the freshness
// check for changes, and SignupChangesUntil is the same for the signup
// settings, which also need more than one factor. Each is absent when the
// check already fails, so an agent never has either.
func toMe(p auth.Principal, now time.Time, freshness time.Duration) meJSON {
	kind := sessionKinds[p.Kind]
	if kind == "" {
		kind = "human"
	}
	methods := slices.Clone(p.Methods)
	if methods == nil {
		methods = []auth.Method{}
	}
	out := meJSON{
		UserID: p.User, Kind: kind, AgentID: p.Agent, SessionID: p.Session, Depth: p.Depth,
		Scopes: strs(p.Scopes), Methods: methods, MultiFactor: p.MultiFactor(),
		AuthenticatedAt: p.AuthenticatedAt.UTC(), ExpiresAt: p.ExpiresAt.UTC(),
	}
	if p.Assurance() >= auth.AssuranceSingle && !p.RecoveryOnly() && !p.BridgedOnly() && p.Fresh(now, freshness) {
		out.ChangesUntil = optTime(p.AuthenticatedAt.Add(freshness))
	}
	if signup := min(freshness, auth.SignupOverrideFreshFor); p.Fresh(now, signup) && p.MultiFactor() {
		out.SignupChangesUntil = optTime(p.AuthenticatedAt.Add(signup))
	}
	return out
}

type statsJSON struct {
	Users         int             `json:"users"`
	LiveSessions  int             `json:"live_sessions"`
	Agents        agentCountsJSON `json:"agents"`
	EventsLast24h int             `json:"events_last_24h"`
}

type agentCountsJSON struct {
	Active    int `json:"active"`
	Unclaimed int `json:"unclaimed"`
	Disabled  int `json:"disabled"`
}

// connectionJSON is an OAuth grant for a resource, such as an MCP client
// connected to an MCP server.
type connectionJSON struct {
	ID         auth.SessionID `json:"id"`
	ClientID   string         `json:"client_id"`
	Resource   string         `json:"resource"`
	Scopes     []string       `json:"scopes"`
	CreatedAt  time.Time      `json:"created_at"`
	LastUsedAt time.Time      `json:"last_used_at"`
	ExpiresAt  time.Time      `json:"expires_at"`
}

type connectionListJSON struct {
	Connections []connectionJSON `json:"connections"`
}

func toConnections(conns []auth.Connection) []connectionJSON {
	out := make([]connectionJSON, 0, len(conns))
	for i := range conns {
		c := &conns[i]
		out = append(out, connectionJSON{
			ID: c.ID, ClientID: c.Client, Resource: c.Resource, Scopes: strs(c.Scopes),
			CreatedAt: c.CreatedAt.UTC(), LastUsedAt: c.LastUsedAt.UTC(), ExpiresAt: c.ExpiresAt.UTC(),
		})
	}
	return out
}
