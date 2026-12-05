package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Connection is an OAuth grant for a resource, such as one MCP client
// connected to one MCP server for one user. Each grant is its own
// connection, even when many share a client ID, as every install of a
// client with a metadata document does.
type Connection struct {
	// ID is the grant's root session: its refresh token's session, or
	// the access token's for a client without refresh tokens. Revoke the
	// connection with [Service.RevokeConnection].
	ID SessionID
	// Client is the OAuth client ID.
	Client string
	// Resource is what the tokens are for.
	Resource string
	// Scopes the grant holds.
	Scopes []string
	// CreatedAt is when the human approved it.
	CreatedAt time.Time
	// LastUsedAt is the latest use of any token in the grant.
	LastUsedAt time.Time
	// ExpiresAt is when the grant ends at the latest.
	ExpiresAt time.Time
}

// Connections returns the live connections of u, oldest first: the OAuth
// grants that carry a resource.
func (s *Service) Connections(ctx context.Context, u UserID) ([]Connection, error) {
	if err := validateID("user", string(u)); err != nil {
		return nil, err
	}
	recs, err := s.store.ListSessions(ctx, u)
	if err != nil {
		return nil, storeErr("list sessions", err)
	}
	now := s.now()
	var out []Connection
	for i := range recs {
		r := &recs[i]
		if !isGrantRoot(r) || r.Resource == "" || !live(r, now) {
			continue
		}
		c := Connection{
			ID: r.ID, Client: r.Client, Resource: r.Resource, Scopes: slices.Clone(r.Scopes),
			CreatedAt: r.CreatedAt, LastUsedAt: r.LastSeenAt, ExpiresAt: r.ExpiresAt,
		}
		for j := range recs {
			if recs[j].Parent == r.ID && recs[j].LastSeenAt.After(c.LastUsedAt) {
				c.LastUsedAt = recs[j].LastSeenAt
			}
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b Connection) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// isGrantRoot reports whether r is the root of an OAuth grant.
func isGrantRoot(r *SessionRecord) bool {
	return r.Kind == SessionRefresh || (r.Kind == SessionOAuth && r.Parent == "")
}

// live reports whether r hasn't been revoked, expired, or idled out.
func live(r *SessionRecord, now time.Time) bool {
	return r.RevokedAt.IsZero() && now.Before(r.ExpiresAt) &&
		(r.IdleTimeout <= 0 || now.Before(r.LastSeenAt.Add(r.IdleTimeout)))
}

// RevokeConnection revokes one connection of the human behind who, and
// every token issued under it, at once. The user's other connections stay,
// those of the same client included. who must be a human session; it
// needn't be fresh, because revoking only takes access away. An ID that
// isn't one of who's live connections returns [ErrNotFound].
func (s *Service) RevokeConnection(ctx context.Context, who Principal, id SessionID) error {
	if who.Kind != SessionHuman || who.Session == "" {
		return fmt.Errorf("%w: only a human session can revoke a connection", ErrInvalidInput)
	}
	conns, err := s.Connections(ctx, who.User)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(conns, func(c Connection) bool { return c.ID == id }) {
		return ErrNotFound
	}
	return s.Revoke(WithActor(ctx, who), id)
}

// EventToolCalled records one call of an MCP tool, allowed or refused.
// Session is the access token's session, Parent the grant, Factor the
// client, Action the tool, and Reason scope_missing for a refusal; Detail
// holds the resource, the decision, and the SHA-256 of the arguments as
// JSON.
const EventToolCalled EventKind = "tool_called"

// ToolCall describes one call of an MCP tool, for [Service.RecordToolCall].
type ToolCall struct {
	User     UserID
	Session  SessionID
	Grant    SessionID
	Client   string
	Resource string
	// Tool is the tool's name. It is cut to 128 bytes.
	Tool string
	// Allowed is false for a call refused for missing scopes.
	Allowed bool
	// ArgsSHA256 is the hex SHA-256 of the raw arguments; the arguments
	// themselves are never stored.
	ArgsSHA256 string
}

// RecordToolCall records a tool call as a tool_called event in the audit
// log, which the hash chain covers. mcpauth.AuditTo calls it.
func (s *Service) RecordToolCall(ctx context.Context, c ToolCall) error {
	if c.User == "" || c.Tool == "" {
		return fmt.Errorf("%w: a tool call needs a user and a tool", ErrInvalidInput)
	}
	decision, reason := "allowed", ReasonNone
	if !c.Allowed {
		decision, reason = "denied", ReasonScopeMissing
	}
	detail, err := json.Marshal(struct {
		Resource   string `json:"resource,omitempty"`
		Decision   string `json:"decision"`
		ArgsSHA256 string `json:"args_sha256,omitempty"`
	}{cleanFieldTo(c.Resource, maxResourceLen), decision, cleanField(c.ArgsSHA256)})
	if err != nil {
		return fmt.Errorf("auth: encoding a tool call: %w", err)
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventToolCalled, At: s.now(), User: c.User, Session: c.Session,
		Parent: c.Grant, Factor: cleanFieldTo(c.Client, maxClientIDLen), Action: cleanField(c.Tool), Reason: reason, Detail: string(detail),
	}
	if err := s.store.RecordEvent(ctx, ev); err != nil {
		return storeErr("record tool call", err)
	}
	s.emit(ctx, ev)
	return nil
}
