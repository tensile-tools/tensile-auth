package auth_test

import (
	"encoding/json"
	"errors"
	"testing"

	auth "tensile.tools/auth"
)

const mcpURI = "https://mcp.example.com/mcp"

// TestConnectionsAreGrantsRevokedOneByOne checks that each grant for a
// resource is listed on its own, that revoking one ends it and every
// token under it at once, and that the user's other grants from the same
// client stay (invariant 165).
func TestConnectionsAreGrantsRevokedOneByOne(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "notes:read")
	grant := func() auth.Grant {
		g, err := f.svc.Grant(ctx, human, auth.GrantSpec{
			Client: "https://claude.ai/oauth/claude-code-client-metadata",
			Scopes: []string{"notes:read"}, Resource: mcpURI, Refresh: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	first, second := grant(), grant()
	f.grant(t, human, true, "notes:read") // a grant without a resource isn't a connection
	conns, err := f.svc.Connections(ctx, "alice")
	if err != nil || len(conns) != 2 {
		t.Fatalf("Connections = %+v, %v; want 2", conns, err)
	}
	ids := map[auth.SessionID]bool{conns[0].ID: true, conns[1].ID: true}
	if !ids[first.Principal.Parent] || !ids[second.Principal.Parent] || conns[0].Resource != mcpURI || conns[0].Client == "" {
		t.Fatalf("connections = %+v, want the two grants' roots", conns)
	}
	if err = f.svc.RevokeConnection(ctx, human, first.Principal.Parent); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, first.Access, auth.ReasonRevoked)
	f.mustAuth(t, second.Access)
	if conns, err = f.svc.Connections(ctx, "alice"); err != nil || len(conns) != 1 || conns[0].ID != second.Principal.Parent {
		t.Fatalf("after revoking one: %+v, %v", conns, err)
	}
}

// TestOnlyTheOwnerRevokesAConnection checks that a connection can be
// revoked only by a human session of its own user (invariant 165).
func TestOnlyTheOwnerRevokesAConnection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, alice := f.human(t, "alice", "notes:read")
	_, bob := f.human(t, "bob", "notes:read")
	g, err := f.svc.Grant(ctx, alice, auth.GrantSpec{Client: "c", Scopes: []string{"notes:read"}, Resource: mcpURI, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	id := g.Principal.Parent
	if err := f.svc.RevokeConnection(ctx, bob, id); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("another user: err = %v, want ErrNotFound", err)
	}
	if err := f.svc.RevokeConnection(ctx, g.Principal, id); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("the grant's own token: err = %v, want ErrInvalidInput", err)
	}
	if err := f.svc.RevokeConnection(ctx, alice, g.Principal.Session); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("an access token's ID instead of the grant's: err = %v, want ErrNotFound", err)
	}
	f.mustAuth(t, g.Access)
}

// TestToolCallsAreRecorded checks that a tool call becomes a tool_called
// event with its grant, tool, decision, and argument hash (invariant 165).
func TestToolCallsAreRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	for _, allowed := range []bool{true, false} {
		if err := f.svc.RecordToolCall(ctx, auth.ToolCall{
			User: "alice", Session: "s-access", Grant: "s-grant", Client: "claude", Resource: mcpURI,
			Tool: "notes_add", Allowed: allowed, ArgsSHA256: "ab12",
		}); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := f.svc.Events(ctx, auth.EventFilter{User: "alice", Kinds: []auth.EventKind{auth.EventToolCalled}})
	if err != nil || len(evs) != 2 {
		t.Fatalf("events = %+v, %v", evs, err)
	}
	var d struct {
		Resource string `json:"resource"`
		Decision string `json:"decision"`
		Args     string `json:"args_sha256"`
	}
	if err := json.Unmarshal([]byte(evs[1].Detail), &d); err != nil {
		t.Fatal(err)
	}
	if evs[0].Reason != "" || evs[1].Reason != auth.ReasonScopeMissing || evs[1].Parent != "s-grant" ||
		evs[1].Session != "s-access" || evs[1].Action != "notes_add" || evs[1].Factor != "claude" ||
		d.Decision != "denied" || d.Resource != mcpURI || d.Args != "ab12" {
		t.Fatalf("events = %+v, detail %+v", evs, d)
	}
	if err := f.svc.RecordToolCall(ctx, auth.ToolCall{Tool: "x"}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a call without a user: err = %v", err)
	}
}
