package main

// mcp.go: the tasks as an MCP server at /mcp, protected by mcpauth. The
// app's own OAuth provider issues its tokens, and the app's sign-in is the
// provider's sign-in, so a person who is signed in approves an MCP client
// on the consent page.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/mcpauth"
)

// listInput is the input of the tasks_list tool.
type listInput struct {
	HouseholdID int64 `json:"household_id" jsonschema:"the household to list tasks for"`
}

// completeInput is the input of the task_complete tool.
type completeInput struct {
	TaskID int64 `json:"task_id" jsonschema:"the task to mark done"`
}

// markPaidInput is the input of the task_mark_paid tool.
type markPaidInput struct {
	TaskID     int64  `json:"task_id" jsonschema:"the task to mark paid"`
	ApprovalID string `json:"approval_id,omitempty" jsonschema:"the approval from the first call, once the person has the link"`
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

// tokenUser is the person behind the MCP call's token. The protector sets
// the token before any tool runs.
func tokenUser(ctx context.Context) auth.UserID {
	tok, _ := mcpauth.TokenFrom(ctx)
	return tok.User
}

// mcpServer exposes a person's tasks as MCP tools. Each tool checks that
// the person is a member of the task's household.
func (a *App) mcpServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "errands", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "tasks_list", Description: "List a household's tasks."}, a.toolListTasks)
	mcp.AddTool(server, &mcp.Tool{Name: "task_complete", Description: "Mark a task done."}, a.toolCompleteTask)
	mcp.AddTool(server, &mcp.Tool{
		Name: "task_mark_paid",
		Description: "Mark a done task paid. Agents only: the first call returns a link for the person to approve; " +
			"show it to them, then call again with the approval_id, which waits up to 60 seconds for their passkey tap.",
	}, a.toolMarkPaid)
	return server
}

func (a *App) toolListTasks(ctx context.Context, _ *mcp.CallToolRequest, in listInput) (*mcp.CallToolResult, any, error) {
	if err := a.mcpAgentIn(ctx, in.HouseholdID); err != nil {
		return nil, nil, err
	}
	type row struct {
		id            int64
		title, status string
	}
	tasks, err := queryList(ctx, a.db, func(rows *sql.Rows, t *row) error {
		return rows.Scan(&t.id, &t.title, &t.status)
	}, `SELECT t.id, t.title, t.status FROM tasks t
		JOIN memberships m ON m.household_id = t.household_id
		JOIN persons p ON p.id = m.person_id
		WHERE t.household_id = ? AND p.auth_id = ? ORDER BY t.id`, in.HouseholdID, string(tokenUser(ctx)))
	if err != nil {
		return nil, nil, err
	}
	if len(tasks) == 0 {
		return textResult("No tasks."), nil, nil
	}
	var b strings.Builder
	for _, t := range tasks {
		b.WriteString("- " + t.title + " [" + t.status + "] (#" + strconv.FormatInt(t.id, 10) + ")\n")
	}
	return textResult(b.String()), nil, nil
}

func (a *App) toolCompleteTask(ctx context.Context, _ *mcp.CallToolRequest, in completeInput) (*mcp.CallToolResult, any, error) {
	var household int64
	var title string
	err := a.db.QueryRowContext(ctx, `SELECT t.household_id, t.title FROM tasks t
		JOIN memberships m ON m.household_id = t.household_id
		JOIN persons p ON p.id = m.person_id
		WHERE t.id = ? AND p.auth_id = ?`, in.TaskID, string(tokenUser(ctx))).Scan(&household, &title)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errors.New("no task with this ID in your households")
	}
	if err != nil {
		return nil, nil, err
	}
	if aerr := a.mcpAgentIn(ctx, household); aerr != nil {
		return nil, nil, aerr
	}
	res, err := a.db.ExecContext(ctx, `UPDATE tasks SET status = 'done', completed_at = ? WHERE id = ? AND status = 'open'`,
		time.Now().UTC().Format(time.RFC3339), in.TaskID)
	if err != nil {
		return nil, nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, nil, errors.New("the task isn't open")
	}
	if person, perr := a.personByAuthID(ctx, tokenUser(ctx)); perr == nil {
		p, _ := auth.FromContext(ctx)
		a.recordActivity(ctx, activityEntry{
			household: household, person: &person.ID, agent: p.Agent, action: "task.completed", detail: title,
		})
	}
	a.hooks.Send(ctx, household, "task.completed", map[string]any{"task_id": in.TaskID})
	return textResult("Done."), nil, nil
}

// mountMCP protects /mcp with mcpauth and mounts it on the auth mux. The
// protector checks each token's audience and scopes itself, so the routes
// are Public; the mux accepts the tokens because newAuth configured it
// with authhttp.WithResource. mcpauth.AuditTo records every tool call in
// the audit log.
func (a *App) mountMCP(mux *authhttp.Mux, origin string) error {
	protector, err := mcpauth.New(mcpauth.Options{
		Resource:             origin + "/mcp",
		AuthorizationServers: []string{origin},
		Verifier:             agentOrOAuth{svc: a.svc, oauth: mcpauth.Local(a.svc), resource: origin + "/mcp"},
		ResourceName:         "Errands",
		Scopes:               []string{ScopeRead},
		ToolScopes:           map[string][]string{"tasks_list": nil, "task_complete": {ScopeWrite}, "task_mark_paid": {ScopePay}},
		OnToolCall:           mcpauth.AuditTo(a.svc),
		Logger:               a.log,
	})
	if err != nil {
		return err
	}
	routes := http.NewServeMux()
	protector.Register(routes, "/mcp", a.mcpServer(), &mcp.StreamableHTTPOptions{Stateless: true, Logger: a.log})
	inner := withBearer(routes)
	// The protected resource metadata (RFC 9728) tells clients where the
	// authorization server is.
	for _, pattern := range []string{"/mcp", "/.well-known/oauth-protected-resource/mcp"} {
		mux.Handle(pattern, authhttp.Public, inner)
	}
	return nil
}
