package main

// mcppay.go: the approval flow as an MCP tool. An agent connects to /mcp
// with its own agent token, and task_mark_paid asks its person the same
// way the API route does: the first call returns the link, and the second
// waits for the passkey tap.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	auth "tensile.tools/auth"
	"tensile.tools/auth/mcpauth"
)

// agentOrOAuth accepts the OAuth tokens that mcpauth.Local accepts, for an
// MCP client that a person connected, and the app's own claimed agent
// tokens, for an agent. An agent token works on the whole app API, and
// the MCP server is part of the same app, so accepting it here grants
// nothing new; every tool still checks the agent's household.
type agentOrOAuth struct {
	svc      *auth.Service
	oauth    mcpauth.Verifier
	resource string
}

func (v agentOrOAuth) Verify(ctx context.Context, raw string) (mcpauth.Token, error) {
	p, err := v.svc.Authenticate(ctx, raw)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return mcpauth.Token{}, mcpauth.ErrInvalidToken
	case err != nil:
		return mcpauth.Token{}, fmt.Errorf("%w: %w", mcpauth.ErrUnavailable, err)
	case p.Kind != auth.SessionAgent:
		return v.oauth.Verify(ctx, raw)
	case p.Unclaimed():
		return mcpauth.Token{}, mcpauth.ErrInvalidToken
	}
	return mcpauth.Token{
		User: p.User, Session: p.Session, Grant: p.Session, Client: "agent " + string(p.Agent),
		Resource: v.resource, Scopes: p.Scopes, ExpiresAt: p.ExpiresAt,
	}, nil
}

// bearerKey holds the request's bearer token in its context, for
// task_mark_paid to authenticate the agent again after its wait.
type bearerKey struct{}

// withBearer keeps the request's bearer token in its context. The token
// stays in memory for the request and is never logged.
func withBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			r = r.WithContext(context.WithValue(r.Context(), bearerKey{}, raw))
		}
		next.ServeHTTP(w, r)
	})
}

// mcpAgentIn refuses an agent outside household. A person passes: the
// tools' queries check their membership.
func (a *App) mcpAgentIn(ctx context.Context, household int64) error {
	p, ok := auth.FromContext(ctx)
	if !ok || !p.IsAgent() {
		return nil
	}
	hh, err := a.agentHousehold(ctx, p.Agent)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return errors.New("this agent isn't registered for any household")
	case err != nil:
		return err
	case hh != household:
		return errors.New("this agent works in a different household")
	}
	return nil
}

func (a *App) toolMarkPaid(ctx context.Context, _ *mcp.CallToolRequest, in markPaidInput) (*mcp.CallToolResult, any, error) {
	p, ok := auth.FromContext(ctx)
	if !ok || !p.IsAgent() {
		return nil, nil, errors.New("only an agent asks to mark a task paid here; a person marks it paid in the app")
	}
	t, err := a.loadTaskCtx(ctx, in.TaskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errors.New("no task with this ID")
	}
	if err != nil {
		return nil, nil, err
	}
	if aerr := a.mcpAgentIn(ctx, t.HouseholdID); aerr != nil {
		return nil, nil, aerr
	}
	if _, msg := payable(&t); msg != "" {
		return nil, nil, errors.New(msg)
	}
	act := a.paidAction(ctx, strconv.FormatInt(t.ID, 10))
	need := riskyNeed("task.paid", ScopePay)
	if in.ApprovalID == "" {
		ap, rerr := a.svc.RequestApproval(ctx, p, act, need)
		if rerr != nil {
			return nil, nil, rerr
		}
		return textResult(fmt.Sprintf("This needs your person's approval: %s\n\nShow them this link: %s\n\n"+
			"Then call task_mark_paid again with task_id %d and approval_id %q. That call waits up to 60 seconds for "+
			"their passkey tap. The approval expires in %s.",
			ap.Action.Summary, ap.URL, t.ID, ap.ID, time.Until(ap.ExpiresAt).Round(time.Minute))), nil, nil
	}
	raw, ok := ctx.Value(bearerKey{}).(string)
	if !ok {
		return nil, nil, errors.New("the request carries no bearer token")
	}
	live, err := a.svc.RedeemApprovalWait(ctx, raw, in.ApprovalID, act, need, auth.MaxApprovalWait)
	switch {
	case errors.Is(err, auth.ErrApprovalPending):
		return textResult("Your person hasn't decided yet. Call task_mark_paid again with the same approval_id to keep waiting."), nil, nil
	case errors.Is(err, auth.ErrApprovalDenied):
		return textResult("Your person declined. The task isn't paid. Don't ask again unless they tell you to."), nil, nil
	case err != nil:
		return nil, nil, err
	}
	// The approval is spent: run the payment as the agent's person, the
	// same as the API route does.
	person, err := a.personByAuthID(ctx, live.User)
	if err != nil {
		return nil, nil, err
	}
	if serr := a.settle(ctx, &t, person.ID); serr != nil {
		return nil, nil, serr
	}
	a.recordActivity(ctx, activityEntry{
		household: t.HouseholdID, person: &person.ID, agent: live.Agent, approvedBy: &person.ID,
		action: "task.paid", detail: fmt.Sprintf("%s (%d cents)", t.Title, *t.AmountCents),
	})
	a.hooks.Send(ctx, t.HouseholdID, "task.paid", map[string]any{
		"task_id": t.ID, "title": t.Title, "amount_cents": *t.AmountCents, "paid_by": person.ID,
	})
	return textResult(fmt.Sprintf("Approved. The task %q is paid.", t.Title)), nil, nil
}
