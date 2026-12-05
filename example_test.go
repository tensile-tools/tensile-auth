package auth_test

import (
	"context"
	"fmt"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

// A human signs in, registers an agent, and hands it a narrower session.
// Revoking the human's session revokes the agent's too.
func Example() {
	ctx := context.Background()
	svc, err := auth.New(memstore.New())
	if err != nil {
		panic(err)
	}

	// After your app has authenticated the human (passkey, SSO, ...):
	_, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo:read", "repo:write"}})
	if err != nil {
		panic(err)
	}

	agent, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "Claude Code", Scopes: []string{"repo:read", "repo:write"}})
	if err != nil {
		panic(err)
	}
	agentTok, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"repo:read"}})
	if err != nil {
		panic(err)
	}

	p, err := svc.Authenticate(ctx, agentTok.Reveal())
	if err != nil {
		panic(err)
	}
	fmt.Println(p.User, p.IsAgent(), p.Has("repo:read"), p.Has("repo:write"))
	fmt.Println(agentTok) // tokens redact themselves when printed

	if err = svc.Revoke(ctx, human.Session); err != nil {
		panic(err)
	}
	_, err = svc.Authenticate(ctx, agentTok.Reveal())
	fmt.Println(err)
	// Output:
	// alice true true false
	// tsa_REDACTED
	// auth: unauthenticated
}
