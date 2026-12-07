package authroutes

import (
	"testing"

	auth "tensile.tools/auth"
)

// An OAuth grant's refresh session is the root of an app's connection,
// so the account page shows it as that app, not as a browser.
func TestSessionKindsAreNamedForThePerson(t *testing.T) {
	t.Parallel()
	for kind, want := range map[auth.SessionKind]string{
		auth.SessionHuman: "device", auth.SessionAgent: "agent", auth.SessionPAT: "token",
		auth.SessionOAuth: "app", auth.SessionRefresh: "app",
	} {
		got := sessionNodes(t.Context(), &agentNames{}, []auth.SessionNode{{Session: auth.SessionInfo{Kind: kind, Client: "claude-code"}}})
		if got[0].Kind != want || got[0].Client != "claude-code" {
			t.Errorf("kind %d: %q with client %q, want %q", kind, got[0].Kind, got[0].Client, want)
		}
	}
}
