package server

import (
	"testing"

	auth "tensile.tools/auth"
)

// Every session kind has a name in /v1/ responses, matching the admin
// API's names, so a session tree never shows an empty kind.
func TestSessionKindsAreNamed(t *testing.T) {
	t.Parallel()
	for kind, want := range map[auth.SessionKind]string{
		auth.SessionHuman: "human", auth.SessionAgent: "agent", auth.SessionPAT: "pat",
		auth.SessionOAuth: "oauth", auth.SessionRefresh: "oauth_refresh",
	} {
		got := treeOf([]auth.SessionNode{{Session: auth.SessionInfo{Kind: kind}}})
		if got[0].Kind != want {
			t.Errorf("kind %d: %q, want %q", kind, got[0].Kind, want)
		}
	}
}
