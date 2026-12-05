package authadmin

import (
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestSessionKindsAreNamed(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for kind, want := range map[auth.SessionKind]string{
		auth.SessionHuman: "human", auth.SessionAgent: "agent", auth.SessionPAT: "pat",
		auth.SessionOAuth: "oauth", auth.SessionRefresh: "oauth_refresh",
	} {
		got := toSession(&auth.SessionInfo{Kind: kind, Name: "ci", Client: "app"}, "alice", now)
		if got.Kind != want || got.Name != "ci" || got.ClientID != "app" {
			t.Errorf("kind %d: %+v, want kind %q with name and client", kind, got, want)
		}
	}
}
