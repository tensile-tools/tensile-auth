package storetest

import (
	"testing"

	auth "tensile.tools/auth"
)

// appTokens inserts a personal access token, and an OAuth refresh token
// with an access token under it, for user u.
func appTokens(t *testing.T, s auth.Store, u auth.UserID) (pat, refresh, access auth.SessionRecord) {
	t.Helper()
	pat = newRecord(u, nil)
	pat.Kind, pat.Name = auth.SessionPAT, "CI deploys"
	mustInsert(t, s, &pat)
	refresh = newRecord(u, nil)
	refresh.Kind, refresh.Client = auth.SessionRefresh, "client-1"
	mustInsert(t, s, &refresh)
	access = newRecord(u, &refresh)
	access.Kind, access.Client, access.Depth = auth.SessionOAuth, "client-1", 0
	mustInsert(t, s, &access)
	return pat, refresh, access
}

func testAppTokenKinds(t *testing.T, s auth.Store) {
	pat, refresh, access := appTokens(t, s, "u1")
	all := []auth.SessionRecord{pat, refresh, access}
	for i := range all {
		want := &all[i]
		got, _ := mustFind(t, s, want.CurrentHash)
		if got.Kind != want.Kind || got.Name != want.Name || got.Client != want.Client ||
			got.Parent != want.Parent || got.Depth != want.Depth {
			t.Errorf("round trip mismatch:\\n got  %+v\\n want %+v", got, want)
		}
	}
	n, err := s.RevokeTree(t.Context(), refresh.ID, event(auth.EventSessionRevoked, base))
	if err != nil || n != 2 {
		t.Fatalf("RevokeTree(refresh) = %d, %v; want 2 sessions", n, err)
	}
	if got, _ := mustFind(t, s, access.CurrentHash); got.RevokedAt.IsZero() {
		t.Error("revoking a refresh token left its access token live")
	}
	if got, _ := mustFind(t, s, pat.CurrentHash); !got.RevokedAt.IsZero() {
		t.Error("revoking a refresh token revoked an unrelated token")
	}
	list, err := s.ListSessions(t.Context(), "u1")
	if err != nil || len(list) != 3 {
		t.Fatalf("ListSessions = %d sessions, %v; want 3", len(list), err)
	}
}

func testRevokeUserEndsAppTokens(t *testing.T, s auth.Store) {
	pat, refresh, access := appTokens(t, s, "u1")
	other, _, _ := appTokens(t, s, "u2")
	n, err := s.RevokeUser(t.Context(), "u1", event(auth.EventUserRevoked, base))
	if err != nil || n != 3 {
		t.Fatalf("RevokeUser = %d, %v; want 3 sessions", n, err)
	}
	for _, r := range []*auth.SessionRecord{&pat, &refresh, &access} {
		if got, _ := mustFind(t, s, r.CurrentHash); got.RevokedAt.IsZero() {
			t.Errorf("session of kind %d is live after RevokeUser", r.Kind)
		}
	}
	if got, _ := mustFind(t, s, other.CurrentHash); !got.RevokedAt.IsZero() {
		t.Error("RevokeUser revoked another user's token")
	}
}
