package auth

import (
	"context"
	"slices"
)

// SessionNode is a live session and the live sessions delegated from it.
type SessionNode struct {
	Session  SessionInfo
	Children []SessionNode
}

// SessionTree returns u's live sessions as a tree for a "where you're
// signed in" page: each root is a device's human session, a personal
// access token, or an OAuth grant, and its children are the agent
// sessions delegated from it, at any depth. Roots are newest first;
// children are oldest first. Revoking a root with [Service.RevokeOwn]
// revokes its whole branch.
func (s *Service) SessionTree(ctx context.Context, u UserID) ([]SessionNode, error) {
	live, err := s.ListSessions(ctx, u, SessionFilter{Live: true})
	if err != nil {
		return nil, err
	}
	byParent := map[SessionID][]int{}
	ids := map[SessionID]bool{}
	for i := range live {
		ids[live[i].ID] = true
	}
	var roots []int
	for i := range live {
		switch p := live[i].Parent; {
		case p == "" || !ids[p]:
			roots = append(roots, i)
		default:
			byParent[p] = append(byParent[p], i)
		}
	}
	var build func(i int) SessionNode
	build = func(i int) SessionNode {
		n := SessionNode{Session: live[i]}
		for _, c := range byParent[live[i].ID] {
			n.Children = append(n.Children, build(c))
		}
		return n
	}
	out := make([]SessionNode, 0, len(roots))
	for _, i := range roots {
		out = append(out, build(i))
	}
	slices.Reverse(out)
	return out, nil
}
