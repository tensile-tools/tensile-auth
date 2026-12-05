package auth_test

import (
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func TestSessionTreeGroupsAgentsUnderTheirDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, laptop, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Device: "Chrome on macOS", UserAgent: "Mozilla/5.0 (Macintosh) Chrome/140"})
	if err != nil {
		t.Fatal(err)
	}
	a := f.agent(t, laptop, "repo")
	_, agent := f.delegate(t, laptop, auth.DelegateSpec{Agent: a.ID})
	f.delegate(t, agent, auth.DelegateSpec{Agent: a.ID})
	f.clock.Advance(time.Minute)
	_, phone, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Device: "Safari on iPhone"})
	if err != nil {
		t.Fatal(err)
	}
	tree, err := f.svc.SessionTree(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) != 2 || tree[0].Session.ID != phone.Session || tree[1].Session.ID != laptop.Session {
		t.Fatalf("roots = %+v, want the phone, then the laptop", tree)
	}
	l := tree[1]
	if l.Session.Device != "Chrome on macOS" || len(l.Children) != 1 || len(l.Children[0].Children) != 1 {
		t.Fatalf("laptop branch = %+v, want one agent with one sub-agent", l)
	}
	if err = f.svc.RevokeOwn(ctx, phone, laptop.Session); err != nil {
		t.Fatal(err)
	}
	if tree, err = f.svc.SessionTree(ctx, "alice"); err != nil || len(tree) != 1 {
		t.Fatalf("after revoking the laptop: %d roots, %v; want 1", len(tree), err)
	}
}

func TestPrincipalsCarryWhenTheirTokenWasIssued(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tok, p := f.human(t, "alice")
	if !p.IssuedAt.Equal(t0) {
		t.Fatalf("IssuedAt = %v, want %v", p.IssuedAt, t0)
	}
	f.clock.Advance(time.Hour)
	next, err := f.svc.Rotate(t.Context(), tok.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	if got := f.mustAuth(t, next); !got.IssuedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("IssuedAt after rotation = %v", got.IssuedAt)
	}
}
