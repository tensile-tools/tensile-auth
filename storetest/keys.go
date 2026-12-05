package storetest

import (
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// Key thumbprints in the RFC 7638 form the service stores: 43 base64url
// characters.
const (
	thumbprintA = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	thumbprintB = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
)

// testKeyBinding checks that an agent session's key binding survives the
// store: on lookup, in ListSessions, and across a token swap.
func testKeyBinding(t *testing.T, s auth.Store) {
	ctx := t.Context()
	parent := newRecord("u1", nil)
	mustInsert(t, s, &parent)
	bound := newRecord("u1", &parent)
	bound.KeyThumbprint = thumbprintA
	mustInsert(t, s, &bound)
	unbound := newRecord("u1", &parent)
	mustInsert(t, s, &unbound)
	if got, _ := mustFind(t, s, bound.CurrentHash); got.KeyThumbprint != thumbprintA {
		t.Fatalf("bound session's KeyThumbprint = %q, want %q", got.KeyThumbprint, thumbprintA)
	}
	if got, _ := mustFind(t, s, unbound.CurrentHash); got.KeyThumbprint != "" {
		t.Fatalf("unbound session's KeyThumbprint = %q, want empty", got.KeyThumbprint)
	}
	list, err := s.ListSessions(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		if want := map[auth.SessionID]string{bound.ID: thumbprintA}[list[i].ID]; list[i].KeyThumbprint != want {
			t.Errorf("ListSessions: %s has KeyThumbprint %q, want %q", list[i].ID, list[i].KeyThumbprint, want)
		}
	}
	next := newHash()
	swap := auth.Swap{Old: bound.CurrentHash, Next: next, GraceUntil: base.Add(time.Second)}
	if err := s.SwapToken(ctx, bound.ID, swap, event(auth.EventSessionRotated, base)); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, next); got.KeyThumbprint != thumbprintA {
		t.Fatalf("after a swap, KeyThumbprint = %q, want %q", got.KeyThumbprint, thumbprintA)
	}
}

// testSignupKeyBinding checks that signup and claimed sessions keep their
// key bindings.
func testSignupKeyBinding(t *testing.T, s SignupStore) {
	ctx := t.Context()
	su := newSignup()
	su.rec.KeyThumbprint = thumbprintA
	if err := s.InsertSignup(ctx, su.agent, su.claim, su.rec, 10, registered(&su)); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, su.rec.CurrentHash); got.KeyThumbprint != thumbprintA {
		t.Fatalf("signup session's KeyThumbprint = %q, want %q", got.KeyThumbprint, thumbprintA)
	}
	h := humanSession(t, s)
	at := base.Add(time.Hour)
	rec := claimRecord("u1", &h)
	rec.KeyThumbprint = thumbprintB
	if _, _, err := s.ClaimAgent(ctx, su.claim.CodeHash, claimAt("u1", at), rec, claimed(at)); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustFind(t, s, su.claim.PickupHash); got.KeyThumbprint != thumbprintB {
		t.Fatalf("claimed session's KeyThumbprint = %q, want %q", got.KeyThumbprint, thumbprintB)
	}
}
