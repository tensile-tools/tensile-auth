package storetest

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// IdentityStore is a store that also persists external identities.
type IdentityStore interface {
	auth.Store
	auth.IdentityStore
}

// IdentityFactory returns a new, empty store.
type IdentityFactory func(t *testing.T) IdentityStore

// RunIdentities runs every conformance test for [auth.IdentityStore]
// against stores made by newStore. Tests that need passkey credentials
// run only when the store is also an [auth.FactorStore].
func RunIdentities(t *testing.T, newStore IdentityFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, IdentityStore)
	}{
		{"IdentityRoundTrip", testIdentityRoundTrip},
		{"IdentityIsUnique", testIdentityIsUnique},
		{"ConcurrentLinkHasOneWinner", testConcurrentLink},
		{"FirstIdentityIsFirst", testFirstIdentity},
		{"ConcurrentFirstIdentity", testConcurrentFirstIdentity},
		{"TouchIdentityOnlyMovesForward", testTouchIdentity},
		{"DeleteIdentity", testDeleteIdentity},
		{"IdentityEventsAreRecorded", testIdentityEvents},
		{"DeleteUserFactorsDeletesIdentities", testDeleteUserFactorsDeletesIdentities},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

const testIssuer = "https://issuer.example"

var identitySeq atomic.Int64

func newIdentity(user auth.UserID) auth.IdentityRecord {
	n := identitySeq.Add(1)
	return auth.IdentityRecord{
		Issuer: testIssuer, Subject: fmt.Sprint("subject-", n), User: user,
		CreatedAt:  base.Add(time.Duration(n) * time.Millisecond),
		LastUsedAt: base.Add(time.Duration(n) * time.Millisecond),
	}
}

func linked(r *auth.IdentityRecord) auth.Event {
	return auth.Event{Kind: auth.EventIdentityLinked, At: r.CreatedAt, User: r.User, Factor: "federated:" + r.Subject}
}

func mustLink(t *testing.T, s IdentityStore, r *auth.IdentityRecord) {
	t.Helper()
	if err := s.InsertIdentity(t.Context(), *r, false, linked(r)); err != nil {
		t.Fatalf("InsertIdentity: %v", err)
	}
}

func checkIdentity(t *testing.T, got, want *auth.IdentityRecord) {
	t.Helper()
	if got.Issuer != want.Issuer || got.Subject != want.Subject || got.User != want.User ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.LastUsedAt.Equal(want.LastUsedAt) {
		t.Fatalf("identity = %+v, want %+v", *got, *want)
	}
}

func testIdentityRoundTrip(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	first, second := newIdentity("u1"), newIdentity("u1")
	second.Issuer = "https://github.com"
	mustLink(t, s, &second)
	mustLink(t, s, &first)
	mustLink(t, s, new(newIdentity("u2")))
	got, err := s.IdentityByKey(ctx, first.Issuer, first.Subject)
	if err != nil {
		t.Fatal(err)
	}
	checkIdentity(t, &got, &first)
	// Issuer and subject together are the key: the same subject at another
	// issuer, or with a different case, is a different identity.
	for _, key := range [][2]string{{"https://other.example", first.Subject}, {first.Issuer, "SUBJECT-" + first.Subject[8:]}} {
		if _, kerr := s.IdentityByKey(ctx, key[0], key[1]); !errors.Is(kerr, auth.ErrNotFound) {
			t.Fatalf("IdentityByKey(%q, %q): err = %v, want ErrNotFound", key[0], key[1], kerr)
		}
	}
	list, err := s.ListIdentities(ctx, "u1")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListIdentities = %d identities (%v), want 2", len(list), err)
	}
	// Oldest first, whatever the insertion order.
	checkIdentity(t, &list[0], &first)
	checkIdentity(t, &list[1], &second)
	if list, err := s.ListIdentities(ctx, "nobody"); err != nil || len(list) != 0 {
		t.Fatalf("ListIdentities(nobody) = %v, %v", list, err)
	}
}

func testIdentityIsUnique(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("u1")
	mustLink(t, s, &r)
	for _, user := range []auth.UserID{"u1", "u2"} {
		dup := r
		dup.User = user
		if err := s.InsertIdentity(ctx, dup, false, linked(&dup)); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("linking the identity again to %s: err = %v, want ErrFactorExists", user, err)
		}
	}
	got, err := s.IdentityByKey(ctx, r.Issuer, r.Subject)
	if err != nil || got.User != "u1" {
		t.Fatalf("identity = %+v, %v; want it still linked to u1", got, err)
	}
}

func testConcurrentLink(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("")
	const n = 8
	var (
		wg   sync.WaitGroup
		wins atomic.Int64
	)
	for i := range n {
		wg.Go(func() {
			rec := r
			rec.User = auth.UserID(fmt.Sprint("u", i))
			switch err := s.InsertIdentity(ctx, rec, false, linked(&rec)); {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrFactorExists):
				t.Errorf("InsertIdentity: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent links succeeded, want 1", wins.Load())
	}
	if evs := allEvents(t, s); len(evs) != 1 {
		t.Fatalf("recorded %d events, want 1", len(evs))
	}
}

func testFirstIdentity(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("u1")
	if err := s.InsertIdentity(ctx, r, true, linked(&r)); err != nil {
		t.Fatalf("first identity: %v", err)
	}
	next := newIdentity("u1")
	if err := s.InsertIdentity(ctx, next, true, linked(&next)); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("a second first identity: err = %v, want ErrFactorExists", err)
	}
	if err := s.InsertIdentity(ctx, next, false, linked(&next)); err != nil {
		t.Fatalf("a second identity, not first: %v", err)
	}
	fs, ok := s.(auth.FactorStore)
	if !ok {
		return
	}
	// A passkey counts as a sign-in method too.
	if err := fs.InsertCredential(ctx, newCredential("u2"), true, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	withPasskey := newIdentity("u2")
	if err := s.InsertIdentity(ctx, withPasskey, true, linked(&withPasskey)); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("a first identity for a user with a passkey: err = %v, want ErrFactorExists", err)
	}
	// So do recovery codes and a TOTP factor, which an account keeps after
	// it removes its last passkey.
	if err := fs.ReplaceRecoveryCodes(ctx, "u3", [][32]byte{{3}}, event(auth.EventRecoveryCodesCreated, base)); err != nil {
		t.Fatal(err)
	}
	totp := newTOTP()
	totp.User = "u4"
	if err := fs.PutTOTP(ctx, totp); err != nil {
		t.Fatal(err)
	}
	users := []auth.UserID{"u3", "u4"}
	// An address counts too, so a federated sign-up can't attach to an
	// account found by its email address.
	if es, ok := s.(auth.EmailStore); ok {
		r := newEmail("u5")
		if err := es.ClaimEmail(ctx, claim(r, "")); err != nil {
			t.Fatal(err)
		}
		users = append(users, "u5")
	}
	for _, user := range users {
		r := newIdentity(user)
		if err := s.InsertIdentity(ctx, r, true, linked(&r)); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("a first identity for %s, which has another factor: err = %v, want ErrFactorExists", user, err)
		}
	}
}

func testConcurrentFirstIdentity(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	const n = 8
	var (
		wg   sync.WaitGroup
		wins atomic.Int64
	)
	for range n {
		wg.Go(func() {
			r := newIdentity("u1")
			switch err := s.InsertIdentity(ctx, r, true, linked(&r)); {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrFactorExists):
				t.Errorf("InsertIdentity: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent first identities succeeded, want 1", wins.Load())
	}
}

func testTouchIdentity(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("u1")
	mustLink(t, s, &r)
	later := r.LastUsedAt.Add(time.Hour)
	if err := s.TouchIdentity(ctx, r.Issuer, r.Subject, later); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchIdentity(ctx, r.Issuer, r.Subject, later.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := s.IdentityByKey(ctx, r.Issuer, r.Subject)
	if err != nil || !got.LastUsedAt.Equal(later) || !got.CreatedAt.Equal(r.CreatedAt) {
		t.Fatalf("after touches: %+v, %v; want LastUsedAt %v", got, err, later)
	}
	if err := s.TouchIdentity(ctx, r.Issuer, "unknown", later); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("TouchIdentity(unknown): err = %v, want ErrNotFound", err)
	}
	if evs := allEvents(t, s); len(evs) != 1 {
		t.Fatalf("touches recorded events: %+v", evs)
	}
}

func testDeleteIdentity(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("u1")
	mustLink(t, s, &r)
	unlinked := auth.Event{Kind: auth.EventIdentityUnlinked, At: base, User: "u2"}
	if err := s.DeleteIdentity(ctx, "u2", r.Issuer, r.Subject, unlinked); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("delete by another user: err = %v, want ErrNotFound", err)
	}
	unlinked.User = "u1"
	if err := s.DeleteIdentity(ctx, "u1", r.Issuer, r.Subject, unlinked); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IdentityByKey(ctx, r.Issuer, r.Subject); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("deleted identity still found: %v", err)
	}
	if err := s.DeleteIdentity(ctx, "u1", r.Issuer, r.Subject, unlinked); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("second delete: err = %v, want ErrNotFound", err)
	}
	// Once unlinked, the identity can be linked to another user.
	r.User = "u2"
	mustLink(t, s, &r)
}

func testIdentityEvents(t *testing.T, s IdentityStore) {
	ctx := t.Context()
	r := newIdentity("u1")
	ev := linked(&r)
	ev.Session = "ses_1"
	if err := s.InsertIdentity(ctx, r, false, ev); err != nil {
		t.Fatal(err)
	}
	// Failed operations record nothing.
	other := r
	other.User = "u2"
	failures := []error{
		s.InsertIdentity(ctx, other, false, linked(&other)),
		s.DeleteIdentity(ctx, "u2", r.Issuer, r.Subject, auth.Event{Kind: auth.EventIdentityUnlinked, At: base, User: "u2"}),
	}
	for i, err := range failures {
		if err == nil {
			t.Fatalf("failing operation %d succeeded", i)
		}
	}
	unlinked := auth.Event{Kind: auth.EventIdentityUnlinked, At: base.Add(time.Second), User: "u1", Session: "ses_1", Factor: ev.Factor}
	if err := s.DeleteIdentity(ctx, "u1", r.Issuer, r.Subject, unlinked); err != nil {
		t.Fatal(err)
	}
	evs := allEvents(t, s)
	if len(evs) != 2 || evs[0].Kind != auth.EventIdentityLinked || evs[1].Kind != auth.EventIdentityUnlinked {
		t.Fatalf("events = %+v, want identity_linked then identity_unlinked", evs)
	}
	for i := range evs {
		if e := &evs[i]; e.User != "u1" || e.Session != "ses_1" || e.Factor != ev.Factor {
			t.Fatalf("event lost its fields: %+v", *e)
		}
	}
}

func testDeleteUserFactorsDeletesIdentities(t *testing.T, s IdentityStore) {
	fs, ok := s.(auth.FactorStore)
	if !ok {
		t.Skip("the store isn't an auth.FactorStore")
	}
	ctx := t.Context()
	mine, theirs := newIdentity("u1"), newIdentity("u2")
	mustLink(t, s, &mine)
	mustLink(t, s, &theirs)
	if err := fs.DeleteUserFactors(ctx, "u1", event(auth.EventFactorsDeleted, base)); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListIdentities(ctx, "u1"); err != nil || len(list) != 0 {
		t.Fatalf("u1 still has %d identities (%v)", len(list), err)
	}
	if _, err := s.IdentityByKey(ctx, theirs.Issuer, theirs.Subject); err != nil {
		t.Fatalf("another user's identity was deleted: %v", err)
	}
}
