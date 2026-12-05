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

// EmailStore is a store that persists sessions, factors, identities,
// addresses, and passwords.
type EmailStore interface {
	auth.Store
	auth.FactorStore
	auth.IdentityStore
	auth.EmailStore
}

// EmailFactory returns a new, empty store.
type EmailFactory func(t *testing.T) EmailStore

// RunEmails runs every conformance test for [auth.EmailStore] against
// stores made by newStore.
func RunEmails(t *testing.T, newStore EmailFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, EmailStore)
	}{
		{"EmailRoundTrip", testEmailRoundTrip},
		{"EmailIsUnique", testEmailIsUnique},
		{"ConcurrentClaimHasOneWinner", testConcurrentEmailClaim},
		{"UnverifiedClaimNeverEvicts", testUnverifiedClaimNeverEvicts},
		{"VerifiedClaimEvictsUnverified", testVerifiedClaimEvicts},
		{"FirstEmailIsFirst", testFirstEmail},
		{"ConcurrentFirstEmail", testConcurrentFirstEmail},
		{"ReplaceKeepsThePassword", testReplaceKeepsThePassword},
		{"VerifyEmailIsMonotonic", testVerifyEmailIsMonotonic},
		{"SetPasswordIsCompareAndSet", testSetPasswordIsCompareAndSet},
		{"ConcurrentSetPasswordHasOneWinner", testConcurrentSetPassword},
		{"RehashIsCompareAndSet", testRehashIsCompareAndSet},
		{"DeletePasswordKeepsTheEmail", testDeletePasswordKeepsTheEmail},
		{"EmailEventsAreRecorded", testEmailEvents},
		{"FailedEmailOperationsRecordNoEvent", testFailedEmailOperations},
		{"DeleteUserFactorsDeletesEmails", testDeleteUserFactorsDeletesEmails},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

var emailSeq atomic.Int64

// newEmail returns an unverified address for user with a unique key.
func newEmail(user auth.UserID) auth.EmailRecord {
	n := emailSeq.Add(1)
	return auth.EmailRecord{
		Key: fmt.Sprintf("person%d@example.com", n), Address: fmt.Sprintf("Person%d@Example.com", n),
		User: user, CreatedAt: base.Add(time.Duration(n) * time.Millisecond),
	}
}

func verified(r auth.EmailRecord) auth.EmailRecord {
	r.VerifiedAt = r.CreatedAt.Add(time.Second)
	return r
}

func added(r *auth.EmailRecord) auth.Event {
	return auth.Event{Kind: auth.EventEmailAdded, At: r.CreatedAt, User: r.User, Factor: emailLabel(r.Key)}
}

func released(r *auth.EmailRecord) auth.Event {
	return auth.Event{Kind: auth.EventEmailReleased, At: r.CreatedAt, Factor: emailLabel(r.Key)}
}

// claim gives r to its user with hash as the password, or none.
func claim(r auth.EmailRecord, hash string) auth.EmailClaim {
	return auth.EmailClaim{Record: r, Hash: hash, At: r.CreatedAt, Events: []auth.Event{added(&r)}, Released: released(&r)}
}

func mustClaim(t *testing.T, s EmailStore, c auth.EmailClaim) {
	t.Helper()
	if err := s.ClaimEmail(t.Context(), c); err != nil {
		t.Fatalf("ClaimEmail: %v", err)
	}
}

func checkEmail(t *testing.T, got, want *auth.EmailRecord) {
	t.Helper()
	if got.Key != want.Key || got.Address != want.Address || got.User != want.User ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.VerifiedAt.Equal(want.VerifiedAt) {
		t.Fatalf("address = %+v, want %+v", *got, *want)
	}
}

func checkNoEmail(t *testing.T, s EmailStore, u auth.UserID) {
	t.Helper()
	if _, err := s.EmailByUser(t.Context(), u); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("EmailByUser(%s): err = %v, want ErrNotFound", u, err)
	}
	if _, err := s.Password(t.Context(), u); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Password(%s): err = %v, want ErrNotFound", u, err)
	}
}

func pwEvent(kind auth.EventKind, u auth.UserID) auth.Event {
	return auth.Event{Kind: kind, At: base, User: u, Factor: "password"}
}

func testEmailRoundTrip(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := newEmail("u1")
	mustClaim(t, s, claim(r, "$argon2id$hash-1"))
	got, err := s.EmailByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	checkEmail(t, &got, &r)
	got, pw, err := s.PasswordByEmail(ctx, r.Key)
	if err != nil {
		t.Fatal(err)
	}
	checkEmail(t, &got, &r)
	if pw.User != "u1" || pw.Hash != "$argon2id$hash-1" || pw.Version != 1 || !pw.ChangedAt.Equal(r.CreatedAt) {
		t.Fatalf("password = %+v", pw)
	}
	if p2, err := s.Password(ctx, "u1"); err != nil || p2.User != pw.User || p2.Hash != pw.Hash || p2.Version != pw.Version || !p2.ChangedAt.Equal(pw.ChangedAt) {
		t.Fatalf("Password = %+v, %v; want %+v", p2, err, pw)
	}
	checkBareAddress(t, s)
}

// checkBareAddress checks the lookups for a user without a password, and
// for unknown keys and users.
func checkBareAddress(t *testing.T, s EmailStore) {
	ctx := t.Context()
	// A user without a password has a zero PasswordRecord.
	bare := newEmail("u2")
	mustClaim(t, s, claim(bare, ""))
	if _, pw, err := s.PasswordByEmail(ctx, bare.Key); err != nil || pw != (auth.PasswordRecord{}) {
		t.Fatalf("PasswordByEmail for a user without a password = %+v, %v", pw, err)
	}
	if _, err := s.Password(ctx, "u2"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Password for a user without one: err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.PasswordByEmail(ctx, "nobody@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("PasswordByEmail(unknown): err = %v, want ErrNotFound", err)
	}
	checkNoEmail(t, s, "nobody")
}

func testEmailIsUnique(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := verified(newEmail("u1"))
	mustClaim(t, s, claim(r, ""))
	for _, user := range []auth.UserID{"u2", "u3"} {
		dup := r
		dup.User = user
		if err := s.ClaimEmail(ctx, claim(dup, "")); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("claiming a verified address for %s: err = %v, want ErrFactorExists", user, err)
		}
	}
	// The same user can't take a second address without Replace.
	second := verified(newEmail("u1"))
	if err := s.ClaimEmail(ctx, claim(second, "")); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("a second address without Replace: err = %v, want ErrFactorExists", err)
	}
	got, err := s.EmailByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	checkEmail(t, &got, &r)
}

func testConcurrentEmailClaim(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := verified(newEmail(""))
	const n = 8
	var (
		wg   sync.WaitGroup
		wins atomic.Int64
	)
	for i := range n {
		wg.Go(func() {
			rec := r
			rec.User = auth.UserID(fmt.Sprint("u", i))
			switch err := s.ClaimEmail(ctx, claim(rec, "hash")); {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrFactorExists):
				t.Errorf("ClaimEmail: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent claims succeeded, want 1", wins.Load())
	}
	if evs := allEvents(t, s); len(evs) != 1 {
		t.Fatalf("recorded %d events, want 1", len(evs))
	}
}

func testUnverifiedClaimNeverEvicts(t *testing.T, s EmailStore) {
	ctx := t.Context()
	for _, holder := range []auth.EmailRecord{newEmail("u1"), verified(newEmail("u2"))} {
		mustClaim(t, s, claim(holder, "hash"))
		intruder := holder
		intruder.User, intruder.VerifiedAt = "intruder", time.Time{}
		if err := s.ClaimEmail(ctx, claim(intruder, "other")); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("an unverified claim of a held address (verified %v): err = %v, want ErrFactorExists", holder.Verified(), err)
		}
		got, pw, err := s.PasswordByEmail(ctx, holder.Key)
		if err != nil || got.User != holder.User || pw.Hash != "hash" {
			t.Fatalf("after the failed claim: %+v, %+v, %v", got, pw, err)
		}
	}
	checkNoEmail(t, s, "intruder")
}

func testVerifiedClaimEvicts(t *testing.T, s EmailStore) {
	ctx := t.Context()
	holder := newEmail("squatter")
	mustClaim(t, s, claim(holder, "squatter-hash"))
	owner := verified(holder)
	owner.User, owner.Address = "owner", "owner@example.com"
	mustClaim(t, s, claim(owner, "owner-hash"))
	checkNoEmail(t, s, "squatter")
	got, pw, err := s.PasswordByEmail(ctx, holder.Key)
	if err != nil || got.User != "owner" || !got.Verified() || pw.Hash != "owner-hash" || pw.Version != 1 {
		t.Fatalf("after eviction: %+v, %+v, %v", got, pw, err)
	}
	evs := allEvents(t, s)
	if len(evs) != 3 || evs[1].Kind != auth.EventEmailReleased || evs[1].User != "squatter" ||
		evs[1].Factor != emailLabel(holder.Key) || evs[2].Kind != auth.EventEmailAdded || evs[2].User != "owner" {
		t.Fatalf("events = %+v, want email_added, email_released for the squatter, email_added", evs)
	}
	// A verified holder is never evicted.
	again := owner
	again.User = "third"
	if err := s.ClaimEmail(ctx, claim(again, "")); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("a verified claim of a verified address: err = %v, want ErrFactorExists", err)
	}
}

func testFirstEmail(t *testing.T, s EmailStore) {
	ctx := t.Context()
	first := func(u auth.UserID) error {
		c := claim(newEmail(u), "hash")
		c.First = true
		return s.ClaimEmail(ctx, c)
	}
	if err := first("u1"); err != nil {
		t.Fatalf("a first address: %v", err)
	}
	// u1 has an address now.
	if err := first("u1"); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("a first address for a user with one: err = %v, want ErrFactorExists", err)
	}
	// A password without the address can't exist, so an address is the
	// only way to have one; every other sign-in method counts too.
	ident := newIdentity("u2")
	mustLinkIdentity(t, s, &ident)
	if err := s.InsertCredential(ctx, newCredential("u3"), true, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, "u4", [][32]byte{{4}}, event(auth.EventRecoveryCodesCreated, base)); err != nil {
		t.Fatal(err)
	}
	totp := newTOTP()
	totp.User = "u5"
	if err := s.PutTOTP(ctx, totp); err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.UserID{"u2", "u3", "u4", "u5"} {
		if err := first(u); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("a first address for %s, which has a sign-in method: err = %v, want ErrFactorExists", u, err)
		}
		checkNoEmail(t, s, u)
	}
	// An address doesn't count against a first passkey, so an account
	// that signs in by password can add one.
	if err := s.InsertCredential(ctx, newCredential("u1"), true, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatalf("a first passkey for a user with only an address and a password: %v", err)
	}
}

func mustLinkIdentity(t *testing.T, s EmailStore, r *auth.IdentityRecord) {
	t.Helper()
	if err := s.InsertIdentity(t.Context(), *r, false, linked(r)); err != nil {
		t.Fatalf("InsertIdentity: %v", err)
	}
}

// testConcurrentFirstEmail races a first address against a first passkey.
// A first passkey ignores an address, so both can succeed, but only in
// that order: a first address never succeeds after a passkey exists.
func testConcurrentFirstEmail(t *testing.T, s EmailStore) {
	ctx := t.Context()
	for round := range 8 {
		u := auth.UserID(fmt.Sprint("racer-", round))
		var (
			wg                sync.WaitGroup
			emailErr, credErr error
		)
		wg.Go(func() {
			c := claim(newEmail(u), "hash")
			c.First = true
			emailErr = s.ClaimEmail(ctx, c)
		})
		wg.Go(func() {
			ev := event(auth.EventPasskeyAdded, base)
			ev.User = u
			credErr = s.InsertCredential(ctx, newCredential(u), true, ev)
		})
		wg.Wait()
		if credErr != nil {
			t.Fatalf("round %d: a first passkey failed: %v", round, credErr)
		}
		if emailErr != nil {
			if !errors.Is(emailErr, auth.ErrFactorExists) {
				t.Fatalf("round %d: ClaimEmail: %v", round, emailErr)
			}
			continue
		}
		// Both succeeded: the address must have come first.
		evs, err := s.ListEvents(ctx, auth.EventFilter{User: u, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 || evs[0].Kind != auth.EventEmailAdded || evs[1].Kind != auth.EventPasskeyAdded {
			t.Fatalf("round %d: a first address succeeded after a passkey: %+v", round, evs)
		}
	}
}

func testReplaceKeepsThePassword(t *testing.T, s EmailStore) {
	ctx := t.Context()
	old := verified(newEmail("u1"))
	mustClaim(t, s, claim(old, "hash"))
	if err := s.SetPassword(ctx, auth.PasswordSet{User: "u1", Hash: "hash-2", Want: 1, At: base}, pwEvent(auth.EventPasswordChanged, "u1")); err != nil {
		t.Fatal(err)
	}
	next := verified(newEmail("u1"))
	c := claim(next, "")
	c.Replace = true
	mustClaim(t, s, c)
	got, err := s.EmailByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	checkEmail(t, &got, &next)
	if _, _, oerr := s.PasswordByEmail(ctx, old.Key); !errors.Is(oerr, auth.ErrNotFound) {
		t.Fatalf("the old address: err = %v, want ErrNotFound", oerr)
	}
	pw, err := s.Password(ctx, "u1")
	if err != nil || pw.Hash != "hash-2" || pw.Version != 2 {
		t.Fatalf("password after Replace = %+v, %v; want hash-2 at version 2", pw, err)
	}
	// The old address is free for anyone.
	mustClaim(t, s, claim(auth.EmailRecord{Key: old.Key, Address: old.Address, User: "u2", CreatedAt: base}, ""))
}

func testVerifyEmailIsMonotonic(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := newEmail("u1")
	mustClaim(t, s, claim(r, ""))
	ev := auth.Event{Kind: auth.EventEmailVerified, At: base, User: "u1", Factor: emailLabel(r.Key)}
	at := base.Add(time.Hour)
	if err := s.VerifyEmail(ctx, "u2", r.Key, at, ev); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("VerifyEmail by another user: err = %v, want ErrNotFound", err)
	}
	if err := s.VerifyEmail(ctx, "u1", "other@example.com", at, ev); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("VerifyEmail of a key the user doesn't hold: err = %v, want ErrNotFound", err)
	}
	if err := s.VerifyEmail(ctx, "u1", r.Key, at, ev); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyEmail(ctx, "u1", r.Key, at.Add(time.Hour), ev); err != nil {
		t.Fatalf("verifying again: %v", err)
	}
	// An unverified claim by the holder doesn't clear it.
	mustClaim(t, s, claim(r, ""))
	got, err := s.EmailByUser(ctx, "u1")
	if err != nil || !got.VerifiedAt.Equal(at) {
		t.Fatalf("VerifiedAt = %v, %v; want %v", got.VerifiedAt, err, at)
	}
	if n := len(allEvents(t, s)); n != 3 {
		t.Fatalf("recorded %d events, want 3: two claims and one verification", n)
	}
}

func testSetPasswordIsCompareAndSet(t *testing.T, s EmailStore) {
	ctx := t.Context()
	set := func(ps auth.PasswordSet) error {
		ps.At = base
		return s.SetPassword(ctx, ps, pwEvent(auth.EventPasswordChanged, ps.User))
	}
	// No address: nothing to set a password on.
	if err := set(auth.PasswordSet{User: "u1", Hash: "h"}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a password without an address: err = %v, want ErrNotFound", err)
	}
	r := newEmail("u1")
	mustClaim(t, s, claim(r, ""))
	if err := set(auth.PasswordSet{User: "u1", Hash: "h", Want: 1}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("Want 1 without a password: err = %v, want ErrConflict", err)
	}
	// Key must be held and verified.
	if err := set(auth.PasswordSet{User: "u1", Hash: "h", Key: r.Key}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Key of an unverified address: err = %v, want ErrNotFound", err)
	}
	if err := set(auth.PasswordSet{User: "u1", Hash: "h1"}); err != nil {
		t.Fatalf("a first password: %v", err)
	}
	if err := set(auth.PasswordSet{User: "u1", Hash: "h"}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("Want 0 with a password: err = %v, want ErrConflict", err)
	}
	if err := set(auth.PasswordSet{User: "u1", Hash: "h", Want: 2}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("a wrong Want: err = %v, want ErrConflict", err)
	}
	if err := s.VerifyEmail(ctx, "u1", r.Key, base, auth.Event{Kind: auth.EventEmailVerified, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	if err := set(auth.PasswordSet{User: "u1", Hash: "h", Want: 1, Key: "other@example.com"}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("Key the user doesn't hold: err = %v, want ErrNotFound", err)
	}
	if err := set(auth.PasswordSet{User: "u1", Hash: "h2", Want: 1, Key: r.Key}); err != nil {
		t.Fatalf("a change with the right Want and Key: %v", err)
	}
	pw, err := s.Password(ctx, "u1")
	if err != nil || pw.Hash != "h2" || pw.Version != 2 {
		t.Fatalf("password = %+v, %v; want h2 at version 2", pw, err)
	}
}

func testConcurrentSetPassword(t *testing.T, s EmailStore) {
	ctx := t.Context()
	mustClaim(t, s, claim(newEmail("u1"), "h0"))
	const n = 8
	var (
		wg   sync.WaitGroup
		wins atomic.Int64
	)
	for i := range n {
		wg.Go(func() {
			ps := auth.PasswordSet{User: "u1", Hash: fmt.Sprint("h", i+1), Want: 1, At: base}
			switch err := s.SetPassword(ctx, ps, pwEvent(auth.EventPasswordChanged, "u1")); {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrConflict):
				t.Errorf("SetPassword: %v", err)
			}
		})
	}
	wg.Wait()
	pw, err := s.Password(ctx, "u1")
	if wins.Load() != 1 || err != nil || pw.Version != 2 {
		t.Fatalf("%d concurrent changes succeeded and the version is %d (%v), want 1 and 2", wins.Load(), pw.Version, err)
	}
	if evs := allEvents(t, s); len(evs) != 2 {
		t.Fatalf("recorded %d events, want 2", len(evs))
	}
}

func testRehashIsCompareAndSet(t *testing.T, s EmailStore) {
	ctx := t.Context()
	if err := s.RehashPassword(ctx, "u1", "a", "b"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rehash without a password: err = %v, want ErrNotFound", err)
	}
	r := newEmail("u1")
	mustClaim(t, s, claim(r, "old"))
	if err := s.RehashPassword(ctx, "u1", "stale", "new"); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("rehash with a stale hash: err = %v, want ErrConflict", err)
	}
	if err := s.RehashPassword(ctx, "u1", "old", "new"); err != nil {
		t.Fatal(err)
	}
	pw, err := s.Password(ctx, "u1")
	if err != nil || pw.Hash != "new" || pw.Version != 1 || !pw.ChangedAt.Equal(r.CreatedAt) {
		t.Fatalf("after rehash: %+v, %v; want the new hash with version 1 and the old time", pw, err)
	}
	if evs := allEvents(t, s); len(evs) != 1 {
		t.Fatalf("a rehash was audited: %+v", evs)
	}
}

func testDeletePasswordKeepsTheEmail(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := newEmail("u1")
	mustClaim(t, s, claim(r, "hash"))
	if err := s.DeletePassword(ctx, "u1", pwEvent(auth.EventPasswordRemoved, "u1")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePassword(ctx, "u1", pwEvent(auth.EventPasswordRemoved, "u1")); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a second DeletePassword: err = %v, want ErrNotFound", err)
	}
	got, err := s.EmailByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	checkEmail(t, &got, &r)
	// A new password starts again from version 1.
	if err := s.SetPassword(ctx, auth.PasswordSet{User: "u1", Hash: "again", At: base}, pwEvent(auth.EventPasswordSet, "u1")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEmail(ctx, "u1", auth.Event{Kind: auth.EventEmailRemoved, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	checkNoEmail(t, s, "u1")
	if err := s.DeleteEmail(ctx, "u1", auth.Event{Kind: auth.EventEmailRemoved, At: base, User: "u1"}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a second DeleteEmail: err = %v, want ErrNotFound", err)
	}
}

func testEmailEvents(t *testing.T, s EmailStore) {
	ctx := t.Context()
	full := func(kind auth.EventKind, u auth.UserID, factor string, n int) auth.Event {
		return auth.Event{
			Kind: kind, At: base.Add(time.Duration(n) * time.Second), User: u, Session: "ses_1",
			Factor: factor, Client: "203.0.113.7", Actor: auth.Actor{User: "admin", Session: "ses_admin"},
		}
	}
	squat := newEmail("squatter")
	mustClaim(t, s, claim(squat, "x"))
	r := verified(squat)
	r.User = "u1"
	label := emailLabel(r.Key)
	want := []auth.Event{}
	c := auth.EmailClaim{
		Record: r, Hash: "h1", At: base,
		Events:   []auth.Event{full(auth.EventEmailAdded, "u1", label, 1), full(auth.EventEmailVerified, "u1", label, 1), full(auth.EventPasswordSet, "u1", "password", 1)},
		Released: full(auth.EventEmailReleased, "", label, 1),
	}
	mustClaim(t, s, c)
	rel := c.Released
	rel.User = "squatter"
	want = append(want, rel)
	want = append(want, c.Events...)
	steps := []struct {
		ev auth.Event
		do func(auth.Event) error
	}{
		{full(auth.EventPasswordChanged, "u1", "password", 2), func(ev auth.Event) error {
			return s.SetPassword(ctx, auth.PasswordSet{User: "u1", Hash: "h2", Want: 1, At: base}, ev)
		}},
		{full(auth.EventPasswordRemoved, "u1", "password", 3), func(ev auth.Event) error { return s.DeletePassword(ctx, "u1", ev) }},
		{full(auth.EventEmailRemoved, "u1", label, 4), func(ev auth.Event) error { return s.DeleteEmail(ctx, "u1", ev) }},
	}
	for i := range steps {
		st := &steps[i]
		if err := st.do(st.ev); err != nil {
			t.Fatalf("%s: %v", st.ev.Kind, err)
		}
		want = append(want, st.ev)
	}
	unv := newEmail("u2")
	mustClaim(t, s, auth.EmailClaim{Record: unv, Events: []auth.Event{full(auth.EventEmailAdded, "u2", emailLabel(unv.Key), 5)}})
	want = append(want, full(auth.EventEmailAdded, "u2", emailLabel(unv.Key), 5))
	vev := full(auth.EventEmailVerified, "u2", emailLabel(unv.Key), 6)
	if err := s.VerifyEmail(ctx, "u2", unv.Key, base, vev); err != nil {
		t.Fatal(err)
	}
	want = append(want, vev)
	evs := allEvents(t, s)[1:] // after the squatter's claim
	if len(evs) != len(want) {
		t.Fatalf("recorded %d events, want %d: %+v", len(evs), len(want), evs)
	}
	for i := range want {
		if !sameEvent(&evs[i], &want[i]) {
			t.Fatalf("event %d = %+v, want %+v", i, evs[i], want[i])
		}
	}
}

func testFailedEmailOperations(t *testing.T, s EmailStore) {
	ctx := t.Context()
	r := verified(newEmail("u1"))
	mustClaim(t, s, claim(r, "h"))
	before := len(allEvents(t, s))
	ev := pwEvent(auth.EventPasswordChanged, "u1")
	other := r
	other.User = "u2"
	first := claim(newEmail("u1"), "")
	first.First = true
	failures := map[string]error{
		"claim of a verified address":  s.ClaimEmail(ctx, claim(other, "")),
		"first claim for a held user":  s.ClaimEmail(ctx, first),
		"set with a wrong version":     s.SetPassword(ctx, auth.PasswordSet{User: "u1", Hash: "x", Want: 9}, ev),
		"set without an address":       s.SetPassword(ctx, auth.PasswordSet{User: "u2", Hash: "x"}, ev),
		"verify of a key not held":     s.VerifyEmail(ctx, "u2", r.Key, base, ev),
		"verify of a verified address": s.VerifyEmail(ctx, "u1", r.Key, base, ev),
		"delete a missing password":    s.DeletePassword(ctx, "u2", ev),
		"delete a missing address":     s.DeleteEmail(ctx, "u2", ev),
		"rehash with a stale hash":     s.RehashPassword(ctx, "u1", "stale", "x"),
	}
	for name, err := range failures {
		if err == nil && name != "verify of a verified address" {
			t.Fatalf("%s succeeded", name)
		}
	}
	if after := len(allEvents(t, s)); after != before {
		t.Fatalf("failed operations recorded %d events", after-before)
	}
}

func testDeleteUserFactorsDeletesEmails(t *testing.T, s EmailStore) {
	ctx := t.Context()
	mine, theirs := newEmail("u1"), newEmail("u2")
	mustClaim(t, s, claim(mine, "h1"))
	mustClaim(t, s, claim(theirs, "h2"))
	if err := s.DeleteUserFactors(ctx, "u1", event(auth.EventFactorsDeleted, base)); err != nil {
		t.Fatal(err)
	}
	checkNoEmail(t, s, "u1")
	if _, pw, err := s.PasswordByEmail(ctx, theirs.Key); err != nil || pw.Hash != "h2" {
		t.Fatalf("another user's address or password was deleted: %+v, %v", pw, err)
	}
	if n := len(allEvents(t, s)); n != 3 {
		t.Fatalf("events after erasure = %d, want 3: erasure keeps them", n)
	}
}

// emailLabel stands in for auth.Service.EmailLabel. A store treats the
// label as an opaque string, so any value that differs per address works.
func emailLabel(key string) string { return "email:test:" + key }
