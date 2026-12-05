package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// FullStore is a store that also persists factors.
type FullStore interface {
	auth.Store
	auth.FactorStore
}

// FactorFactory returns a new, empty store.
type FactorFactory func(t *testing.T) FullStore

// RunFactors runs every conformance test for [auth.FactorStore] against
// stores made by newStore.
func RunFactors(t *testing.T, newStore FactorFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, FullStore)
	}{
		{"CeremonyIsConsumedOnce", testCeremonyConsumedOnce},
		{"CeremonyByIDDoesntConsume", testCeremonyByID},
		{"CeremonyWithoutData", testCeremonyWithoutData},
		{"ConcurrentCeremonyConsume", testConcurrentCeremonyConsume},
		{"DeleteExpiredCeremonies", testDeleteExpiredCeremonies},
		{"UserHandleIsStable", testUserHandle},
		{"NilUserHandleOnlyReads", testNilUserHandle},
		{"CredentialRoundTrip", testCredentialRoundTrip},
		{"RenameCredentialIsOwnedAndAudited", testRenameCredential},
		{"ListCredentials", testListCredentials},
		{"FirstCredentialIsFirst", testFirstCredential},
		{"ConcurrentFirstCredential", testConcurrentFirstCredential},
		{"DuplicateCredentialID", testDuplicateCredential},
		{"CredentialUseIsCompareAndSet", testCredentialUseCAS},
		{"DeleteCredential", testDeleteCredential},
		{"DeleteUserFactors", testDeleteUserFactors},
		{"FactorEventsAreRecorded", testFactorEvents},
		{"RecoveryCodeIsConsumedOnce", testRecoveryCodeOnce},
		{"ConcurrentRecoveryRedeem", testConcurrentRecovery},
		{"NewRecoverySetReplacesOld", testRecoveryReplace},
		{"TOTPEnrolment", testTOTPEnrolment},
		{"TOTPStepOnlyAdvances", testTOTPAdvance},
		{"ConcurrentTOTPStep", testConcurrentTOTP},
		{"TOTPLocksAtTheLimit", testTOTPLock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

func newCeremony(expires time.Time) auth.Ceremony {
	return auth.Ceremony{
		ID: newHash(), Kind: "login", User: "u1", Binding: "b1",
		Data: []byte(`{"challenge":"x"}`), ExpiresAt: expires,
	}
}

var credSeq atomic.Int64

func newCredential(user auth.UserID) auth.CredentialRecord {
	n := credSeq.Add(1)
	return auth.CredentialRecord{
		ID: []byte(fmt.Sprint("cred-", n)), User: user, Name: "laptop", SignCount: 0,
		BackupEligible: true, BackupState: true, PRF: true,
		CreatedAt: base.Add(time.Duration(n) * time.Millisecond), LastUsedAt: base,
		Data: []byte(`{"publicKey":"pk"}`),
	}
}

func testCeremonyByID(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCeremony(base.Add(time.Minute))
	if err := s.PutCeremony(ctx, c); err != nil {
		t.Fatal(err)
	}
	dup := c
	dup.Data = []byte("overwritten")
	if err := s.PutCeremony(ctx, dup); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("PutCeremony with an existing ID: err = %v, want ErrConflict", err)
	}
	for range 2 {
		peek, err := s.CeremonyByID(ctx, c.ID, base)
		if err != nil || peek.Kind != c.Kind || peek.User != c.User || !bytes.Equal(peek.Data, c.Data) {
			t.Fatalf("CeremonyByID = %+v, %v; want %+v", peek, err, c)
		}
	}
	if _, err := s.CeremonyByID(ctx, c.ID, c.ExpiresAt); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("CeremonyByID at expiry: err = %v, want ErrNotFound", err)
	}
	if _, err := s.ConsumeCeremony(ctx, c.ID, base, c.Kind); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CeremonyByID(ctx, c.ID, base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("CeremonyByID after consume: err = %v, want ErrNotFound", err)
	}
}

// testCeremonyWithoutData stores a ceremony with nil Data, as email
// codes do, and reads it back with empty Data.
func testCeremonyWithoutData(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCeremony(base.Add(time.Minute))
	c.Data = nil
	if err := s.PutCeremony(ctx, c); err != nil {
		t.Fatalf("PutCeremony with nil Data: %v", err)
	}
	got, err := s.ConsumeCeremony(ctx, c.ID, base, c.Kind)
	if err != nil || len(got.Data) != 0 || got.User != c.User {
		t.Fatalf("ConsumeCeremony = %+v, %v", got, err)
	}
}

func testCeremonyConsumedOnce(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCeremony(base.Add(time.Minute))
	if err := s.PutCeremony(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeCeremony(ctx, c.ID, base, "other.kind"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("consuming with another kind: err = %v, want ErrNotFound", err)
	}
	if _, err := s.CeremonyByID(ctx, c.ID, base); err != nil {
		t.Fatalf("a consume with another kind deleted the ceremony: %v", err)
	}
	if _, err := s.ConsumeCeremony(ctx, c.ID, base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("consuming with no kinds: err = %v, want ErrNotFound", err)
	}
	got, err := s.ConsumeCeremony(ctx, c.ID, base, "other.kind", c.Kind)
	if err != nil || got.Kind != c.Kind || got.User != c.User || got.Binding != c.Binding ||
		!bytes.Equal(got.Data, c.Data) || !got.ExpiresAt.Equal(c.ExpiresAt) {
		t.Fatalf("ConsumeCeremony = %+v, %v; want %+v", got, err, c)
	}
	if _, err := s.ConsumeCeremony(ctx, c.ID, base, c.Kind); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("second consume: err = %v, want ErrNotFound", err)
	}
	expired := newCeremony(base.Add(time.Minute))
	if err := s.PutCeremony(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeCeremony(ctx, expired.ID, base.Add(time.Minute), expired.Kind); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired ceremony: err = %v, want ErrNotFound", err)
	}
	// An expired ceremony is deleted when someone tries to use it.
	if _, err := s.ConsumeCeremony(ctx, expired.ID, base, expired.Kind); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired ceremony was not deleted: err = %v", err)
	}
}

func testConcurrentCeremonyConsume(t *testing.T, s FullStore) {
	c := newCeremony(base.Add(time.Minute))
	if err := s.PutCeremony(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, err := s.ConsumeCeremony(context.Background(), c.ID, base, c.Kind)
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrNotFound):
				t.Errorf("ConsumeCeremony: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent consumes succeeded, want 1", wins.Load())
	}
}

func testDeleteExpiredCeremonies(t *testing.T, s FullStore) {
	ctx := t.Context()
	for _, exp := range []time.Time{base, base.Add(time.Second), base.Add(time.Hour)} {
		if err := s.PutCeremony(ctx, newCeremony(exp)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteExpiredCeremonies(ctx, base.Add(time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpiredCeremonies = %d, %v; want 2", n, err)
	}
}

func testUserHandle(t *testing.T, s FullStore) {
	ctx := t.Context()
	a, b := bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 64)
	h1, err := s.UserHandle(ctx, "u1", a)
	if err != nil || !bytes.Equal(h1, a) {
		t.Fatalf("first UserHandle = %x, %v; want the fresh handle", h1, err)
	}
	h2, err := s.UserHandle(ctx, "u1", b)
	if err != nil || !bytes.Equal(h2, a) {
		t.Fatalf("second UserHandle = %x, %v; want the stored handle", h2, err)
	}
	if u, err := s.UserByHandle(ctx, a); err != nil || u != "u1" {
		t.Fatalf("UserByHandle = %q, %v; want u1", u, err)
	}
	if _, err := s.UserByHandle(ctx, b); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown handle: err = %v, want ErrNotFound", err)
	}
}

func testCredentialRoundTrip(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	got := mustCredential(t, s, c.ID)
	if got.User != "u1" || got.Name != c.Name || !got.BackupEligible || !got.BackupState || !got.PRF ||
		!got.CreatedAt.Equal(c.CreatedAt) || !bytes.Equal(got.Data, c.Data) || !got.CloneWarnedAt.IsZero() {
		t.Fatalf("CredentialByID = %+v; want %+v", got, c)
	}
	got.Data[0] = 'X'
	if again := mustCredential(t, s, c.ID); again.Data[0] == 'X' {
		t.Fatal("store shares credential data with callers")
	}
	if _, err := s.CredentialByID(ctx, []byte("missing")); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing credential: err = %v, want ErrNotFound", err)
	}
}

func testListCredentials(t *testing.T, s FullStore) {
	ctx := t.Context()
	first := newCredential("u1")
	creds := []auth.CredentialRecord{first, newCredential("u1"), newCredential("u2")}
	for i := range creds {
		if err := s.InsertCredential(ctx, creds[i], false, event(auth.EventPasskeyAdded, base)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListCredentials(ctx, "u1")
	if err != nil || len(list) != 2 || !bytes.Equal(list[0].ID, first.ID) {
		t.Fatalf("ListCredentials(u1) = %d credentials, %v; want 2, oldest first", len(list), err)
	}
}

func mustCredential(t *testing.T, s FullStore, id []byte) auth.CredentialRecord {
	t.Helper()
	c, err := s.CredentialByID(t.Context(), id)
	if err != nil {
		t.Fatalf("CredentialByID(%s): %v", id, err)
	}
	return c
}

func testFirstCredential(t *testing.T, s FullStore) {
	ctx := t.Context()
	if err := s.InsertCredential(ctx, newCredential("u1"), true, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatalf("first credential: %v", err)
	}
	if err := s.InsertCredential(ctx, newCredential("u1"), true, event(auth.EventPasskeyAdded, base)); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("second credential marked first: err = %v, want ErrFactorExists", err)
	}
	if err := s.InsertCredential(ctx, newCredential("u1"), false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatalf("additional credential: %v", err)
	}
	// Recovery codes or a TOTP factor also make a passkey not the first:
	// otherwise a weaker session could add a passkey to an account that
	// kept them.
	if err := s.ReplaceRecoveryCodes(ctx, "codes-only", [][32]byte{{1}}, event(auth.EventRecoveryCodesCreated, base)); err != nil {
		t.Fatal(err)
	}
	totp := newTOTP()
	totp.User = "totp-only"
	if err := s.PutTOTP(ctx, totp); err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.UserID{"codes-only", "totp-only"} {
		if err := s.InsertCredential(ctx, newCredential(u), true, event(auth.EventPasskeyAdded, base)); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("first credential for %s, who has another factor: err = %v, want ErrFactorExists", u, err)
		}
	}
}

func testConcurrentFirstCredential(t *testing.T, s FullStore) {
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := s.InsertCredential(context.Background(), newCredential("racer"), true, event(auth.EventPasskeyAdded, base))
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrFactorExists):
				t.Errorf("InsertCredential: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent first credentials succeeded, want 1", wins.Load())
	}
}

func testDuplicateCredential(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	c.User = "u2"
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("same credential ID for another user: err = %v, want ErrFactorExists", err)
	}
}

func testRenameCredential(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameCredential(ctx, "u2", c.ID, "theirs", event(auth.EventPasskeyRenamed, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("renaming another user's credential: err = %v, want ErrNotFound", err)
	}
	before := len(allEvents(t, s))
	if err := s.RenameCredential(ctx, "u1", c.ID, "Work laptop", event(auth.EventPasskeyRenamed, base)); err != nil {
		t.Fatal(err)
	}
	if got := mustCredential(t, s, c.ID); got.Name != "Work laptop" {
		t.Fatalf("Name = %q after rename", got.Name)
	}
	if after := len(allEvents(t, s)); after != before+1 {
		t.Fatalf("a rename recorded %d events, want 1", after-before)
	}
}

func testCredentialUseCAS(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	c.SignCount = 5
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	used := c
	used.SignCount, used.BackupState, used.LastUsedAt, used.Data = 6, false, base.Add(time.Hour), []byte("new")
	if err := s.UpdateCredentialUse(ctx, c.ID, 5, used, nil); err != nil {
		t.Fatalf("UpdateCredentialUse: %v", err)
	}
	got := mustCredential(t, s, c.ID)
	if got.SignCount != 6 || got.BackupState || !got.LastUsedAt.Equal(used.LastUsedAt) || string(got.Data) != "new" {
		t.Fatalf("after update: %+v", got)
	}
	if err := s.UpdateCredentialUse(ctx, c.ID, 5, used, nil); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("stale sign count: err = %v, want ErrConflict", err)
	}
	if err := s.UpdateCredentialUse(ctx, []byte("missing"), 0, used, nil); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing credential: err = %v, want ErrNotFound", err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			next := used
			next.SignCount = uint32(7 + i) //nolint:gosec // G115: i is small
			err := s.UpdateCredentialUse(context.Background(), c.ID, 6, next, nil)
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrConflict):
				t.Errorf("UpdateCredentialUse: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent updates from the same count succeeded, want 1", wins.Load())
	}
}

func testDeleteCredential(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	if err := s.InsertCredential(ctx, c, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCredential(ctx, "u2", c.ID, event(auth.EventPasskeyRemoved, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("delete by another user: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteCredential(ctx, "u1", c.ID, event(auth.EventPasskeyRemoved, base)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CredentialByID(ctx, c.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("deleted credential still found: %v", err)
	}
}

// testNilUserHandle checks that a nil fresh handle reads the stored handle
// and never stores one, as the passkey step-up and approval ceremonies
// rely on.
func testNilUserHandle(t *testing.T, s FullStore) {
	ctx := t.Context()
	if h, err := s.UserHandle(ctx, "u1", nil); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("UserHandle(nil) without a handle = %x, %v; want ErrNotFound", h, err)
	}
	stored := bytes.Repeat([]byte{3}, 64)
	if _, err := s.UserHandle(ctx, "u1", stored); err != nil {
		t.Fatal(err)
	}
	h, err := s.UserHandle(ctx, "u1", nil)
	if err != nil || !bytes.Equal(h, stored) {
		t.Fatalf("UserHandle(nil) = %x, %v; want the stored handle", h, err)
	}
}

func testDeleteUserFactors(t *testing.T, s FullStore) {
	ctx := t.Context()
	handle := bytes.Repeat([]byte{9}, 64)
	if _, err := s.UserHandle(ctx, "u1", handle); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.InsertCredential(ctx, newCredential("u1"), false, event(auth.EventPasskeyAdded, base)); err != nil {
			t.Fatal(err)
		}
	}
	other := newCredential("u2")
	if err := s.InsertCredential(ctx, other, false, event(auth.EventPasskeyAdded, base)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUserFactors(ctx, "u1", event(auth.EventFactorsDeleted, base)); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListCredentials(ctx, "u1"); err != nil || len(list) != 0 {
		t.Fatalf("u1 still has %d credentials (%v)", len(list), err)
	}
	if _, err := s.UserByHandle(ctx, handle); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("u1's handle survived erasure: %v", err)
	}
	if _, err := s.CredentialByID(ctx, other.ID); err != nil {
		t.Fatalf("another user's credential was deleted: %v", err)
	}
}

func testFactorEvents(t *testing.T, s FullStore) {
	ctx := t.Context()
	c := newCredential("u1")
	added := auth.Event{Kind: auth.EventPasskeyAdded, At: base, User: "u1", Factor: string(c.ID)}
	if err := s.InsertCredential(ctx, c, true, added); err != nil {
		t.Fatal(err)
	}
	// Failed operations record nothing.
	failures := []error{
		s.InsertCredential(ctx, newCredential("u1"), true, event(auth.EventPasskeyAdded, base)),
		s.DeleteCredential(ctx, "u2", c.ID, event(auth.EventPasskeyRemoved, base)),
		s.UpdateCredentialUse(ctx, c.ID, 99, c, &auth.Event{Kind: auth.EventPasskeyCloneSuspected, At: base, User: "u1"}),
	}
	for i, err := range failures {
		if err == nil {
			t.Fatalf("failing operation %d succeeded", i)
		}
	}
	// A routine use records nothing; a flagged one records its event.
	if err := s.UpdateCredentialUse(ctx, c.ID, 0, c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateCredentialUse(ctx, c.ID, 0, c,
		&auth.Event{Kind: auth.EventPasskeyBackupChanged, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCredential(ctx, "u1", c.ID, auth.Event{Kind: auth.EventPasskeyRemoved, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	evs := allEvents(t, s)
	want := []auth.EventKind{auth.EventPasskeyAdded, auth.EventPasskeyBackupChanged, auth.EventPasskeyRemoved}
	if len(evs) != len(want) {
		t.Fatalf("recorded %d events, want %d: %+v", len(evs), len(want), evs)
	}
	for i, k := range want {
		if evs[i].Kind != k {
			t.Fatalf("event %d is %s, want %s", i, evs[i].Kind, k)
		}
	}
	if evs[0].Factor != string(c.ID) {
		t.Fatalf("passkey_added lost its factor: %+v", evs[0])
	}
}

func recoveryHashes(n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		out[i] = newHash()
	}
	return out
}

func testRecoveryCodeOnce(t *testing.T, s FullStore) {
	ctx := t.Context()
	codes := recoveryHashes(3)
	if err := s.ReplaceRecoveryCodes(ctx, "u1", codes, event(auth.EventRecoveryCodesCreated, base)); err != nil {
		t.Fatal(err)
	}
	if owner, err := s.RecoveryCodeOwner(ctx, codes[1]); err != nil || owner != "u1" {
		t.Fatalf("RecoveryCodeOwner = %q, %v; want u1", owner, err)
	}
	u, left, err := s.ConsumeRecoveryCode(ctx, codes[1], event(auth.EventRecoveryCodeUsed, base))
	if err != nil || u != "u1" || left != 2 {
		t.Fatalf("ConsumeRecoveryCode = %q, %d, %v; want u1, 2", u, left, err)
	}
	if _, err := s.RecoveryCodeOwner(ctx, codes[1]); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("RecoveryCodeOwner of a spent code: err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.ConsumeRecoveryCode(ctx, codes[1], event(auth.EventRecoveryCodeUsed, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("second use: err = %v, want ErrNotFound", err)
	}
	if n, err := s.CountRecoveryCodes(ctx, "u1"); err != nil || n != 2 {
		t.Fatalf("CountRecoveryCodes = %d, %v; want 2", n, err)
	}
	evs := allEvents(t, s)
	if len(evs) != 2 || evs[1].Kind != auth.EventRecoveryCodeUsed || evs[1].User != "u1" {
		t.Fatalf("events = %+v; want generated then used, with the user filled in", evs)
	}
}

func testConcurrentRecovery(t *testing.T, s FullStore) {
	code := recoveryHashes(1)
	if err := s.ReplaceRecoveryCodes(t.Context(), "u1", code, event(auth.EventRecoveryCodesCreated, base)); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, err := s.ConsumeRecoveryCode(context.Background(), code[0], event(auth.EventRecoveryCodeUsed, base))
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrNotFound):
				t.Errorf("ConsumeRecoveryCode: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent uses of one code succeeded, want 1", wins.Load())
	}
}

func testRecoveryReplace(t *testing.T, s FullStore) {
	ctx := t.Context()
	old, fresh, other := recoveryHashes(2), recoveryHashes(2), recoveryHashes(1)
	for _, set := range []struct {
		user   auth.UserID
		hashes [][32]byte
	}{{"u1", old}, {"u2", other}, {"u1", fresh}} {
		if err := s.ReplaceRecoveryCodes(ctx, set.user, set.hashes, event(auth.EventRecoveryCodesCreated, base)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.ConsumeRecoveryCode(ctx, old[0], event(auth.EventRecoveryCodeUsed, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a code from the replaced set still works: %v", err)
	}
	if _, _, err := s.ConsumeRecoveryCode(ctx, fresh[0], event(auth.EventRecoveryCodeUsed, base)); err != nil {
		t.Fatalf("a code from the new set fails: %v", err)
	}
	if n, err := s.CountRecoveryCodes(ctx, "u2"); err != nil || n != 1 {
		t.Fatalf("another user's codes changed: %d, %v", n, err)
	}
	if err := s.DeleteUserFactors(ctx, "u1", event(auth.EventFactorsDeleted, base)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountRecoveryCodes(ctx, "u1"); err != nil || n != 0 {
		t.Fatalf("erasure left %d recovery codes (%v)", n, err)
	}
}

// newTOTP returns an unconfirmed factor for u1.
func newTOTP() auth.TOTPRecord {
	return auth.TOTPRecord{User: "u1", Sealed: []byte("sealed-secret"), CreatedAt: base}
}

func testTOTPEnrolment(t *testing.T, s FullStore) {
	ctx := t.Context()
	if _, err := s.TOTP(ctx, "u1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing factor: err = %v, want ErrNotFound", err)
	}
	if err := s.PutTOTP(ctx, newTOTP()); err != nil {
		t.Fatal(err)
	}
	// An unconfirmed factor can be replaced, for example by enrolling again.
	again := newTOTP()
	again.Sealed = []byte("second-secret")
	if err := s.PutTOTP(ctx, again); err != nil {
		t.Fatalf("replacing an unconfirmed factor: %v", err)
	}
	if err := s.AdvanceTOTP(ctx, "u1", 10, base, nil, &auth.Event{Kind: auth.EventTOTPEnrolled, At: base, User: "u1"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.TOTP(ctx, "u1")
	if err != nil || string(got.Sealed) != "second-secret" || !got.ConfirmedAt.Equal(base) || got.LastStep != 10 {
		t.Fatalf("TOTP = %+v, %v", got, err)
	}
	// A confirmed factor can't be overwritten.
	if err := s.PutTOTP(ctx, newTOTP()); !errors.Is(err, auth.ErrFactorExists) {
		t.Fatalf("overwriting a confirmed factor: err = %v, want ErrFactorExists", err)
	}
	if err := s.DeleteTOTP(ctx, "u1", event(auth.EventTOTPRemoved, base)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTOTP(ctx, "u1", event(auth.EventTOTPRemoved, base)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("deleting twice: err = %v, want ErrNotFound", err)
	}
	evs := allEvents(t, s)
	if len(evs) != 2 || evs[0].Kind != auth.EventTOTPEnrolled || evs[1].Kind != auth.EventTOTPRemoved {
		t.Fatalf("events = %+v", evs)
	}
}

func testTOTPAdvance(t *testing.T, s FullStore) {
	ctx := t.Context()
	if err := s.PutTOTP(ctx, newTOTP()); err != nil {
		t.Fatal(err)
	}
	if err := s.AdvanceTOTP(ctx, "u1", 5, base, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, step := range []int64{5, 4} {
		if err := s.AdvanceTOTP(ctx, "u1", step, base, nil, nil); !errors.Is(err, auth.ErrConflict) {
			t.Fatalf("step %d after 5: err = %v, want ErrConflict", step, err)
		}
	}
	if err := s.AdvanceTOTP(ctx, "u1", 6, base, []byte("resealed"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.TOTP(ctx, "u1"); err != nil || string(got.Sealed) != "resealed" {
		t.Fatalf("Sealed = %q, %v; want the resealed value", got.Sealed, err)
	}
	if err := s.AdvanceTOTP(ctx, "nobody", 1, base, nil, nil); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown user: err = %v, want ErrNotFound", err)
	}
}

func testConcurrentTOTP(t *testing.T, s FullStore) {
	if err := s.PutTOTP(t.Context(), newTOTP()); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			err := s.AdvanceTOTP(context.Background(), "u1", 7, base, nil, nil)
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrConflict):
				t.Errorf("AdvanceTOTP: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent uses of one step succeeded, want 1", wins.Load())
	}
}

func testTOTPLock(t *testing.T, s FullStore) {
	ctx := t.Context()
	if err := s.PutTOTP(ctx, newTOTP()); err != nil {
		t.Fatal(err)
	}
	lock := auth.Event{Kind: auth.EventTOTPLocked, At: base, User: "u1"}
	for i := 1; i <= 2; i++ {
		n, locked, err := s.FailTOTP(ctx, "u1", 3, base, lock)
		if err != nil || n != i || locked {
			t.Fatalf("failure %d: count %d, locked %v, %v", i, n, locked, err)
		}
	}
	// A success resets the count.
	if err := s.AdvanceTOTP(ctx, "u1", 1, base, nil, nil); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		n, locked, err := s.FailTOTP(ctx, "u1", 3, base, lock)
		if err != nil || n != i || locked != (i == 3) {
			t.Fatalf("failure %d after reset: count %d, locked %v, %v", i, n, locked, err)
		}
	}
	checkLocked(t, s, lock)
}

// checkLocked checks a factor that FailTOTP just locked.
func checkLocked(t *testing.T, s FullStore, lock auth.Event) {
	t.Helper()
	ctx := t.Context()
	if _, locked, err := s.FailTOTP(ctx, "u1", 3, base, lock); err != nil || !locked {
		t.Fatalf("factor unlocked itself (%v)", err)
	}
	if err := s.AdvanceTOTP(ctx, "u1", 99, base, nil, nil); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("a locked factor accepted a code: err = %v", err)
	}
	if evs := allEvents(t, s); len(evs) != 1 || evs[0].Kind != auth.EventTOTPLocked {
		t.Fatalf("events = %+v; want exactly one totp_locked", evs)
	}
	// A locked factor can be replaced by enrolling again.
	if err := s.PutTOTP(ctx, newTOTP()); err != nil {
		t.Fatalf("re-enrolling a locked factor: %v", err)
	}
}
