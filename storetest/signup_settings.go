package storetest

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// RunSignupSettings runs the conformance tests for
// [auth.SignupSettingsStore].
func RunSignupSettings(t *testing.T, newStore func(t *testing.T) auth.Store) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, auth.SignupSettingsStore, auth.Store)
	}{
		{"OverrideRoundTripsWithVersions", testOverrideRoundTrip},
		{"ConcurrentOverrideWritesHaveOneWinner", testOverrideConcurrent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			st, ok := s.(auth.SignupSettingsStore)
			if !ok {
				t.Skip("store doesn't implement auth.SignupSettingsStore")
			}
			tt.fn(t, st, s)
		})
	}
}

func testOverrideRoundTrip(t *testing.T, st auth.SignupSettingsStore, s auth.Store) {
	ctx := t.Context()
	o, v, err := st.SignupOverride(ctx)
	if err != nil || v != 0 || o.Paused || o.Scopes != nil {
		t.Fatalf("empty store: %+v, version %d, %v", o, v, err)
	}
	want := auth.SignupOverride{
		Paused: true, MaxUnclaimed: 5, ClaimWindow: time.Hour, Scopes: []string{},
		DenyTypes: []string{"bad-bot"}, RequireVerifiedType: true,
	}
	ev := auth.Event{Kind: auth.EventSignupSettingsChanged, At: base, User: "admin", Detail: `{"paused":true}`}
	if v, err = st.PutSignupOverride(ctx, want, 0, ev); err != nil || v != 1 {
		t.Fatalf("first put = %d, %v", v, err)
	}
	// A stale version, or a version for a row that doesn't exist, fails.
	if _, err = st.PutSignupOverride(ctx, auth.SignupOverride{}, 0, ev); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("put with version 0 over version 1 = %v, want ErrConflict", err)
	}
	if _, err = st.PutSignupOverride(ctx, auth.SignupOverride{}, 7, ev); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("put with version 7 over version 1 = %v, want ErrConflict", err)
	}
	checkOverrideReadBack(t, st)
	if v, err = st.PutSignupOverride(ctx, auth.SignupOverride{MaxUnclaimed: 3}, 1, ev); err != nil || v != 2 {
		t.Fatalf("second put = %d, %v", v, err)
	}
	checkOverrideEvents(t, s)
}

// checkOverrideReadBack checks that the first override reads back with
// every field, including an empty, non-nil Scopes.
func checkOverrideReadBack(t *testing.T, st auth.SignupSettingsStore) {
	t.Helper()
	got, v, err := st.SignupOverride(t.Context())
	if err != nil || v != 1 {
		t.Fatalf("read back version %d, %v", v, err)
	}
	if !got.Paused || got.MaxUnclaimed != 5 || got.ClaimWindow != time.Hour || got.Scopes == nil ||
		len(got.Scopes) != 0 || len(got.DenyTypes) != 1 || !got.RequireVerifiedType {
		t.Fatalf("read back %+v", got)
	}
}

// checkOverrideEvents checks that each successful write recorded its event
// with the new version, and failed writes recorded nothing.
func checkOverrideEvents(t *testing.T, s auth.Store) {
	t.Helper()
	evs, err := s.ListEvents(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventSignupSettingsChanged}, Limit: 10})
	if err != nil || len(evs) != 2 {
		t.Fatalf("events = %+v, %v; want 2", evs, err)
	}
	if evs[0].Count != 1 || evs[1].Count != 2 || evs[0].Detail != `{"paused":true}` {
		t.Fatalf("events = %+v", evs)
	}
}

func testOverrideConcurrent(t *testing.T, st auth.SignupSettingsStore, _ auth.Store) {
	ctx := t.Context()
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ev := auth.Event{Kind: auth.EventSignupSettingsChanged, At: base}
			_, err := st.PutSignupOverride(ctx, auth.SignupOverride{Paused: true}, 0, ev)
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, auth.ErrConflict):
				t.Errorf("PutSignupOverride: %v", err)
			}
		})
	}
	wg.Wait()
	if n := wins.Load(); n != 1 {
		t.Fatalf("8 concurrent first writes: %d won, want 1", n)
	}
}
