package storetest

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// DeviceStore is a store that also persists device codes.
type DeviceStore interface {
	auth.Store
	auth.DeviceStore
}

// DeviceFactory returns a new, empty store.
type DeviceFactory func(t *testing.T) DeviceStore

// RunDevices runs every conformance test for [auth.DeviceStore] against
// stores made by newStore.
func RunDevices(t *testing.T, newStore DeviceFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, DeviceStore)
	}{
		{"DeviceCodeRoundTrip", testDeviceRoundTrip},
		{"DeviceDecisionIsCompareAndSet", testDeviceDecision},
		{"DeviceCodeYieldsOnce", testDeviceYieldsOnce},
		{"ConcurrentDevicePollYieldsOnce", testConcurrentDevicePoll},
		{"ExpiredDeviceCodesAreGone", testExpiredDeviceCodes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
}

func newDeviceCode() auth.DeviceCode {
	n := seq.Add(1)
	return auth.DeviceCode{
		DeviceHash: hashOf(fmt.Sprint("device-", n)),
		UserHash:   hashOf(fmt.Sprint("user-", n)),
		Client:     "client-1",
		Scopes:     []string{"read:org", "repo"},
		Requester:  "192.0.2.1",
		CreatedAt:  base,
		ExpiresAt:  base.Add(15 * time.Minute),
		Interval:   5 * time.Second,
		State:      auth.DevicePending,
	}
}

func mustInsertDevice(t *testing.T, s DeviceStore) auth.DeviceCode {
	t.Helper()
	d := newDeviceCode()
	if err := s.InsertDeviceCode(t.Context(), d); err != nil {
		t.Fatalf("InsertDeviceCode: %v", err)
	}
	return d
}

func approval(at time.Time) auth.DeviceDecision {
	return auth.DeviceDecision{
		State: auth.DeviceApproved, At: at, User: "u1", Session: "ses_1",
		Granted: []string{"repo"}, AuthenticatedAt: base, Methods: []auth.Method{auth.MethodPasskey},
	}
}

func decisionEvent(at time.Time) auth.Event {
	return auth.Event{Kind: auth.EventDeviceApproved, At: at, User: "u1", Session: "ses_1", Factor: "client-1"}
}

func testDeviceRoundTrip(t *testing.T, s DeviceStore) {
	want := mustInsertDevice(t, s)
	got, err := s.DeviceByUserCode(t.Context(), want.UserHash, base)
	if err != nil {
		t.Fatalf("DeviceByUserCode: %v", err)
	}
	if got.DeviceHash != want.DeviceHash || got.Client != want.Client || !slices.Equal(got.Scopes, want.Scopes) ||
		got.Requester != want.Requester || !got.CreatedAt.Equal(want.CreatedAt) ||
		!got.ExpiresAt.Equal(want.ExpiresAt) || got.Interval != want.Interval || got.State != auth.DevicePending ||
		!got.LastPolledAt.IsZero() {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, want)
	}
	if _, err := s.DeviceByUserCode(t.Context(), newHash(), base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown user code: err = %v, want ErrNotFound", err)
	}
	if err := s.InsertDeviceCode(t.Context(), want); err == nil {
		t.Fatal("inserting a duplicate device code succeeded")
	}
}

func testDeviceDecision(t *testing.T, s DeviceStore) {
	ctx := t.Context()
	d := mustInsertDevice(t, s)
	at := base.Add(time.Minute)
	if err := s.DecideDeviceCode(ctx, d.UserHash, approval(at), decisionEvent(at)); err != nil {
		t.Fatalf("DecideDeviceCode: %v", err)
	}
	before := len(allEvents(t, s))
	deny := approval(at)
	deny.State = auth.DeviceDenied
	if err := s.DecideDeviceCode(ctx, d.UserHash, deny, decisionEvent(at)); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("second decision: err = %v, want ErrConflict", err)
	}
	if err := s.DecideDeviceCode(ctx, newHash(), approval(at), decisionEvent(at)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown code: err = %v, want ErrNotFound", err)
	}
	late := mustInsertDevice(t, s)
	expired := late.ExpiresAt
	if err := s.DecideDeviceCode(ctx, late.UserHash, approval(expired), decisionEvent(expired)); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired code: err = %v, want ErrNotFound", err)
	}
	evs := allEvents(t, s)
	if len(evs) != before {
		t.Fatalf("failed decisions recorded %d events", len(evs)-before)
	}
	last := evs[len(evs)-1]
	if last.Kind != auth.EventDeviceApproved || last.Session != "ses_1" || last.Factor != "client-1" {
		t.Fatalf("decision event = %+v", last)
	}
	checkDecision(t, s, d.UserHash, at)
}

func checkDecision(t *testing.T, s DeviceStore, userHash [32]byte, at time.Time) {
	t.Helper()
	got, err := s.DeviceByUserCode(t.Context(), userHash, at)
	if err != nil {
		t.Fatal(err)
	}
	want := approval(at)
	if got.State != auth.DeviceApproved || got.User != want.User || got.Session != want.Session ||
		!slices.Equal(got.Granted, want.Granted) || !got.AuthenticatedAt.Equal(want.AuthenticatedAt) ||
		!slices.Equal(got.Methods, want.Methods) || !got.DecidedAt.Equal(at) {
		t.Fatalf("decision not stored: %+v", got)
	}
}

func testDeviceYieldsOnce(t *testing.T, s DeviceStore) {
	ctx := t.Context()
	for _, state := range []auth.DeviceState{auth.DeviceApproved, auth.DeviceDenied} {
		d := mustInsertDevice(t, s)
		first := base.Add(time.Second)
		got, err := s.PollDeviceCode(ctx, d.DeviceHash, first)
		if err != nil || got.State != auth.DevicePending || !got.LastPolledAt.IsZero() {
			t.Fatalf("first poll = %+v, %v; want pending, never polled", got, err)
		}
		second := first.Add(5 * time.Second)
		got, err = s.PollDeviceCode(ctx, d.DeviceHash, second)
		if err != nil || !got.LastPolledAt.Equal(first) {
			t.Fatalf("second poll = %+v, %v; want LastPolledAt %v", got, err, first)
		}
		decision := approval(second)
		decision.State = state
		if err = s.DecideDeviceCode(ctx, d.UserHash, decision, decisionEvent(second)); err != nil {
			t.Fatal(err)
		}
		got, err = s.PollDeviceCode(ctx, d.DeviceHash, second.Add(5*time.Second))
		if err != nil || got.State != state || got.User != "u1" {
			t.Fatalf("poll after decision = %+v, %v; want state %d", got, err, state)
		}
		if _, err := s.PollDeviceCode(ctx, d.DeviceHash, second.Add(10*time.Second)); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("poll after the decision was returned: err = %v, want ErrNotFound", err)
		}
		if _, err := s.DeviceByUserCode(ctx, d.UserHash, second); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("user code after the decision was returned: err = %v, want ErrNotFound", err)
		}
	}
}

func testConcurrentDevicePoll(t *testing.T, s DeviceStore) {
	ctx := t.Context()
	d := mustInsertDevice(t, s)
	if err := s.DecideDeviceCode(ctx, d.UserHash, approval(base), decisionEvent(base)); err != nil {
		t.Fatal(err)
	}
	const n = 16
	var (
		wg       sync.WaitGroup
		approved atomic.Int32
		failures atomic.Int32
	)
	for range n {
		wg.Go(func() {
			got, err := s.PollDeviceCode(ctx, d.DeviceHash, base.Add(time.Second))
			switch {
			case err == nil && got.State == auth.DeviceApproved:
				approved.Add(1)
			case errors.Is(err, auth.ErrNotFound):
			default:
				failures.Add(1)
			}
		})
	}
	wg.Wait()
	if approved.Load() != 1 || failures.Load() != 0 {
		t.Fatalf("%d of %d concurrent polls got the approval, %d failed; want exactly 1 and 0",
			approved.Load(), n, failures.Load())
	}
}

func testExpiredDeviceCodes(t *testing.T, s DeviceStore) {
	ctx := t.Context()
	d := mustInsertDevice(t, s)
	if _, err := s.DeviceByUserCode(ctx, d.UserHash, d.ExpiresAt); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("DeviceByUserCode at expiry: err = %v, want ErrNotFound", err)
	}
	if _, err := s.PollDeviceCode(ctx, d.DeviceHash, d.ExpiresAt); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("PollDeviceCode at expiry: err = %v, want ErrNotFound", err)
	}
	if _, err := s.DeviceByUserCode(ctx, d.UserHash, base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("an expired code that was polled survived: err = %v", err)
	}
	keep := mustInsertDevice(t, s)
	_ = mustInsertDevice(t, s)
	n, err := s.DeleteExpiredDeviceCodes(ctx, keep.ExpiresAt.Add(time.Millisecond))
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpiredDeviceCodes = %d, %v; want 2", n, err)
	}
	if _, err := s.DeviceByUserCode(ctx, keep.UserHash, base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("deleted code still found: err = %v", err)
	}
}
