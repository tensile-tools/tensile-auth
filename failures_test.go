package auth_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

// stored returns the audit events of one kind, in order.
func (fx *fixture) stored(t *testing.T, kind auth.EventKind) []auth.Event {
	t.Helper()
	var out []auth.Event
	for {
		f := auth.EventFilter{Kinds: []auth.EventKind{kind}, Limit: 1000}
		if len(out) > 0 {
			f.AfterSeq = out[len(out)-1].Seq
		}
		page, err := fx.svc.Events(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			return out
		}
		out = append(out, page...)
	}
}

func TestFailedAttemptsAreAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t, auth.WithLimiter(&fakeLimiter{}))
	ctx := auth.WithClient(t.Context(), "203.0.113.7")
	rt := f.svc.Runtime()

	// A factor that didn't verify, before and after sign-in.
	rt.Report(ctx, "passkey.finish_login", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	rt.Report(ctx, "totp.verify", "alice", auth.RejectFactor(auth.ReasonFactorInvalid))
	// A server error isn't a failed attempt.
	rt.Report(ctx, "totp.verify", "alice", errors.New("store down"))
	got := f.stored(t, auth.EventFactorRejected)
	if len(got) != 2 ||
		got[0].Action != "passkey.finish_login" || got[0].Reason != auth.ReasonFactorUnknown || got[0].User != "" ||
		got[0].Client != "203.0.113.7" || got[0].Count != 1 || !got[0].At.Equal(t0) ||
		got[1].User != "alice" || got[1].Reason != auth.ReasonFactorInvalid {
		t.Fatalf("factor_rejected events = %+v", got)
	}

	// A throttled attempt.
	throttled := newFixture(t, auth.WithLimiter(&fakeLimiter{wait: time.Second}))
	if err := throttled.svc.Runtime().Allow(ctx, "recovery.redeem", ""); !errors.Is(err, auth.ErrThrottled) {
		t.Fatal(err)
	}
	if th := throttled.stored(t, auth.EventAttemptThrottled); len(th) != 1 ||
		th[0].Action != "recovery.redeem" || th[0].Client != "203.0.113.7" {
		t.Fatalf("attempt_throttled events = %+v", th)
	}

	// Rejected tokens: garbage, and a revoked session, which names its user.
	tok, p := f.human(t, "alice")
	if _, err := f.svc.Authenticate(ctx, "tss_garbage"); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatal(err)
	}
	if err := f.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, tok, auth.ReasonRevoked)
	got = f.stored(t, auth.EventTokenRejected)
	if len(got) != 2 || got[0].Reason != auth.ReasonMalformed || got[0].User != "" || got[0].Client != "203.0.113.7" ||
		got[1].Reason != auth.ReasonRevoked || got[1].User != "alice" || got[1].Session != p.Session ||
		got[1].Action != "authenticate" {
		t.Fatalf("token_rejected events = %+v", got)
	}

	// Denied delegations.
	_, human := f.human(t, "bob", "repo:read")
	a := f.agent(t, human, "repo:read")
	if _, _, err := f.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo:write"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatal(err)
	}
	_, mallory := f.human(t, "mallory")
	if _, _, err := f.svc.Delegate(ctx, mallory, auth.DelegateSpec{Agent: a.ID}); !errors.Is(err, auth.ErrNotAgentOwner) {
		t.Fatal(err)
	}
	got = f.stored(t, auth.EventAccessDenied)
	if len(got) != 2 || got[0].User != "bob" || got[0].Reason != auth.ReasonScopeExceeded || got[0].Action != "delegate" ||
		got[1].User != "mallory" || got[1].Reason != auth.ReasonNotAgentOwner {
		t.Fatalf("access_denied events = %+v", got)
	}
}

func TestFailureEventsAreBoundedPerClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	attacker := auth.WithClient(t.Context(), "198.51.100.1")
	for range 25 {
		rt.Report(attacker, "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
		f.clock.Advance(time.Second)
	}
	if got := f.stored(t, auth.EventFactorRejected); len(got) != 10 {
		t.Fatalf("25 failures from one client wrote %d events, want 10", len(got))
	}
	// Another client isn't affected by the first one's flood.
	rt.Report(auth.WithClient(t.Context(), "198.51.100.2"), "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	if got := f.stored(t, auth.EventFactorRejected); len(got) != 11 || got[10].Client != "198.51.100.2" {
		t.Fatalf("second client's failure wasn't recorded: %d events", len(got))
	}
	// The first failure of the next minute writes a summary of the 15
	// skipped attempts, attributed to the attacker, with the time range of
	// the attempts, then its own event.
	f.clock.Advance(time.Minute)
	rt.Report(attacker, "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	got := f.stored(t, auth.EventFactorRejected)
	if len(got) != 13 {
		t.Fatalf("after the window: %d events, want 13", len(got))
	}
	if sum := got[11]; sum.Reason != auth.ReasonFactorUnknown || sum.Count != 15 || sum.Client != "198.51.100.1" ||
		sum.Action != "recovery.redeem" || !sum.At.Equal(t0.Add(10*time.Second)) || !sum.Until.Equal(t0.Add(24*time.Second)) {
		t.Fatalf("summary = %+v", sum)
	}
	if got[12].Count != 1 || got[12].Reason != auth.ReasonFactorUnknown {
		t.Fatalf("event after the summary = %+v", got[12])
	}
}

func TestFailureEventsAreBoundedInTotal(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	for i := range 1100 {
		ctx := auth.WithClient(t.Context(), "client-"+strconv.Itoa(i))
		rt.Report(ctx, "passkey.finish_login", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	if got := f.stored(t, auth.EventFactorRejected); len(got) != 1000 {
		t.Fatalf("1,100 clients wrote %d events in a minute, want 1,000", len(got))
	}
}

func TestFailureKeysAreBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	for i := range 12_000 {
		ctx := auth.WithClient(t.Context(), "rotating-"+strconv.Itoa(i))
		rt.Report(ctx, "passkey.finish_login", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	if n := auth.FailureKeys(f.svc); n > 10_001 {
		t.Fatalf("tracking %d keys, want at most 10,001", n)
	}
	// The next failure writes at most 50 summaries, so one request can't
	// write a burst. FlushFailures writes the rest: then every attempt is
	// accounted for by 1,000 events, 1,000 per-key summaries, and one
	// failures_skipped event.
	f.clock.Advance(time.Minute)
	before := len(f.stored(t, auth.EventFactorRejected))
	rt.Report(auth.WithClient(t.Context(), "late"), "passkey.finish_login", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	if wrote := len(f.stored(t, auth.EventFactorRejected)) - before; wrote > 51 {
		t.Fatalf("one failure wrote %d events, want at most 51", wrote)
	}
	f.svc.FlushFailures(t.Context())
	total := 0
	for _, kind := range []auth.EventKind{auth.EventFactorRejected, auth.EventFailuresSkipped} {
		for _, ev := range f.stored(t, kind) {
			if ev.Client != "late" {
				total += ev.Count
			}
		}
	}
	if total != 12_000 {
		t.Fatalf("events account for %d attempts, want 12,000", total)
	}
	if got := f.stored(t, auth.EventFailuresSkipped); len(got) != 1 || got[0].Until.IsZero() || got[0].User != "" {
		t.Fatalf("failures_skipped events = %+v", got)
	}
}

func TestAnonymousFloodsDontHideAttributedFailures(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	for i := range 1100 {
		rt.Report(auth.WithClient(t.Context(), "flood-"+strconv.Itoa(i)), "passkey.finish_login", "",
			auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	rt.Report(auth.WithClient(t.Context(), "flood-0"), "totp.verify", "alice", auth.RejectFactor(auth.ReasonFactorInvalid))
	got := f.stored(t, auth.EventFactorRejected)
	if last := got[len(got)-1]; last.User != "alice" {
		t.Fatalf("a failure against alice wasn't recorded after an anonymous flood; last event %+v", last)
	}
}

func TestVaryingTheActionDoesntBypassTheCap(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "198.51.100.1")
	_, p := f.human(t, "alice")
	for i := range 25 {
		f.svc.RecordAccessDenied(ctx, p, "GET /"+strconv.Itoa(i)+"/"+strings.Repeat("x", 500), auth.ReasonScopeMissing)
	}
	got := f.stored(t, auth.EventAccessDenied)
	if len(got) != 10 {
		t.Fatalf("25 denials with different paths wrote %d events, want 10", len(got))
	}
	if len(got[0].Action) > 128 {
		t.Fatalf("Action is %d bytes, want at most 128", len(got[0].Action))
	}
}

func TestFailureFieldsAreCleaned(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "evil\n\x1b[31m\xff"+strings.Repeat("é", 100))
	f.svc.RecordAccessDenied(ctx, auth.Principal{}, "GET /\r\nforged: yes", auth.ReasonCrossOrigin)
	got := f.stored(t, auth.EventAccessDenied)
	if len(got) != 1 {
		t.Fatalf("%d events", len(got))
	}
	for _, s := range []string{got[0].Action, got[0].Client} {
		if len(s) > 128 || strings.ContainsAny(s, "\r\n\x1b") || !utf8Valid(s) {
			t.Fatalf("field not cleaned: %q", s)
		}
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "") == s }

// flakyStore fails RecordEvent while down is set, and for canceled
// contexts.
type flakyStore struct {
	*memstore.Store
	down atomic.Bool
}

func (s *flakyStore) RecordEvent(ctx context.Context, ev auth.Event) error {
	if s.down.Load() {
		return errors.New("database unreachable")
	}
	if err := ctx.Err(); err != nil {
		return err // as a real database driver would
	}
	return s.Store.RecordEvent(ctx, ev)
}

func TestSummariesSurviveCancellationOutagesAndShutdown(t *testing.T) {
	t.Parallel()
	store := &flakyStore{Store: memstore.New()}
	c := &clock{now: t0}
	svc, err := auth.New(store, auth.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	rt := svc.Runtime()
	attacker := auth.WithClient(t.Context(), "198.51.100.1")
	fail := func(ctx context.Context) {
		rt.Report(ctx, "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	count := func() (attempts int) {
		evs, err := svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventFactorRejected}, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			attempts += ev.Count
		}
		return attempts
	}
	for range 15 {
		fail(attacker)
	}
	// The next window starts while the store is down: neither the summary
	// of 5 skipped attempts nor the new attempt is dropped.
	c.Advance(time.Minute)
	store.down.Store(true)
	fail(attacker)
	store.down.Store(false)
	// A request that hangs up doesn't stop the summary either.
	c.Advance(time.Minute)
	canceled, cancel := context.WithCancel(attacker)
	cancel()
	fail(canceled)
	if attempts := count(); attempts != 15+1+1 {
		t.Fatalf("after recovery: %d attempts recorded, want 17", attempts)
	}
	// Shutdown writes what's pending without waiting for another failure.
	for range 12 {
		fail(attacker)
	}
	svc.FlushFailures(t.Context())
	if attempts := count(); attempts != 17+12 {
		t.Fatalf("after FlushFailures: %d attempts recorded, want 29", attempts)
	}
}

func TestEveryEventRecordsTheClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "203.0.113.7")
	_, p, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Limit: 10})
	if err != nil || len(evs) != 2 {
		t.Fatalf("events = %+v, %v", evs, err)
	}
	for _, ev := range evs {
		if ev.Client != "203.0.113.7" {
			t.Fatalf("%s has Client %q", ev.Kind, ev.Client)
		}
	}
	if c := auth.ClientFrom(auth.WithClient(t.Context(), "a\nb"+strings.Repeat("x", 300))); len(c) != 128 || strings.Contains(c, "\n") {
		t.Fatalf("WithClient kept %q", c)
	}
}

func TestAttributedSummariesKeepTheUser(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	// 1,000 failures against alice fill the attributed budget; 1,100 more,
	// each from a new client, are skipped under 1,100 keys. Rotating
	// clients mustn't hide that alice was the target.
	for i := range 2100 {
		rt.Report(auth.WithClient(t.Context(), "c-"+strconv.Itoa(i)), "totp.verify", "alice",
			auth.RejectFactor(auth.ReasonFactorInvalid))
	}
	f.clock.Advance(time.Minute)
	f.svc.FlushFailures(t.Context())
	summaries := 0
	for _, ev := range f.stored(t, auth.EventFactorRejected) {
		if !ev.Until.IsZero() {
			if ev.User != "alice" || ev.Count != 1 {
				t.Fatalf("summary lost its user or count: %+v", ev)
			}
			summaries++
		}
	}
	// The first 1,000 keys get their own summaries; the other 100 get one
	// summary for alice, not an unattributed total.
	rest := f.stored(t, auth.EventFailuresSkipped)
	if summaries != 1000 || len(rest) != 1 || rest[0].User != "alice" || rest[0].Count != 100 {
		t.Fatalf("%d per-key summaries and %+v; want 1,000 and one for alice with Count 100", summaries, rest)
	}
}

func TestObserverSeesEveryAttempt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt := f.svc.Runtime()
	for range 25 {
		rt.Report(auth.WithClient(t.Context(), "198.51.100.1"), "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	seen := 0
	for _, k := range f.events.kinds() {
		if k == auth.EventFactorRejected {
			seen++
		}
	}
	if stored := len(f.stored(t, auth.EventFactorRejected)); seen != 25 || stored != 10 {
		t.Fatalf("observer saw %d attempts and the store has %d events; want 25 and 10", seen, stored)
	}
}

func TestRunWritesSummariesWithoutAnotherFailure(t *testing.T) {
	t.Parallel()
	limits := auth.DefaultFailureLimits()
	limits.Window = 20 * time.Millisecond
	f := &fixture{store: memstore.New()} // the real clock: Run's ticker is real
	svc, err := auth.New(f.store, auth.WithFailureLimits(limits))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { f.svc.Run(ctx); close(done) }()
	for range 15 {
		f.svc.Runtime().Report(auth.WithClient(t.Context(), "x"), "recovery.redeem", "", auth.RejectFactor(auth.ReasonFactorUnknown))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		total := 0
		for _, ev := range f.stored(t, auth.EventFactorRejected) {
			total += ev.Count
		}
		if total == 15 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run wrote %d of 15 attempts", total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestLongOutagesKeepCountsAndSayTheyMerged(t *testing.T) {
	t.Parallel()
	store := &flakyStore{Store: memstore.New()}
	c := &clock{now: t0}
	limits := auth.DefaultFailureLimits()
	limits.PerKey, limits.Summaries = 1, 2 // the queue holds 2*(3*2+2) = 16 events
	svc, err := auth.New(store, auth.WithClock(c.Now), auth.WithFailureLimits(limits))
	if err != nil {
		t.Fatal(err)
	}
	store.down.Store(true)
	attempts := 0
	for w := range 10 {
		for i := range 5 {
			svc.Runtime().Report(auth.WithClient(t.Context(), strconv.Itoa(w*10+i)), "recovery.redeem", "",
				auth.RejectFactor(auth.ReasonFactorUnknown))
			svc.Runtime().Report(auth.WithClient(t.Context(), strconv.Itoa(w*10+i)), "recovery.redeem", "",
				auth.RejectFactor(auth.ReasonFactorUnknown))
			attempts += 2
		}
		c.Advance(time.Minute)
	}
	store.down.Store(false)
	svc.FlushFailures(t.Context())
	evs, err := svc.Events(t.Context(), auth.EventFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	total, merged := 0, false
	for _, ev := range evs {
		total += ev.Count
		merged = merged || ev.Reason == auth.ReasonMerged
	}
	if total != attempts || !merged {
		t.Fatalf("after a 10-minute outage: %d of %d attempts counted, merged event %v", total, attempts, merged)
	}
}

func TestFailureLimitsAreConfigurable(t *testing.T) {
	t.Parallel()
	limits := auth.DefaultFailureLimits()
	limits.UnlimitedPerUser = true
	f := newFixture(t, auth.WithFailureLimits(limits))
	for range 25 {
		f.svc.Runtime().Report(t.Context(), "totp.verify", "alice", auth.RejectFactor(auth.ReasonFactorInvalid))
	}
	if got := f.stored(t, auth.EventFactorRejected); len(got) != 25 {
		t.Fatalf("with UnlimitedPerUser, 25 failures against alice wrote %d events", len(got))
	}
	bad := auth.DefaultFailureLimits()
	bad.Window = 0
	if _, err := auth.New(memstore.New(), auth.WithFailureLimits(bad)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("zero window: err = %v, want ErrInvalidInput", err)
	}
}
