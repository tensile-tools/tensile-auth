package ratelimit_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/ratelimit/limittest"
	"tensile.tools/auth/recovery"
)

func TestMemoryConformance(t *testing.T) {
	t.Parallel()
	limittest.Run(t, func(*testing.T) ratelimit.Backend { return ratelimit.NewMemory() })
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newLimiter(t *testing.T, rules ratelimit.Rules) (*ratelimit.Limiter, *clock) {
	t.Helper()
	c := &clock{now: time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)}
	lim, err := ratelimit.New(ratelimit.NewMemory(ratelimit.WithMemoryClock(c.Now)), rules)
	if err != nil {
		t.Fatal(err)
	}
	return lim, c
}

func allow(t *testing.T, l *ratelimit.Limiter, a auth.Attempt) time.Duration {
	t.Helper()
	d, err := l.Allow(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDefaultRulesThrottleEachClient(t *testing.T) {
	t.Parallel()
	lim, c := newLimiter(t, ratelimit.DefaultRules())
	attacker := auth.Attempt{Action: recovery.ActionRedeem, Client: "198.51.100.1"}
	for i := range 10 {
		if d := allow(t, lim, attacker); d != 0 {
			t.Fatalf("attempt %d waited %v", i+1, d)
		}
	}
	if d := allow(t, lim, attacker); d != 6*time.Second {
		t.Fatalf("11th attempt: retry after %v, want 6s", d)
	}
	// Another client, and another action, aren't affected.
	if d := allow(t, lim, auth.Attempt{Action: recovery.ActionRedeem, Client: "198.51.100.2"}); d != 0 {
		t.Fatalf("another client waited %v", d)
	}
	if d := allow(t, lim, auth.Attempt{Action: "passkey.finish_login", Client: "198.51.100.1"}); d != 0 {
		t.Fatalf("another action waited %v", d)
	}
	c.Advance(6 * time.Second)
	if d := allow(t, lim, attacker); d != 0 {
		t.Fatalf("after the wait: %v", d)
	}
}

func TestUserLimitsApplyAcrossClients(t *testing.T) {
	t.Parallel()
	lim, _ := newLimiter(t, ratelimit.DefaultRules())
	for i := range 10 {
		a := auth.Attempt{Action: "totp.verify", Client: "c" + strconv.Itoa(i), User: "alice"}
		if d := allow(t, lim, a); d != 0 {
			t.Fatalf("attempt %d waited %v", i+1, d)
		}
	}
	// A distributed attack on alice is slowed, though each client is new.
	if d := allow(t, lim, auth.Attempt{Action: "totp.verify", Client: "fresh", User: "alice"}); d == 0 {
		t.Fatal("the 11th attempt against alice from a new client wasn't throttled")
	}
	// Before sign-in there is no user, so nobody can be locked out.
	if d := allow(t, lim, auth.Attempt{Action: "totp.verify", Client: "fresh-2"}); d != 0 {
		t.Fatalf("an unidentified attempt waited %v", d)
	}
}

func TestActionRulesOverrideTheDefault(t *testing.T) {
	t.Parallel()
	rules := ratelimit.DefaultRules()
	rules.Actions = map[string]ratelimit.Rule{
		recovery.ActionRedeem: {PerClient: ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 2}},
		"passkey.begin_login": {}, // no limit
	}
	lim, _ := newLimiter(t, rules)
	redeem := auth.Attempt{Action: recovery.ActionRedeem, Client: "x"}
	allow(t, lim, redeem)
	allow(t, lim, redeem)
	if d := allow(t, lim, redeem); d <= 59*time.Minute {
		t.Fatalf("third redeem: %v, want about 1h", d)
	}
	for range 100 {
		if d := allow(t, lim, auth.Attempt{Action: "passkey.begin_login", Client: "x"}); d != 0 {
			t.Fatalf("an unlimited action waited %v", d)
		}
	}
}

func TestInvalidRulesAreRejected(t *testing.T) {
	t.Parallel()
	for _, l := range []ratelimit.Limit{{Rate: 1, Period: time.Minute}, {Rate: 0, Period: time.Minute, Burst: 1}, {Rate: 1, Burst: 1}} {
		if _, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.Rules{Default: ratelimit.Rule{PerClient: l}}); err == nil {
			t.Errorf("limit %+v was accepted", l)
		}
	}
	if _, err := ratelimit.New(nil, ratelimit.DefaultRules()); err == nil {
		t.Error("a nil backend was accepted")
	}
}

type brokenBackend struct{}

func (brokenBackend) Allow(context.Context, string, ratelimit.Limit) (time.Duration, error) {
	return 0, errors.New("valkey down")
}

func TestBackendOutagesFailClosed(t *testing.T) {
	t.Parallel()
	lim, err := ratelimit.New(brokenBackend{}, ratelimit.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(memstore.New(), auth.WithLimiter(lim))
	if err != nil {
		t.Fatal(err)
	}
	codes, err := recovery.New(svc, memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = codes.Redeem(t.Context(), "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
	if err == nil || errors.Is(err, auth.ErrFactorRejected) || errors.Is(err, auth.ErrThrottled) {
		t.Fatalf("redeem with the limiter down: %v, want a server error", err)
	}
}

func TestThrottledSignInsReachTheCaller(t *testing.T) {
	t.Parallel()
	lim, _ := newLimiter(t, ratelimit.DefaultRules())
	store := memstore.New()
	svc, err := auth.New(store, auth.WithLimiter(lim))
	if err != nil {
		t.Fatal(err)
	}
	codes, err := recovery.New(svc, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithClient(t.Context(), "198.51.100.1")
	for range 10 {
		if _, _, err = codes.Redeem(ctx, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"); !errors.Is(err, auth.ErrFactorRejected) {
			t.Fatalf("redeem: %v", err)
		}
	}
	_, _, err = codes.Redeem(ctx, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
	if !errors.Is(err, auth.ErrThrottled) || auth.RetryAfter(err) != 6*time.Second {
		t.Fatalf("11th redeem: %v (retry %v), want ErrThrottled after 6s", err, auth.RetryAfter(err))
	}
}

func TestMemoryCountersAreBounded(t *testing.T) {
	t.Parallel()
	m := ratelimit.NewMemory(ratelimit.WithMemoryKeys(100))
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	for i := range 150 {
		if _, err := m.Allow(t.Context(), strconv.Itoa(i), l); err != nil {
			t.Fatal(err)
		}
	}
	if n := m.Len(); n != 100 {
		t.Fatalf("memory holds %d counters, want 100", n)
	}
	// A new client gets its own counter even when the table is full, so
	// filling it can't throttle anyone else.
	if d, err := m.Allow(t.Context(), "new-client", l); err != nil || d != 0 {
		t.Fatalf("a new client after the table filled waited %v (%v)", d, err)
	}
}

func TestMemoryEvictsTheLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	m := ratelimit.NewMemory(ratelimit.WithMemoryKeys(100))
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	allowKey := func(k string) time.Duration {
		d, err := m.Allow(t.Context(), k, l)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	allowKey("attacker")
	for i := range 99 {
		allowKey(strconv.Itoa(i))
	}
	// Retrying keeps the attacker's counter recent, so new keys evict
	// others first and the attacker stays throttled.
	if allowKey("attacker") == 0 {
		t.Fatal("the attacker wasn't throttled")
	}
	allowKey("newcomer")
	if allowKey("attacker") == 0 {
		t.Fatal("a new key evicted the attacker's recent counter")
	}
}

func TestMemoryLimitsDontShareCounters(t *testing.T) {
	t.Parallel()
	m := ratelimit.NewMemory()
	strict := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	loose := ratelimit.PerMinute(100)
	if d, err := m.Allow(t.Context(), "k", strict); err != nil || d != 0 {
		t.Fatalf("first: %v, %v", d, err)
	}
	if d, err := m.Allow(t.Context(), "k", loose); err != nil || d != 0 {
		t.Fatalf("another limit on the same key: %v, %v", d, err)
	}
	// Using another limit didn't reset the strict counter.
	if d, err := m.Allow(t.Context(), "k", strict); err != nil || d == 0 {
		t.Fatalf("the strict counter was reset: %v, %v", d, err)
	}
}

func TestClientChurnCantEvictUserCounters(t *testing.T) {
	t.Parallel()
	lim, err := ratelimit.New(ratelimit.NewMemory(ratelimit.WithMemoryKeys(100)), ratelimit.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	// Ten attempts against alice exhaust her per-user burst.
	for i := range 10 {
		allow(t, lim, auth.Attempt{Action: "totp.verify", Client: "c" + strconv.Itoa(i), User: "alice"})
	}
	// An attacker floods the client table with new keys...
	for i := range 1000 {
		allow(t, lim, auth.Attempt{Action: "passkey.begin_login", Client: "flood-" + strconv.Itoa(i)})
	}
	// ...but alice's counter survives.
	if d := allow(t, lim, auth.Attempt{Action: "totp.verify", Client: "fresh", User: "alice"}); d == 0 {
		t.Fatal("client churn evicted the per-user counter for alice")
	}
}

func TestTargetLimitsApplyAcrossClients(t *testing.T) {
	t.Parallel()
	lim, c := newLimiter(t, ratelimit.DefaultRules())
	target := func(client string) auth.Attempt {
		return auth.Attempt{Action: "password.sign_in", Client: client, Target: "0123abcd"}
	}
	for i := range 10 {
		if d := allow(t, lim, target("c"+strconv.Itoa(i))); d != 0 {
			t.Fatalf("attempt %d against the target waited %v", i+1, d)
		}
	}
	// A distributed attack on one address is slowed, though each client
	// is new.
	if d := allow(t, lim, target("fresh")); d != 3*time.Minute {
		t.Fatalf("the 11th attempt against the target: retry after %v, want 3m", d)
	}
	// Target attempts don't count against the client, and another target
	// isn't affected.
	for i := range 10 {
		if d := allow(t, lim, auth.Attempt{Action: "password.sign_in", Client: "c0"}); d != 0 {
			t.Fatalf("client attempt %d after target attempts waited %v", i+1, d)
		}
	}
	if d := allow(t, lim, auth.Attempt{Action: "password.sign_in", Client: "c1", Target: "ffff"}); d != 0 {
		t.Fatalf("another target waited %v", d)
	}
	c.Advance(3 * time.Minute)
	if d := allow(t, lim, target("fresh")); d != 0 {
		t.Fatalf("after the wait: %v", d)
	}
	// An action without a target limit lets targeted attempts through.
	for range 50 {
		if d := allow(t, lim, auth.Attempt{Action: "passkey.finish_login", Client: "x", Target: "0123abcd"}); d != 0 {
			t.Fatalf("a targeted attempt on an action without PerTarget waited %v", d)
		}
	}
}

func TestDefaultRulesCoverPasswordActions(t *testing.T) {
	t.Parallel()
	rules := ratelimit.DefaultRules()
	hourly := func(rate, burst int) ratelimit.Limit {
		return ratelimit.Limit{Rate: rate, Period: time.Hour, Burst: burst}
	}
	want := map[string]ratelimit.Rule{
		"password.sign_in":      {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(20, 10)},
		"password.sign_up":      {PerClient: hourly(5, 5), PerTarget: hourly(3, 3)},
		"password.forgot":       {PerClient: hourly(5, 5), PerTarget: hourly(3, 3)},
		"password.add":          {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(3, 3), PerUser: hourly(5, 5)},
		"password.change_email": {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(3, 3), PerUser: hourly(5, 5)},
		"password.resend":       {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(3, 3), PerUser: hourly(5, 5)},
		"password.verify":       {PerClient: ratelimit.PerMinute(10), PerUser: ratelimit.PerMinute(10)},
		"password.change":       {PerClient: ratelimit.PerMinute(10), PerUser: ratelimit.PerMinute(10)},
		"password.reset":        {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(10, 10)},
		"password.confirm":      {PerClient: ratelimit.PerMinute(10), PerTarget: hourly(10, 10)},
		"oauth.register":        {PerClient: hourly(5, 5)},
		"agent.register":        {PerClient: hourly(5, 5)},
	}
	if len(rules.Actions) != len(want) {
		t.Fatalf("DefaultRules has %d actions, want %d", len(rules.Actions), len(want))
	}
	for action, w := range want {
		if got, ok := rules.Actions[action]; !ok || got != w {
			t.Errorf("%s: rule %+v, want %+v", action, got, w)
		}
	}
}
