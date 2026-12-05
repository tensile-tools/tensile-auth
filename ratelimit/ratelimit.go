// Package ratelimit is a ready-made [auth.Limiter]. It applies [Rules] to
// every sign-in and enrollment attempt and keeps its counters in a
// [Backend]:
//
//   - [NewMemory] keeps them in the process, for one server.
//   - redislimit keeps them in Redis or Valkey, through go-redis/redis_rate.
//   - pgstore.NewRateLimits keeps them in PostgreSQL.
//
// Every backend uses the same algorithm, GCRA (the generic cell rate
// algorithm), so a [Limit] means the same thing on each: Burst attempts at
// once, then Rate attempts per Period. The shared backends read the time
// from the server, so every node agrees.
//
// Limits before sign-in key on the client, so an attacker can delay their
// own attempts but can't lock anyone else out. A flow that can be guessed,
// such as a password sign-in, also limits each target, such as an email
// address: the target key doesn't reveal whether an account exists, and
// counts the same either way. Limits on an identified user apply only
// once the user is known, for example to a second factor or a step-up.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	auth "tensile.tools/auth"
)

// Limit allows Burst attempts at once, then Rate attempts per Period. The
// zero Limit allows everything.
type Limit struct {
	Rate   int
	Period time.Duration
	Burst  int
}

// PerMinute returns a Limit of rate attempts per minute, with a burst of
// the same size.
func PerMinute(rate int) Limit { return Limit{Rate: rate, Period: time.Minute, Burst: rate} }

// IsZero reports whether l allows everything.
func (l Limit) IsZero() bool { return l == Limit{} }

// Interval returns the time between attempts at the sustained rate.
func (l Limit) Interval() time.Duration { return l.Period / time.Duration(l.Rate) }

func (l Limit) validate() error {
	if l.IsZero() {
		return nil
	}
	if l.Rate <= 0 || l.Period <= 0 || l.Burst <= 0 || l.Interval() <= 0 {
		return fmt.Errorf("ratelimit: invalid limit %+v: Rate, Period, and Burst must be positive", l)
	}
	return nil
}

// Rule limits one action.
type Rule struct {
	// PerClient limits the attempts of one client, the key the application
	// set with auth.WithClient.
	PerClient Limit
	// PerUser limits attempts against one identified user, across every
	// client. It never applies before sign-in, when the user isn't known.
	PerUser Limit
	// PerTarget limits attempts against one target, such as a hashed email
	// address, across every client. It applies only to attempts with
	// auth.Attempt.Target set, and such attempts count against PerTarget
	// only, so a flow that checks both its client and its target doesn't
	// count the client twice.
	PerTarget Limit
}

// Rules says how to limit each action.
type Rules struct {
	// Default applies to actions not in Actions.
	Default Rule
	// Actions overrides Default for some actions, by name, for example
	// passkey.ActionFinishLogin.
	Actions map[string]Rule
}

// DefaultRules allows each client 10 attempts per minute for each action,
// and 10 attempts per minute against each identified user, both with a
// burst of 10. The password package's actions get their own rules:
//
//   - password.sign_in: 10 a minute for each client, and for each target
//     a burst of 10, then 20 an hour.
//   - password.sign_up and password.forgot: for each client a burst of 5,
//     then 5 an hour, and for each target a burst of 3, then 3 an hour.
//   - password.add, password.change_email, and password.resend: 10 a
//     minute for each client, for each target a burst of 3, then 3 an
//     hour, and for each user a burst of 5, then 5 an hour.
//   - password.verify and password.change: 10 a minute for each client
//     and for each user.
//   - password.reset and password.confirm: 10 a minute for each client,
//     and for each device that types a code a burst of 10, then 10 an
//     hour. A typed code also dies after 5 wrong guesses.
//   - oauth.register, dynamic client registration: for each client a
//     burst of 5, then 5 an hour.
//   - agent.register, agent self-signup: for each client a burst of 5,
//     then 5 an hour.
func DefaultRules() Rules {
	hourly := func(rate, burst int) Limit { return Limit{Rate: rate, Period: time.Hour, Burst: burst} }
	mail := Rule{PerClient: PerMinute(10), PerTarget: hourly(3, 3), PerUser: hourly(5, 5)}
	start := Rule{PerClient: hourly(5, 5), PerTarget: hourly(3, 3)}
	identified := Rule{PerClient: PerMinute(10), PerUser: PerMinute(10)}
	code := Rule{PerClient: PerMinute(10), PerTarget: hourly(10, 10)}
	return Rules{
		Default: Rule{PerClient: PerMinute(10), PerUser: PerMinute(10)},
		Actions: map[string]Rule{
			"password.sign_in":      {PerClient: PerMinute(10), PerTarget: hourly(20, 10)},
			"password.sign_up":      start,
			"password.forgot":       start,
			"password.add":          mail,
			"password.change_email": mail,
			"password.resend":       mail,
			"password.verify":       identified,
			"password.change":       identified,
			"password.reset":        code,
			"password.confirm":      code,
			"oauth.register":        {PerClient: hourly(5, 5)},
			"agent.register":        {PerClient: hourly(5, 5)},
		},
	}
}

func (r Rules) validate() error {
	rules := []Rule{r.Default}
	for _, rule := range r.Actions {
		rules = append(rules, rule)
	}
	for _, rule := range rules {
		if err := errors.Join(rule.PerClient.validate(), rule.PerUser.validate(), rule.PerTarget.validate()); err != nil {
			return err
		}
	}
	return nil
}

func (r Rules) rule(action string) Rule {
	if rule, ok := r.Actions[action]; ok {
		return rule
	}
	return r.Default
}

// Backend stores the counters for a [Limiter].
type Backend interface {
	// Allow counts one attempt for key under l and returns zero if it may
	// proceed, or how long to wait. l is never zero.
	Allow(ctx context.Context, key string, l Limit) (retryAfter time.Duration, err error)
}

// Limiter implements [auth.Limiter]. It is safe for concurrent use.
type Limiter struct {
	backend Backend
	rules   Rules
}

var _ auth.Limiter = (*Limiter)(nil)

// New returns a Limiter that applies rules with counters in backend.
func New(backend Backend, rules Rules) (*Limiter, error) {
	if backend == nil {
		return nil, errors.New("ratelimit: nil backend")
	}
	if err := rules.validate(); err != nil {
		return nil, err
	}
	return &Limiter{backend: backend, rules: rules}, nil
}

// Allow implements [auth.Limiter]. It counts the attempt against the
// client and, once the user is identified, against the user, and returns
// the longer wait. An attempt with a Target counts against the target
// only. A backend error is returned, and the library then fails closed.
func (l *Limiter) Allow(ctx context.Context, a auth.Attempt) (time.Duration, error) {
	rule := l.rules.rule(a.Action)
	if a.Target != "" {
		if rule.PerTarget.IsZero() {
			return 0, nil
		}
		return l.backend.Allow(ctx, key(targetScope, a.Action, a.Target), rule.PerTarget)
	}
	var wait time.Duration
	if !rule.PerClient.IsZero() {
		d, err := l.backend.Allow(ctx, key(clientScope, a.Action, a.Client), rule.PerClient)
		if err != nil {
			return 0, err
		}
		wait = max(wait, d)
	}
	if a.User != "" && !rule.PerUser.IsZero() {
		d, err := l.backend.Allow(ctx, key(userScope, a.Action, string(a.User)), rule.PerUser)
		if err != nil {
			return 0, err
		}
		wait = max(wait, d)
	}
	return wait, nil
}

// Report implements [auth.Limiter]. Every attempt already counted in
// Allow, so it does nothing.
func (*Limiter) Report(context.Context, auth.Attempt, bool) {}

// Key scopes. The memory backend keeps user and target counters apart by
// this prefix.
const (
	clientScope = "client"
	userScope   = "user"
	targetScope = "target"
)

// sep joins the parts of a key. It is the ASCII unit separator, a control
// character that none of the parts contain: actions are constants,
// clients are cleaned by auth.WithClient, user IDs are validated, and
// targets are hexadecimal. It isn't NUL, which PostgreSQL refuses in text.
const sep = "\x1f"

// key names a counter.
func key(scope, action, id string) string { return scope + sep + action + sep + id }
