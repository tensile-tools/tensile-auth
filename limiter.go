package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Limiter throttles sign-in and enrolment attempts. The library calls
// Allow before it verifies anything or writes to the store, and Report
// after. It never locks an account on attempts made before sign-in: the
// limiter can only delay them, so it can't be used to lock someone out.
//
// The library ships no implementation, because the right one depends on the
// deployment: a token bucket per client in memory, Valkey, or the database.
type Limiter interface {
	// Allow returns how long to wait before the attempt may proceed. Zero
	// means proceed. An error means the limiter couldn't decide; the
	// library then fails closed with a server error.
	Allow(ctx context.Context, a Attempt) (retryAfter time.Duration, err error)
	// Report records whether the attempt succeeded.
	Report(ctx context.Context, a Attempt, ok bool)
}

// Attempt describes one sign-in or enrolment attempt.
type Attempt struct {
	// Action names the operation, for example "passkey.finish_login".
	Action string
	// Client is the key the application put in the context with
	// [WithClient], such as an IP address or device ID.
	Client string
	// User is set only once the user is identified, for example for a
	// second factor or a step-up. Attempts before sign-in leave it empty,
	// so throttling can't reveal whether an account exists.
	User UserID
	// Target names what an attempt before sign-in aims at, as an opaque key
	// that doesn't say whether an account exists: for example, a hash of a
	// normalized email address. It is empty for most attempts. An attempt
	// with a Target comes from [Runtime.AllowTarget], after the same
	// attempt passed [Runtime.Allow] for its client, so a limiter should
	// count it against the target only.
	Target string
}

// WithLimiter sets the limiter for sign-in and enrolment attempts. Without
// one, New logs a warning, because nothing slows down guessing.
func WithLimiter(l Limiter) Option { return func(s *Service) { s.limiter = l } }

type clientKey struct{}

// WithClient returns a copy of ctx that names the client making the
// request, for the limiter and the audit log. Use a key that an attacker
// can't rotate freely, such as the client IP address. The key is cut to
// 128 bytes of valid UTF-8 without control characters.
func WithClient(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, clientKey{}, cleanField(key))
}

// ClientFrom returns the key set by [WithClient], or "".
func ClientFrom(ctx context.Context) string {
	if k, ok := ctx.Value(clientKey{}).(string); ok {
		return k
	}
	return ""
}

// ErrThrottled means the limiter asked the caller to wait. Use
// [RetryAfter] to read how long.
var ErrThrottled = errors.New("auth: too many attempts")

type throttledError struct{ retryAfter time.Duration }

func (e *throttledError) Error() string {
	return fmt.Sprintf("auth: too many attempts; retry after %v", e.retryAfter)
}

func (*throttledError) Is(target error) bool { return target == ErrThrottled }

// RetryAfter returns how long a throttled caller should wait, or zero if
// err is not ErrThrottled.
func RetryAfter(err error) time.Duration {
	var t *throttledError
	if errors.As(err, &t) {
		return t.retryAfter
	}
	return 0
}

// ErrFactorRejected is returned when a factor doesn't verify: an unknown
// or wrong credential, a bad or reused code, or an expired or reused
// ceremony. Every cause returns the same error, so responses can't reveal
// whether an account exists. Use [ReasonOf] only for logs and metrics.
var ErrFactorRejected = errors.New("auth: factor rejected")

// Reasons a factor was rejected, reported by [ReasonOf].
const (
	ReasonFactorUnknown   Reason = "factor_unknown"
	ReasonFactorInvalid   Reason = "factor_invalid"
	ReasonCeremonyInvalid Reason = "ceremony_invalid"
	ReasonCodeReused      Reason = "code_reused"
	ReasonCloneSuspected  Reason = "clone_suspected"
	ReasonFactorLocked    Reason = "factor_locked"
)

type factorError struct {
	reason Reason
	hint   *Problem
}

// Problem describes the rejection: the generic factor_rejected problem,
// or the hint that [HintFactor] attached.
func (e *factorError) Problem() Problem {
	if e.hint != nil {
		return *e.hint
	}
	return Problem{Status: 401, Code: CodeFactorRejected, Title: "That didn't work", Fix: "Check it and try again, or use another way to sign in."}
}

// HintFactor returns an error like [RejectFactor] that also tells the
// person what to do, through [Describe]. Use it only after the person is
// identified, for example for a second factor or a step-up, never before
// sign-in, where every failure must look the same.
func HintFactor(r Reason, hint Problem) error { return &factorError{reason: r, hint: &hint} }

// Hints that factor packages attach after identification.
const (
	CodeCodeReused   ProblemCode = "code_reused"
	CodeFactorLocked ProblemCode = "factor_locked"
)

// ReasonWrongAccount means a step-up used a credential of another account.
const ReasonWrongAccount Reason = "wrong_account"

func (*factorError) Error() string { return ErrFactorRejected.Error() }

func (*factorError) Is(target error) bool { return target == ErrFactorRejected }

// RejectFactor returns an error that matches [ErrFactorRejected] and
// carries r for [ReasonOf]. Factor packages use it.
func RejectFactor(r Reason) error { return &factorError{reason: r} }

// Runtime gives factor packages the parts of a [Service] they share: the
// clock, the limiter, the observer, and the logger. Applications don't
// need it.
type Runtime struct{ s *Service }

// Runtime returns the service's [Runtime].
func (s *Service) Runtime() Runtime { return Runtime{s: s} }

// HasLimiter reports whether the service has a limiter, so
// authhttp.Mux.Check can refuse to start without one.
func (r Runtime) HasLimiter() bool { return r.s.limiter != nil }

// Require checks p against n with [Service.Require].
func (r Runtime) Require(ctx context.Context, p Principal, n Need) error {
	return r.s.Require(ctx, p, n)
}

// Now returns the service's current time.
func (r Runtime) Now() time.Time { return r.s.now() }

// Brand returns the brand of the service's tokens, for packages that
// issue tokens of their own kinds in the same format.
func (r Runtime) Brand() string { return r.s.brand }

// Logger returns the service's logger.
func (r Runtime) Logger() *slog.Logger { return r.s.log }

// Observe passes ev to the observer only, without writing it to the store.
// Factor packages call it after the store has recorded the event in the
// same transaction as the change.
func (r Runtime) Observe(ctx context.Context, ev Event) { r.s.emit(ctx, ev) }

// Allow asks the limiter whether an attempt may proceed. It returns nil,
// an error matching [ErrThrottled], or a server error if the limiter
// failed. With no limiter, every attempt proceeds.
func (r Runtime) Allow(ctx context.Context, action string, user UserID) error {
	if r.s.limiter == nil {
		return nil
	}
	wait, err := r.s.limiter.Allow(ctx, Attempt{Action: action, Client: ClientFrom(ctx), User: user})
	switch {
	case err != nil:
		return fmt.Errorf("auth: rate limiter: %w", err)
	case wait > 0:
		r.s.recordFailure(ctx, Event{Kind: EventAttemptThrottled, User: user, Action: action})
		return &throttledError{retryAfter: wait}
	}
	return nil
}

// AllowTarget asks the limiter whether an attempt before sign-in may
// proceed against target, an opaque key that doesn't reveal whether an
// account exists. Call it after [Runtime.Allow] for the client. It
// returns nil, an error matching [ErrThrottled], or a server error if the
// limiter failed, and records throttled attempts as Allow does.
func (r Runtime) AllowTarget(ctx context.Context, action, target string) error {
	if r.s.limiter == nil {
		return nil
	}
	wait, err := r.s.limiter.Allow(ctx, Attempt{Action: action, Client: ClientFrom(ctx), Target: target})
	switch {
	case err != nil:
		return fmt.Errorf("auth: rate limiter: %w", err)
	case wait > 0:
		r.s.recordFailure(ctx, Event{Kind: EventAttemptThrottled, Action: action})
		return &throttledError{retryAfter: wait}
	}
	return nil
}

// Report tells the limiter how an attempt ended, and records a
// factor_rejected event when err matches [ErrFactorRejected]. Other errors
// are server errors, not failed attempts, and aren't recorded.
func (r Runtime) Report(ctx context.Context, action string, user UserID, err error) {
	if r.s.limiter != nil {
		r.s.limiter.Report(ctx, Attempt{Action: action, Client: ClientFrom(ctx), User: user}, err == nil)
	}
	if errors.Is(err, ErrFactorRejected) {
		r.s.recordFailure(ctx, Event{Kind: EventFactorRejected, User: user, Action: action, Reason: ReasonOf(err)})
	}
}
