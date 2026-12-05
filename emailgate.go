package auth

import (
	"context"
	"errors"
	"fmt"
)

// CodeEmailUnverified means the account's email address isn't confirmed,
// so it can't create, claim, or delegate to agents yet.
const CodeEmailUnverified ProblemCode = "email_unverified"

// ReasonEmailUnverified is recorded with [EventAccessDenied] when an
// account with an unconfirmed address tries to use agents.
const ReasonEmailUnverified Reason = "email_unverified"

// ErrEmailUnverified means the account has an email address that isn't
// confirmed. A [*Refusal] with [CodeEmailUnverified] matches it.
var ErrEmailUnverified = errors.New("auth: a confirmed email address is required")

// checkEmailGate refuses an account whose email address is unverified,
// for [Service.CreateAgent], [Service.ClaimAgent], and [Service.Delegate]
// from a session that isn't an agent's. An account without an address
// passes, and so does every account in a store that keeps no addresses.
// Any other store error is a server error. An address never goes from
// verified back to unverified, so a delegation from an agent isn't
// checked: its chain started at a session that passed.
func (s *Service) checkEmailGate(ctx context.Context, p Principal, action string) error {
	es, ok := s.store.(EmailStore)
	if !ok || p.IsAgent() || p.User == "" {
		return nil
	}
	r, err := es.EmailByUser(ctx, p.User)
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, errors.ErrUnsupported):
		return nil
	case err != nil:
		return fmt.Errorf("auth: reading the account's email address: %w", err)
	case r.Verified():
		return nil
	}
	s.RecordAccessDenied(ctx, p, action, ReasonEmailUnverified)
	return &Refusal{Code: CodeEmailUnverified, Need: Need{Action: action, Human: true}}
}
