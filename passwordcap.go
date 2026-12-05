package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Actions recorded when [Service.StepUp] or [Service.Elevate] refuses a
// password proof on a strong account.
const (
	actionStepUp  = "step_up"
	actionElevate = "elevate"
)

// capPassword returns p as a need sees it under the password cap: a
// password counts as a fresh factor only while it is the strongest factor
// the account has. When p's strongest method is a password and the account
// is strong, the result drops [MethodPassword], and also drops
// AuthenticatedAt unless a recovery code remains, so the session is never
// fresh. A store error is returned, so the check fails closed.
func (s *Service) capPassword(ctx context.Context, p Principal) (Principal, error) {
	if !passwordIsStrongest(p.Methods) || p.Assurance() == AssuranceNone {
		return p, nil
	}
	strong, err := s.strongAccount(ctx, p.User)
	if err != nil {
		return Principal{}, err
	}
	if !strong {
		return p, nil
	}
	p.Methods = slices.DeleteFunc(slices.Clone(p.Methods), func(m Method) bool { return m == MethodPassword })
	if !slices.Contains(p.Methods, MethodRecovery) {
		p.AuthenticatedAt = time.Time{}
	}
	return p, nil
}

// passwordIsStrongest reports whether methods hold [MethodPassword] and
// none of the factors that outrank it.
func passwordIsStrongest(methods []Method) bool {
	if !slices.Contains(methods, MethodPassword) {
		return false
	}
	return !slices.ContainsFunc(methods, func(m Method) bool {
		return m == MethodPasskey || m == MethodTOTP || m == MethodExternal
	})
}

// strongAccount reports whether u has a passkey credential or a confirmed
// TOTP factor, even a locked one. A store that isn't a [FactorStore] holds
// no factors, so no account in it is strong.
func (s *Service) strongAccount(ctx context.Context, u UserID) (bool, error) {
	fs, ok := s.store.(FactorStore)
	if !ok || u == "" {
		return false, nil
	}
	creds, err := fs.ListCredentials(ctx, u)
	if err != nil {
		return false, fmt.Errorf("auth: listing passkeys for the password cap: %w", err)
	}
	if len(creds) > 0 {
		return true, nil
	}
	t, err := fs.TOTP(ctx, u)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("auth: reading TOTP for the password cap: %w", err)
	}
	return !t.ConfirmedAt.IsZero(), nil
}

// refusePasswordProofs returns a [*Refusal] with
// [CodeStrongerFactorRequired] when every proof is a password and p's
// account is strong, and records the refusal. action is actionStepUp or
// actionElevate.
func (s *Service) refusePasswordProofs(ctx context.Context, p Principal, action string, proofs []Proof) error {
	if len(proofs) == 0 || slices.ContainsFunc(proofs, func(pr Proof) bool { return pr.Method != MethodPassword }) {
		return nil
	}
	strong, err := s.strongAccount(ctx, p.User)
	if err != nil || !strong {
		return err
	}
	n := Need{Action: action, Assurance: AssuranceSingle, Human: true}
	s.RecordAccessDenied(ctx, p, action, ReasonWeakFactor)
	return &Refusal{Code: CodeStrongerFactorRequired, Need: n, SatisfyWith: s.satisfyWith(ctx, p, n)}
}
