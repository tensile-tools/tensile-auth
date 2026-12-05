package auth

import (
	"context"
	"errors"
	"fmt"
)

// RecoveryGate holds full sessions until an account can recover. See
// [WithRecoveryGate].
type RecoveryGate struct {
	// RequireCodes counts only confirmed recovery codes as a recovery
	// path. Otherwise two second factors count too, for example two
	// passkeys, or a passkey and TOTP.
	RequireCodes bool
}

// WithRecoveryGate refuses every need at [AssuranceMulti] for a human
// principal whose account doesn't have both a second factor (a passkey,
// or a confirmed TOTP factor that isn't locked) and a confirmed recovery
// path: unused recovery codes that the person typed back after they were
// generated, or, unless g.RequireCodes, two second factors. Forcing a
// second factor before a recovery path is in place locks people out, so
// the gate holds the full session, not the sign-in: a session can still
// enroll factors and generate recovery codes, which need less. The
// refusal has [CodeSetupIncomplete]. The preset package sets it for
// strict@1 and passkey-only@1.
func WithRecoveryGate(g RecoveryGate) Option {
	return func(s *Service) { s.recoveryGate = &g }
}

// CodeSetupIncomplete means a need at AssuranceMulti was refused under a
// [RecoveryGate], because the account has no second factor or no
// confirmed recovery path yet.
const CodeSetupIncomplete ProblemCode = "setup_incomplete"

// ReasonSetupIncomplete is recorded with [EventAccessDenied] for refusals
// with [CodeSetupIncomplete].
const ReasonSetupIncomplete Reason = "setup_incomplete"

// EventRecoveryCodesConfirmed records that a person typed back one of
// their unused recovery codes, which proves they saved the set. A later
// [EventRecoveryCodesCreated] voids it.
const EventRecoveryCodesConfirmed EventKind = "recovery_codes_confirmed"

// Setup is what an account has toward a full session under a
// [RecoveryGate], and toward the offers of a preset.
type Setup struct {
	// Passkeys is how many passkeys the account has.
	Passkeys int `json:"passkeys"`
	// TOTP is true for a confirmed TOTP factor that isn't locked.
	TOTP bool `json:"totp"`
	// RecoveryCodes is how many unused recovery codes the account has.
	RecoveryCodes int `json:"recovery_codes"`
	// RecoveryConfirmed is true when the person typed back one of the
	// current set's codes.
	RecoveryConfirmed bool `json:"recovery_confirmed"`
}

// SecondFactor reports whether the account has a passkey or a usable
// TOTP factor.
func (s Setup) SecondFactor() bool { return s.Passkeys > 0 || s.TOTP }

// RecoveryPath reports whether the account can recover: confirmed unused
// recovery codes, or, unless requireCodes, two second factors.
func (s Setup) RecoveryPath(requireCodes bool) bool {
	if s.RecoveryCodes > 0 && s.RecoveryConfirmed {
		return true
	}
	factors := s.Passkeys
	if s.TOTP {
		factors++
	}
	return !requireCodes && factors >= 2
}

// Complete reports whether s meets g.
func (g RecoveryGate) Complete(s Setup) bool {
	return s.SecondFactor() && s.RecoveryPath(g.RequireCodes)
}

// Setup reads what u's account has toward a full session. A store that
// isn't a [FactorStore] holds no factors.
func (s *Service) Setup(ctx context.Context, u UserID) (Setup, error) {
	var out Setup
	fs, ok := s.store.(FactorStore)
	if !ok || u == "" {
		return out, nil
	}
	creds, err := fs.ListCredentials(ctx, u)
	if err != nil {
		return out, fmt.Errorf("auth: listing passkeys: %w", err)
	}
	out.Passkeys = len(creds)
	t, err := fs.TOTP(ctx, u)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return out, fmt.Errorf("auth: reading TOTP: %w", err)
	default:
		out.TOTP = !t.ConfirmedAt.IsZero() && t.DisabledAt.IsZero()
	}
	if out.RecoveryCodes, err = fs.CountRecoveryCodes(ctx, u); err != nil {
		return out, fmt.Errorf("auth: counting recovery codes: %w", err)
	}
	if out.RecoveryCodes == 0 {
		return out, nil
	}
	evs, err := s.store.ListEvents(ctx, EventFilter{
		User: u, Kinds: []EventKind{EventRecoveryCodesCreated, EventRecoveryCodesConfirmed}, Descending: true, Limit: 1,
	})
	if err != nil {
		return out, fmt.Errorf("auth: reading recovery code events: %w", err)
	}
	out.RecoveryConfirmed = len(evs) == 1 && evs[0].Kind == EventRecoveryCodesConfirmed
	return out, nil
}

// checkGate returns a [CodeSetupIncomplete] refusal when a recovery gate
// is set, n needs AssuranceMulti, and p's account hasn't completed it, or
// a store error, so the gate fails closed.
func (s *Service) checkGate(ctx context.Context, p Principal, n Need) error {
	if s.recoveryGate == nil || n.Assurance < AssuranceMulti || p.IsAgent() || p.User == "" {
		return nil
	}
	setup, err := s.Setup(ctx, p.User)
	if err != nil {
		return err
	}
	if s.recoveryGate.Complete(setup) {
		return nil
	}
	return &Refusal{Code: CodeSetupIncomplete, Need: n}
}
