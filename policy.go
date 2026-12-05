package auth

import (
	"fmt"
	"time"
)

// Policy sets session lifetimes and delegation limits. Every session has
// both an idle timeout and an absolute maximum; there is no mode that turns
// either off.
type Policy struct {
	// HumanIdle ends a human session after this long without use.
	HumanIdle time.Duration
	// HumanMax ends a human session this long after it starts, no matter how
	// often it is used.
	HumanMax time.Duration
	// AgentIdle ends an agent session after this long without use.
	AgentIdle time.Duration
	// AgentMax is the longest an agent session can live. A delegated session
	// also never outlives its parent.
	AgentMax time.Duration
	// MaxDepth caps the delegation chain. A human session has depth 0, an
	// agent it delegates to has depth 1, and so on.
	MaxDepth int
	// RotateGrace is how long a rotated-out token keeps working, to cover
	// requests already in flight. Presenting it after the window counts as
	// reuse and revokes the whole session tree.
	RotateGrace time.Duration

	// PATDefault is the lifetime of a personal access token created with a
	// zero TTL. Zero means 30 days.
	PATDefault time.Duration
	// PATMax is the longest a personal access token can live. Zero means
	// 366 days.
	PATMax time.Duration
	// PATIdle ends a personal access token after this long without use.
	// Zero means 90 days.
	PATIdle time.Duration
	// OAuthMax is the longest an OAuth grant can live: its refresh token,
	// or its access token when the client gets no refresh token. Zero
	// means 366 days.
	OAuthMax time.Duration
	// OAuthIdle ends an OAuth grant after this long without use or
	// refresh. Zero means 90 days.
	OAuthIdle time.Duration
}

// Defaults for the token lifetimes in [Policy].
const (
	defaultPATDefault = 30 * 24 * time.Hour
	defaultPATMax     = 366 * 24 * time.Hour
	defaultPATIdle    = 90 * 24 * time.Hour
	defaultOAuthMax   = 366 * 24 * time.Hour
	defaultOAuthIdle  = 90 * 24 * time.Hour
)

// withDefaults returns p with zero token lifetimes set to their defaults.
func (p Policy) withDefaults() Policy {
	set := func(d *time.Duration, def time.Duration) {
		if *d == 0 {
			*d = def
		}
	}
	set(&p.PATDefault, defaultPATDefault)
	set(&p.PATMax, defaultPATMax)
	set(&p.PATIdle, defaultPATIdle)
	set(&p.OAuthMax, defaultOAuthMax)
	set(&p.OAuthIdle, defaultOAuthIdle)
	return p
}

// DefaultPolicy returns the defaults: human sessions idle out after 14 days
// and end after 90, agent sessions idle out after 15 minutes and end after 8
// hours, delegation is capped at depth 4, and rotation grace is 10 seconds.
//
// The human defaults suit a developer tool on personal devices, and they
// are longer than the NIST SP 800-63B-4 reauthentication limits for AAL2
// (24 hours, and 1 hour idle). Sensitive actions don't depend on session
// age: they need proofs at most 5 minutes old or a session that
// authenticated within 10 minutes. To meet AAL2 reauthentication, set
// HumanIdle to 1 hour and HumanMax to 24 hours. See
// docs/security/asvs-5.0.md.
//
// Personal access tokens default to 30 days, live at most 366 days, and
// end after 90 days without use. OAuth grants live at most 366 days and
// end after 90 days without use.
func DefaultPolicy() Policy {
	return Policy{
		HumanIdle:   14 * 24 * time.Hour,
		HumanMax:    90 * 24 * time.Hour,
		AgentIdle:   15 * time.Minute,
		AgentMax:    8 * time.Hour,
		MaxDepth:    4,
		RotateGrace: 10 * time.Second,
	}
}

const maxDepthLimit = 16

func (p Policy) validate() error {
	switch {
	case p.HumanIdle <= 0 || p.HumanMax <= 0 || p.AgentIdle <= 0 || p.AgentMax <= 0:
		return fmt.Errorf("%w: policy durations must be positive", ErrInvalidInput)
	case p.HumanIdle > p.HumanMax || p.AgentIdle > p.AgentMax:
		return fmt.Errorf("%w: idle timeout must not exceed maximum lifetime", ErrInvalidInput)
	case p.MaxDepth < 1 || p.MaxDepth > maxDepthLimit:
		return fmt.Errorf("%w: MaxDepth must be 1 to %d", ErrInvalidInput, maxDepthLimit)
	case p.RotateGrace < 0 || p.RotateGrace > time.Minute:
		return fmt.Errorf("%w: RotateGrace must be 0 to 1 minute", ErrInvalidInput)
	}
	return p.validateTokens()
}

func (p Policy) validateTokens() error {
	switch {
	case p.PATDefault < 0 || p.PATMax < 0 || p.PATIdle < 0 || p.OAuthMax < 0 || p.OAuthIdle < 0:
		return fmt.Errorf("%w: token lifetimes must not be negative", ErrInvalidInput)
	case p.PATDefault > p.PATMax:
		return fmt.Errorf("%w: PATDefault must not exceed PATMax", ErrInvalidInput)
	}
	return nil
}
