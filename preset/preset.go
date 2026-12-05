// Package preset gives a complete, explicit configuration in one line.
//
//	p := preset.MustGet(preset.Standard) // "standard@1"
//	svc, err := auth.New(store, p.ServiceOptions(auth.WithLimiter(limiter), auth.WithAuditKey(auditKey))...)
//	cfg, err := p.PasswordConfig(password.Config{Mailer: mailer, NewUser: newUser})
//	pw, err := password.New(svc, store, cfg)
//
// A preset has a versioned name, and its expansion never changes once
// released: a later change ships as standard@2, and standard@1 stays.
// Each preset states the OWASP ASVS 5.0 level it reaches, the Level 2
// requirements it misses, and the library's recorded deviations that
// apply to it, as data. [Preset.Describe] prints the expansion in plain
// words, and cmd/tensile-auth-preset prints it from a shell.
//
// The package renders nothing: [Preset.ShouldOffer] tells the
// application when to offer a passkey, a second factor, or recovery
// codes, and the application draws the prompt.
package preset

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// Name is a preset's versioned name, for example "standard@1".
type Name string

// The released presets.
const (
	// Consumer is for consumer apps: verify later, 8 characters with the
	// breached-password check required, an optional second factor, and
	// 30-day sessions. ASVS Level 1.
	Consumer Name = "consumer@1"
	// Standard is the default: verify first, 15 characters, a passkey
	// offered after the first sign-in, and 14-day sessions. ASVS Level 1,
	// and Level 2 except 6.3.3.
	Standard Name = "standard@1"
	// Strict requires a second factor and a confirmed recovery path
	// before a full session, and has 24-hour sessions. ASVS Level 2.
	Strict Name = "strict@1"
	// PasskeyOnly has no passwords, requires confirmed recovery codes,
	// and nudges for a second passkey. ASVS Level 2.
	PasskeyOnly Name = "passkey-only@1"
	// Default is the preset to use without a reason to pick another.
	Default = Standard
)

// ErrUnknown means a name isn't a released preset.
var ErrUnknown = errors.New("preset: unknown preset")

// Breached says how strongly a preset asks for the breached-password
// check of password/pwned, which makes network calls, so a preset can't
// turn it on by itself.
type Breached string

// Breached-password check levels.
const (
	BreachedNotApplicable       Breached = "not_applicable"
	BreachedRecommended         Breached = "recommended"
	BreachedStronglyRecommended Breached = "strongly_recommended"
	// BreachedRequired makes PasswordConfig refuse a configuration
	// without password.Config.Breached.
	BreachedRequired Breached = "required"
)

// SecondFactor says what a preset asks of a second factor.
type SecondFactor string

// Second-factor requirements.
const (
	SecondFactorOptional SecondFactor = "optional"
	SecondFactorOffered  SecondFactor = "offered"
	// SecondFactorRequired means a full session waits for a second factor
	// and a confirmed recovery path, through auth.WithRecoveryGate.
	SecondFactorRequired SecondFactor = "required"
	// SecondFactorPasskey means the passkey is the only sign-in method.
	SecondFactorPasskey SecondFactor = "passkey"
)

// OfferKind is what [Preset.ShouldOffer] tells the application to offer.
type OfferKind string

// Offer kinds.
const (
	OfferNone          OfferKind = ""
	OfferPasskey       OfferKind = "passkey"
	OfferSecondPasskey OfferKind = "second_passkey"
	OfferSecondFactor  OfferKind = "second_factor"
	OfferRecoveryCodes OfferKind = "recovery_codes"
)

// Nudge is a preset's skippable offer.
type Nudge struct {
	// Kind is what to offer while the account lacks it.
	Kind OfferKind `json:"kind"`
	// Every is the least time between two offers. The first offer comes
	// right after the first sign-in.
	Every time.Duration `json:"every"`
}

// Recovery is a preset's recovery gate.
type Recovery struct {
	// Gate holds full sessions until the account has a second factor and
	// a confirmed recovery path.
	Gate bool `json:"gate"`
	// RequireCodes counts only confirmed recovery codes as a recovery
	// path, not a second factor.
	RequireCodes bool `json:"require_codes"`
}

// Requirement is an ASVS 5.0 requirement and a note on how the preset
// stands against it.
type Requirement struct {
	ID    string `json:"id"`
	Level int    `json:"level"`
	Note  string `json:"note"`
}

// ASVS is the level a preset reaches.
type ASVS struct {
	// Level is the level met in full, with Deviations.
	Level int `json:"level"`
	// Misses lists the Level 2 requirements not met; empty at Level 2.
	Misses []Requirement `json:"misses"`
	// Deviations lists requirements met with a deviation recorded in
	// docs/security/asvs-5.0.md. None of them fails a requirement.
	Deviations []Requirement `json:"deviations"`
}

// Preset is a complete, explicit configuration.
type Preset struct {
	Name Name `json:"name"`
	// Passwords is false for a preset without email and password sign-in.
	Passwords bool `json:"passwords"`
	// Verification, MinLength, ConfirmTTL, and ResetTTL go to
	// password.Config.
	Verification password.Verification `json:"verification"`
	MinLength    int                   `json:"min_length"`
	ConfirmTTL   time.Duration         `json:"confirm_ttl"`
	ResetTTL     time.Duration         `json:"reset_ttl"`
	// Breached says how strongly the preset asks for the breached-password
	// check.
	Breached     Breached     `json:"breached"`
	SecondFactor SecondFactor `json:"second_factor"`
	Recovery     Recovery     `json:"recovery"`
	Nudge        Nudge        `json:"nudge"`
	// Policy goes to auth.WithPolicy.
	Policy auth.Policy `json:"policy"`
	// FullSession is the assurance the application's own routes need: see
	// [Preset.Need].
	FullSession auth.Assurance `json:"full_session"`
	ASVS        ASVS           `json:"asvs"`
}

const day = 24 * time.Hour

// policy returns the session policy with human lifetimes idle and max,
// and the library defaults for everything else, written out.
func policy(idle, maxAge time.Duration) auth.Policy {
	return auth.Policy{
		HumanIdle: idle, HumanMax: maxAge,
		AgentIdle: 15 * time.Minute, AgentMax: 8 * time.Hour,
		MaxDepth: 4, RotateGrace: 10 * time.Second,
		PATDefault: 30 * day, PATMax: 366 * day, PATIdle: 90 * day,
		OAuthMax: 366 * day, OAuthIdle: 90 * day,
	}
}

// Deviations that apply to every preset, and to presets with passwords.
var (
	common = []Requirement{
		{"6.4.1", 1, "An agent's claim code works until its claim deadline: 7 days by default, at most 30."},
		{"6.5.5", 2, "TOTP accepts the current and the previous 30-second step."},
		{"7.2.4", 2, "A rotated-out token works for the 10-second rotation grace."},
		{"7.5.1", 2, "Factor changes need a session that authenticated within 10 minutes, not an authentication for each change."},
		{"11.4.1", 2, "TOTP uses HMAC-SHA-1, for authenticator apps."},
		{"11.5.1", 2, "Recovery codes have 120 bits, as 6.5.2 allows for lookup secrets."},
	}
	withPasswords = []Requirement{
		{"6.2.8", 1, "Passwords are normalized to NFC, as NIST SP 800-63B-4 recommends."},
		{"6.3.1", 1, "No number of failed attempts locks a password; the limiter only slows attempts."},
	}
	longSessions = []Requirement{
		{"7.3.1", 2, "Human sessions idle out after more than the 1 hour of NIST AAL2."},
		{"7.3.2", 2, "Human sessions last longer than the 24 hours of NIST AAL2."},
	}
)

func join(parts ...[]Requirement) []Requirement {
	var out []Requirement
	for _, p := range parts {
		out = append(out, p...)
	}
	slices.SortStableFunc(out, func(a, b Requirement) int { return compareIDs(a.ID, b.ID) })
	return out
}

// compareIDs orders ASVS IDs, such as "6.2.12", by their numbers.
func compareIDs(a, b string) int {
	return slices.Compare(idNumbers(a), idNumbers(b))
}

func idNumbers(id string) []int {
	var out []int
	for _, part := range strings.Split(id, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			n = -1
		}
		out = append(out, n)
	}
	return out
}

var breachMiss = Requirement{"6.2.12", 2, "Met only when password.Config.Breached is set, for example with password/pwned."}

// presets are the released presets. Never change a released entry: add a
// new version instead, and leave the old one.
var presets = map[Name]Preset{
	Consumer: {
		Name: Consumer, Passwords: true, Verification: password.VerifyLater, MinLength: 8,
		ConfirmTTL: 24 * time.Hour, ResetTTL: 10 * time.Minute,
		Breached: BreachedRequired, SecondFactor: SecondFactorOptional,
		Nudge:  Nudge{Kind: OfferPasskey, Every: 7 * day},
		Policy: policy(30*day, 30*day), FullSession: auth.AssuranceSingle,
		ASVS: ASVS{Level: 1, Misses: []Requirement{
			{"6.3.3", 2, "Multi-factor authentication isn't required; a password alone signs in."},
		}, Deviations: join(common, withPasswords, longSessions, []Requirement{
			{"6.3.8", 3, "With VerifyLater, signing in after a sign-up shows whether it created the account."},
		})},
	},
	Standard: {
		Name: Standard, Passwords: true, Verification: password.VerifyFirst, MinLength: 15,
		ConfirmTTL: 24 * time.Hour, ResetTTL: 10 * time.Minute,
		Breached: BreachedRecommended, SecondFactor: SecondFactorOffered,
		Nudge:  Nudge{Kind: OfferPasskey, Every: 3 * day},
		Policy: policy(14*day, 14*day), FullSession: auth.AssuranceSingle,
		ASVS: ASVS{Level: 1, Misses: []Requirement{
			breachMiss,
			{"6.3.3", 2, "Multi-factor authentication is offered, not required."},
		}, Deviations: join(common, withPasswords, longSessions)},
	},
	Strict: {
		Name: Strict, Passwords: true, Verification: password.VerifyFirst, MinLength: 15,
		ConfirmTTL: 24 * time.Hour, ResetTTL: 10 * time.Minute,
		Breached: BreachedRequired, SecondFactor: SecondFactorRequired,
		Recovery: Recovery{Gate: true},
		Nudge:    Nudge{Kind: OfferSecondFactor},
		Policy:   policy(time.Hour, day), FullSession: auth.AssuranceMulti,
		ASVS: ASVS{Level: 2, Misses: []Requirement{}, Deviations: join(common, withPasswords)},
	},
	PasskeyOnly: {
		Name: PasskeyOnly, Breached: BreachedNotApplicable, SecondFactor: SecondFactorPasskey,
		Recovery: Recovery{Gate: true, RequireCodes: true},
		Nudge:    Nudge{Kind: OfferSecondPasskey, Every: 7 * day},
		Policy:   policy(14*day, 14*day), FullSession: auth.AssuranceMulti,
		ASVS: ASVS{Level: 2, Misses: []Requirement{}, Deviations: join(common, longSessions)},
	},
}

// Names returns the released presets, the default first.
func Names() []Name { return []Name{Standard, Consumer, Strict, PasskeyOnly} }

// Get returns the preset name names, as a copy: changing it changes no
// other caller's preset. It returns ErrUnknown for any other name.
func Get(name Name) (Preset, error) {
	p, ok := presets[name]
	if !ok {
		return Preset{}, fmt.Errorf("%w %q; the presets are %v", ErrUnknown, name, Names())
	}
	p.ASVS.Misses = slices.Clone(p.ASVS.Misses)
	p.ASVS.Deviations = slices.Clone(p.ASVS.Deviations)
	return p, nil
}

// MustGet is Get, and panics for an unknown name.
func MustGet(name Name) Preset {
	p, err := Get(name)
	if err != nil {
		panic(err)
	}
	return p
}

// ServiceOptions returns the options the preset sets on auth.New, its
// session policy and, for strict@1 and passkey-only@1, the recovery
// gate, followed by more.
func (p Preset) ServiceOptions(more ...auth.Option) []auth.Option {
	opts := []auth.Option{auth.WithPolicy(p.Policy)}
	if p.Recovery.Gate {
		opts = append(opts, auth.WithRecoveryGate(auth.RecoveryGate{RequireCodes: p.Recovery.RequireCodes}))
	}
	return append(opts, more...)
}

// PasswordConfig returns base with the preset's verification mode,
// minimum length, and code lifetimes. It returns password.ErrConfig for a
// preset without passwords, and for strict@1 without base.Breached:
// Level 2 needs the breached-password check.
func (p Preset) PasswordConfig(base password.Config) (password.Config, error) {
	if !p.Passwords {
		return base, fmt.Errorf("%w: %s has no passwords; set authroutes.Config.PasskeyOnly", password.ErrConfig, p.Name)
	}
	if p.Breached == BreachedRequired && base.Breached == nil {
		return base, fmt.Errorf("%w: %s needs password.Config.Breached, for example pwned.New(pwned.Options{})", password.ErrConfig, p.Name)
	}
	base.Verification, base.MinLength = p.Verification, p.MinLength
	base.ConfirmTTL, base.ResetTTL = p.ConfirmTTL, p.ResetTTL
	return base, nil
}

// Need returns the need for one of the application's own routes under the
// preset: a human session at the preset's FullSession assurance.
func (p Preset) Need(action string) auth.Need {
	return auth.Need{Action: action, Assurance: p.FullSession, Human: true}
}

// Offer is what [Preset.ShouldOffer] tells the application to show.
type Offer struct {
	Kind OfferKind `json:"kind"`
	// Required is true when a full session waits for it: show it without
	// a skip. Otherwise show "Skip for now", and never a permanent
	// opt-out.
	Required bool `json:"required"`
}

// ShouldOffer says what to offer an account with setup s, now, when the
// application last showed a skippable offer at lastOffered, or never, as
// the zero time. While the preset's recovery gate is unmet, it returns a
// required offer, recovery codes first; otherwise the preset's nudge,
// when the account lacks it and Nudge.Every has passed since
// lastOffered; otherwise nothing.
func (p Preset) ShouldOffer(s auth.Setup, lastOffered, now time.Time) Offer {
	gate := auth.RecoveryGate{RequireCodes: p.Recovery.RequireCodes}
	if p.Recovery.Gate && !gate.Complete(s) {
		switch {
		case !s.RecoveryPath(p.Recovery.RequireCodes):
			return Offer{Kind: OfferRecoveryCodes, Required: true}
		case p.Recovery.RequireCodes:
			return Offer{Kind: OfferPasskey, Required: true}
		default:
			return Offer{Kind: OfferSecondFactor, Required: true}
		}
	}
	if !p.lacks(s) || (!lastOffered.IsZero() && now.Sub(lastOffered) < p.Nudge.Every) {
		return Offer{}
	}
	return Offer{Kind: p.Nudge.Kind}
}

// lacks reports whether s lacks what the preset's nudge offers.
func (p Preset) lacks(s auth.Setup) bool {
	switch p.Nudge.Kind {
	case OfferPasskey:
		return s.Passkeys == 0
	case OfferSecondPasskey:
		return s.Passkeys < 2
	case OfferSecondFactor:
		return !s.SecondFactor()
	case OfferRecoveryCodes:
		return s.RecoveryCodes == 0 || !s.RecoveryConfirmed
	case OfferNone:
	}
	return false
}
