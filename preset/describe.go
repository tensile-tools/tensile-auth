package preset

import (
	"fmt"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// Describe prints the preset's full expansion in plain words.
func (p Preset) Describe() string {
	var b strings.Builder
	line := func(label, format string, args ...any) {
		fmt.Fprintf(&b, "  %-22s %s\n", label+":", fmt.Sprintf(format, args...))
	}
	fmt.Fprintf(&b, "%s: %s\n\n", p.Name, p.summary())
	if p.Passwords {
		line("Passwords", "on")
		line("Verification", "%s", verification(p.Verification))
		line("Minimum length", "%d characters", p.MinLength)
		line("Breached passwords", "%s", breached(p.Breached))
		line("Confirmation codes", "work for %s", span(p.ConfirmTTL))
		line("Reset codes", "work for %s", span(p.ResetTTL))
	} else {
		line("Passwords", "off: set authroutes.Config.PasskeyOnly")
	}
	line("Second factor", "%s", secondFactor(p.SecondFactor))
	line("Recovery gate", "%s", p.recovery())
	line("Nudge", "%s", p.nudge())
	line("Human sessions", "end after %s idle, and %s at most", span(p.Policy.HumanIdle), span(p.Policy.HumanMax))
	line("Agent sessions", "end after %s idle, and %s at most", span(p.Policy.AgentIdle), span(p.Policy.AgentMax))
	line("Delegation", "at most %d deep; a rotated-out token works for %s", p.Policy.MaxDepth, span(p.Policy.RotateGrace))
	line("Personal access tokens", "%s by default, %s at most, ended after %s unused", span(p.Policy.PATDefault), span(p.Policy.PATMax), span(p.Policy.PATIdle))
	line("OAuth grants", "%s at most, ended after %s unused", span(p.Policy.OAuthMax), span(p.Policy.OAuthIdle))
	line("Your routes need", "%s", assurance(p.FullSession))
	fmt.Fprintf(&b, "\nOWASP ASVS 5.0: Level %d.\n", p.ASVS.Level)
	if len(p.ASVS.Misses) > 0 {
		b.WriteString("Misses:\n")
		for _, r := range p.ASVS.Misses {
			fmt.Fprintf(&b, "  %-7s (Level %d) %s\n", r.ID, r.Level, r.Note)
		}
	}
	b.WriteString("Deviations, none of which fails a requirement (docs/security/asvs-5.0.md):\n")
	for _, r := range p.ASVS.Deviations {
		fmt.Fprintf(&b, "  %-7s (Level %d) %s\n", r.ID, r.Level, r.Note)
	}
	return b.String()
}

func (p Preset) summary() string {
	if len(p.ASVS.Misses) == 0 {
		return fmt.Sprintf("ASVS Level %d", p.ASVS.Level)
	}
	ids := make([]string, len(p.ASVS.Misses))
	for i, r := range p.ASVS.Misses {
		ids[i] = r.ID
	}
	return fmt.Sprintf("ASVS Level %d, and Level 2 except %s", p.ASVS.Level, strings.Join(ids, " and "))
}

func verification(v password.Verification) string {
	if v == password.VerifyLater {
		return "later: a sign-up can sign in before confirming the address"
	}
	return "first: no account exists until the address is confirmed"
}

func breached(b Breached) string {
	switch b {
	case BreachedRequired:
		return "required: PasswordConfig refuses a configuration without password.Config.Breached; set it to pwned.New(pwned.Options{})"
	case BreachedStronglyRecommended:
		return "strongly recommended; set password.Config.Breached to pwned.New(pwned.Options{})"
	case BreachedRecommended:
		return "recommended; set password.Config.Breached to pwned.New(pwned.Options{})"
	case BreachedNotApplicable:
	}
	return "not applicable"
}

func secondFactor(s SecondFactor) string {
	switch s {
	case SecondFactorOptional:
		return "optional"
	case SecondFactorOffered:
		return "offered: a passkey right after the first sign-in"
	case SecondFactorRequired:
		return "required before a full session"
	case SecondFactorPasskey:
	}
	return "the passkey is the only sign-in method"
}

func (p Preset) recovery() string {
	switch {
	case !p.Recovery.Gate:
		return "none"
	case p.Recovery.RequireCodes:
		return "a full session waits for a passkey and confirmed recovery codes"
	default:
		return "a full session waits for a second factor and either confirmed recovery codes or another second factor"
	}
}

func (p Preset) nudge() string {
	what := map[OfferKind]string{
		OfferPasskey: "a passkey", OfferSecondPasskey: "a second passkey",
		OfferSecondFactor: "a second factor", OfferRecoveryCodes: "recovery codes",
	}[p.Nudge.Kind]
	if p.Recovery.Gate && p.Nudge.Every == 0 {
		return "recovery codes, then " + what + ", until done; not skippable"
	}
	s := what + ", right after the first sign-in, then at most once every " + span(p.Nudge.Every) + `, with "Skip for now" and no permanent opt-out`
	if p.Recovery.Gate {
		s = "recovery codes until confirmed, not skippable; then " + s
	}
	return s
}

func assurance(a auth.Assurance) string {
	if a == auth.AssuranceMulti {
		return "a multi-factor session: preset.Need(action)"
	}
	return "a signed-in session with one factor: preset.Need(action)"
}

// span says a duration in whole days, hours, minutes, or seconds.
func span(d time.Duration) string {
	unit := func(n int64, word string) string {
		if n == 1 {
			return "1 " + word
		}
		return fmt.Sprintf("%d %ss", n, word)
	}
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return unit(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int64(d/time.Minute), "minute")
	default:
		return unit(int64(d/time.Second), "second")
	}
}
