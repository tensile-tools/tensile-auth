package password

import (
	"errors"
	"fmt"

	auth "tensile.tools/auth"
)

// ErrConfig means [New] was given a configuration it refuses. Its
// message names the field and the fix. It is a setup error, with no
// problem for clients: log it and stop the server, and never pass it to
// auth.Describe, which turns it into a bare internal error.
var ErrConfig = errors.New("password: invalid configuration")

// Errors that a password can fail the policy with. A [*PolicyError]
// matches the one for its rule.
var (
	ErrTooShort = errors.New("password: too short")
	ErrTooLong  = errors.New("password: too long")
	ErrCommon   = errors.New("password: too common")
	ErrContext  = errors.New("password: too close to the account's own words")
	ErrBreached = errors.New("password: found in a data breach")
	ErrNotText  = errors.New("password: not valid UTF-8")
)

// Rules that a [PolicyError] names.
const (
	RuleTooShort = "too_short"
	RuleTooLong  = "too_long"
	RuleCommon   = "common"
	RuleContext  = "context"
	RuleBreached = "breached"
	RuleNotText  = "not_text"
)

// PolicyError says why a new password was refused, as NIST SP 800-63B-4
// requires, so the person can choose another.
type PolicyError struct {
	// Rule is RuleTooShort, RuleTooLong, RuleCommon, RuleContext,
	// RuleBreached, or RuleNotText.
	Rule string
	// MinLength and MaxLength are the policy's bounds, in characters.
	MinLength int
	MaxLength int
}

func (e *PolicyError) Error() string { return "password: refused by the policy: " + e.Rule }

// Is matches the sentinel for e's rule.
func (e *PolicyError) Is(target error) bool {
	sentinels := map[string]error{
		RuleTooShort: ErrTooShort, RuleTooLong: ErrTooLong, RuleCommon: ErrCommon,
		RuleContext: ErrContext, RuleBreached: ErrBreached, RuleNotText: ErrNotText,
	}
	return sentinels[e.Rule] == target
}

// Problem codes of a [PolicyError].
const (
	CodeTooShort auth.ProblemCode = "password_too_short"
	CodeTooLong  auth.ProblemCode = "password_too_long"
	CodeCommon   auth.ProblemCode = "password_common"
	CodeContext  auth.ProblemCode = "password_context"
	CodeBreached auth.ProblemCode = "password_breached"
	CodeInvalid  auth.ProblemCode = "password_invalid"
)

// Problem describes the refusal for a client: status 400, the rule's
// code, and a fix that names the rule and the lengths.
func (e *PolicyError) Problem() auth.Problem {
	p := auth.Problem{Status: 400, Title: "Choose a different password"}
	switch e.Rule {
	case RuleTooShort:
		p.Code = CodeTooShort
		p.Fix = fmt.Sprintf("Use at least %d characters. A few unrelated words make a long password you can remember.", e.MinLength)
	case RuleTooLong:
		p.Code = CodeTooLong
		p.Fix = fmt.Sprintf("Use at most %d characters.", e.MaxLength)
	case RuleCommon:
		p.Code = CodeCommon
		p.Fix = "This password is one of the most common. Choose one that others are unlikely to use."
	case RuleContext:
		p.Code = CodeContext
		p.Fix = fmt.Sprintf("Don't build the password from your email address or this service's name: it needs %d characters without them.", e.MinLength)
	case RuleBreached:
		p.Code = CodeBreached
		p.Fix = "This password appeared in a data breach, so attackers try it. Choose another."
	default:
		p.Code = CodeInvalid
		p.Fix = "The password contains bytes that aren't text. Type it again."
	}
	return p
}

// ErrEmailInvalid means an address isn't one the library accepts: see
// [NormalizeEmail].
var ErrEmailInvalid = auth.NewError("password: invalid email address", auth.Problem{
	Status: 400, Code: "email_invalid", Title: "Check the email address",
	Fix: "Enter one address, such as name@example.com, without a name or spaces.",
})

// Errors of the flows after the policy. Each has a problem for clients.
var (
	// ErrCodeInvalid means a code from a message is malformed, unknown,
	// used, expired, or no longer applies.
	ErrCodeInvalid = auth.NewError("password: invalid code", auth.Problem{
		Status: 401, Code: "code_invalid", Title: "That link or code doesn't work",
		Fix: "A link or code works once, until it expires. Type a code in the tab where you started, or ask for another email.",
	})
	// ErrSignInToConfirm means a code needs the account's session or
	// password, or the browser that signed up, before it confirms
	// anything. The code is kept.
	ErrSignInToConfirm = auth.NewError("password: sign in to confirm", auth.Problem{
		Status: 401, Code: "confirm_sign_in", Title: "Sign in to confirm",
		Fix: "Sign in, or enter your password, in this browser, then open the link again.",
	})
	// ErrLastSignInMethod means removing the password would leave the
	// account without a way to sign in.
	ErrLastSignInMethod = auth.NewError("password: the last sign-in method", auth.Problem{
		Status: 409, Code: "last_sign_in_method", Title: "Add another way to sign in first",
		Fix: "Add a passkey or link a sign-in provider, then remove the password.",
	})
	// ErrNoPassword means the account has no usable password.
	ErrNoPassword = auth.NewError("password: the account has no password", auth.Problem{
		Status: 409, Code: "no_password", Title: "This account has no password",
		Fix: "Sign in another way, or add a password.",
	})
	// ErrNoVerifiedEmail means the account has no confirmed address.
	ErrNoVerifiedEmail = auth.NewError("password: no confirmed email address", auth.Problem{
		Status: 409, Code: "no_verified_email", Title: "No confirmed email address",
		Fix: "Confirm an email address for the account first.",
	})
)

// CodePasswordWrong is the hint for a wrong password after the person is
// identified, from Verify and Change.
const CodePasswordWrong auth.ProblemCode = "password_wrong"

// wrongPassword is the error for a wrong password after identification.
func wrongPassword() error {
	return auth.HintFactor(auth.ReasonFactorInvalid, auth.Problem{
		Status: 401, Code: CodePasswordWrong, Title: "That password isn't right", Fix: "Check it and try again.",
	})
}
