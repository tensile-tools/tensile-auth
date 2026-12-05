package auth

import (
	"fmt"
	"slices"
	"time"
)

// Method names a way a human proved who they are.
type Method string

// Methods that factor packages produce. MethodExternal is for factors the
// application verifies itself, such as a hardware token checked by another
// service. Don't use it for email links or SMS codes: they prove access to
// a mailbox or phone number, not who the person is, and OWASP ASVS 5.0
// requirement 6.3.6 forbids them as a factor.
const (
	MethodPasskey  Method = "passkey"
	MethodTOTP     Method = "totp"
	MethodRecovery Method = "recovery"
	MethodExternal Method = "external"
	// MethodFederated is a sign-in through an external identity provider,
	// such as Google, GitHub, or another OpenID Connect issuer, from the
	// federation package. It is a single factor that the library can't
	// inspect: a session whose only method is MethodFederated is never
	// [Principal.Fresh] and never [Principal.MultiFactor], and
	// [Service.StepUp] rejects it.
	MethodFederated Method = "federated"
	// MethodPassword is a password, from the password package. It is a
	// single factor, and it counts as fresh only while it is the strongest
	// factor the account has: on an account with a passkey or a confirmed
	// TOTP factor, a session whose strongest method is a password is never
	// fresh, and [Service.StepUp] and [Service.Elevate] refuse a password
	// proof.
	MethodPassword Method = "password"
	// MethodBridged is a sign-in that the application performed with its
	// own login, which authhttp.Bridge turned into a session with
	// [StartOptions.Bridged]. The library can't inspect it. A session
	// whose methods are only MethodBridged, or MethodBridged and
	// [MethodFederated], is [Principal.BridgedOnly]: it keeps the
	// application's sign-in time, meets only needs that set
	// [Need.Bridged], and can't delegate or create agents. No proof
	// carries it: StartSession, StepUp, and Elevate refuse such a proof.
	MethodBridged Method = "bridged"
)

// Proof records that a human just passed one factor. Factor packages such
// as passkey, recovery, and totp return proofs; the application passes them
// to [Service.StartSession] or [Service.StepUp], so the session records how
// the user signed in.
//
// A proof is a record, not a capability: an application can always start a
// session itself. Proofs exist so sessions carry their methods and so
// step-up works the same way for every factor.
type Proof struct {
	User UserID
	// Method is how the user proved who they are.
	Method Method
	// Factor identifies the credential or factor used, for the audit log.
	Factor string
	// At is when the factor was verified.
	At time.Time
	// UserVerified is true when the factor itself checked the user, as a
	// passkey with user verification does.
	UserVerified bool
	// Reserved is the hash of a recovery code that this proof checked but
	// didn't spend: see recovery.Codes.Check. [Service.StartSession],
	// [Service.StepUp], and [Service.CompleteSignIn] spend it when they use
	// the proof, so a code is spent only when a session actually starts.
	// Zero for every other proof.
	Reserved [32]byte
	// Receipt is set by passkey.Passkeys.FinishApproval: the assertion
	// that approved one action, for [Service.Approve].
	Receipt *Receipt
}

// MaxProofAge is how old a proof can be when it is used.
const MaxProofAge = 5 * time.Minute

// checkProofs validates proofs for u at now and returns their methods,
// sorted and deduplicated, and the time of the latest proof. A federated
// proof counts toward that time only when every proof is federated, so it
// can't extend how long another factor keeps a session fresh.
func checkProofs(u UserID, proofs []Proof, now time.Time) ([]Method, time.Time, error) {
	if len(proofs) == 0 {
		return nil, time.Time{}, fmt.Errorf("%w: at least one proof is required", ErrInvalidInput)
	}
	var (
		methods            []Method
		latest, federation time.Time
	)
	for _, p := range proofs {
		switch {
		case p.User != u:
			return nil, time.Time{}, fmt.Errorf("%w: proof is for a different user", ErrInvalidInput)
		case p.Method == "":
			return nil, time.Time{}, fmt.Errorf("%w: proof has no method", ErrInvalidInput)
		case p.Method == MethodBridged:
			return nil, time.Time{}, fmt.Errorf("%w: a bridged sign-in isn't a proof; use StartOptions.Bridged", ErrInvalidInput)
		case p.At.After(now) || now.Sub(p.At) > MaxProofAge:
			return nil, time.Time{}, fmt.Errorf("%w: proof is from the future or older than %v", ErrInvalidInput, MaxProofAge)
		}
		methods = append(methods, p.Method)
		switch {
		case p.Method == MethodFederated:
			if p.At.After(federation) {
				federation = p.At
			}
		case p.At.After(latest):
			latest = p.At
		}
	}
	if latest.IsZero() {
		latest = federation
	}
	return mergeMethods(nil, methods), latest, nil
}

// mergeMethods returns the sorted union of a and b.
func mergeMethods(a, b []Method) []Method {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// bridgedOnly reports whether methods hold [MethodBridged] and nothing
// else but [MethodFederated].
func bridgedOnly(methods []Method) bool {
	bridged := false
	for _, m := range methods {
		if m != MethodBridged && m != MethodFederated {
			return false
		}
		bridged = bridged || m == MethodBridged
	}
	return bridged
}

// onlyFederated reports whether methods is non-empty and holds nothing but
// [MethodFederated].
func onlyFederated(methods []Method) bool {
	for _, m := range methods {
		if m != MethodFederated {
			return false
		}
	}
	return len(methods) > 0
}
