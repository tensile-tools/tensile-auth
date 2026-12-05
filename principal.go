package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode"
)

// UserID identifies the human responsible for a session. The application
// chooses its format; the library treats it as opaque.
type UserID string

// AgentID identifies an agent registered with [Service.CreateAgent].
type AgentID string

// SessionID identifies a session. It is not a secret.
type SessionID string

// Principal is the authenticated caller of a request.
type Principal struct {
	// User is the responsible human. It is never empty, including for agents
	// several delegation levels deep, except for an agent that signed itself
	// up and isn't claimed yet: see [Principal.Unclaimed].
	User UserID
	// Kind says what kind of session or token authenticated the request.
	// It is zero only in a Principal built by hand.
	Kind SessionKind
	// Agent is empty for human sessions.
	Agent AgentID
	// Client is the OAuth client an OAuth token was issued to, or empty.
	Client string
	// Session is the session this principal was authenticated from.
	Session SessionID
	// Parent is the session this one was delegated from, or empty for a
	// session started by a human login.
	Parent SessionID
	// Depth is 0 for a human session, 1 for an agent delegated by a human, 2
	// for a sub-agent, and so on.
	Depth int
	// Scopes is sorted and deduplicated. The library enforces that delegation
	// narrows scopes but does not interpret them.
	Scopes []string
	// AuthenticatedAt is when the human last proved who they are, inherited
	// by delegated sessions. Don't compare it yourself for step-up checks:
	// use [Principal.Fresh], which is always false for agents.
	AuthenticatedAt time.Time
	// Methods lists how the human proved who they are, sorted. It is empty
	// when the application started the session without proofs.
	Methods []Method
	// ExpiresAt is the absolute expiry of the session.
	ExpiresAt time.Time
	// KeyThumbprint is the thumbprint of the key an agent session is bound
	// to, or empty for an unbound session. A bound principal was
	// authenticated with a proof of possession of that key. See
	// [DelegateSpec] and [KeyProof].
	KeyThumbprint string
	// IssuedAt is when the presented token was issued: the session's
	// start, or its last rotation or step-up. It is zero for sessions
	// stored before it was recorded. authhttp.WithRotation uses it.
	IssuedAt time.Time
	// Resource is the resource (RFC 8707) an OAuth token was issued for,
	// its audience, or empty for a token without one. A token with a
	// resource is meant only for that resource: verifiers that serve
	// something else must refuse it. authhttp.Middleware does, unless
	// configured with authhttp.WithResource.
	Resource string
}

// IsAgent reports whether the principal is an agent session.
func (p Principal) IsAgent() bool { return p.Agent != "" }

// Unclaimed reports whether the principal is a session of an agent that
// signed itself up and that no human has claimed. Its User is empty, and
// its Scopes are within the signup sandbox. Check it before you use User
// as a key: for example, an [EventFilter] with an empty User matches every
// user.
func (p Principal) Unclaimed() bool { return p.Agent != "" && p.User == "" }

// Fresh reports whether a human authenticated within maxAge of now. It is
// always false for agents, personal access tokens, and OAuth tokens, so
// only a human session can pass a step-up check, even though the others
// inherit AuthenticatedAt. It is also false for a session whose only
// method is [MethodFederated]: a sign-in through an external identity
// provider never counts as a recent check of who the person is, so such a
// session has to step up with another factor first.
func (p Principal) Fresh(now time.Time, maxAge time.Duration) bool {
	if p.IsAgent() || (p.Kind != 0 && p.Kind != SessionHuman) || onlyFederated(p.Methods) ||
		p.AuthenticatedAt.IsZero() || p.AuthenticatedAt.After(now) {
		return false
	}
	return now.Sub(p.AuthenticatedAt) <= maxAge
}

// MultiFactor reports whether the session was started or stepped up with
// more than one factor. A passkey counts on its own, because the passkey
// package requires user verification; TOTP counts together with any other
// method, including [MethodFederated]. A recovery code alone does not, and
// neither does a federated sign-in alone.
func (p Principal) MultiFactor() bool {
	if slices.Contains(p.Methods, MethodPasskey) {
		return true
	}
	return slices.Contains(p.Methods, MethodTOTP) && len(p.Methods) > 1
}

// RecoveryOnly reports whether a recovery code is the only factor the
// human used in this session, alone or with a federated or bridged
// sign-in. Such a
// session is how a person who lost their passkey gets back in: it can add
// a passkey and generate new recovery codes, but operations that create
// long-lived credentials or change other factors refuse it with
// [ErrStrongerFactorRequired]. Adding a passkey and stepping up with it
// lifts the restriction.
func (p Principal) RecoveryOnly() bool {
	recovery := false
	for _, m := range p.Methods {
		switch m {
		case MethodRecovery:
			recovery = true
		case MethodFederated, MethodBridged:
		case MethodPasskey, MethodTOTP, MethodExternal, MethodPassword:
			return false
		default:
			return false
		}
	}
	return recovery
}

// BridgedOnly reports whether the session's only sign-in is the
// application's own login, bridged with [StartOptions.Bridged], alone or
// with a federated sign-in. Such a session is exactly as strong as the
// application says: [Service.Require] refuses it for every need at
// [AssuranceRecovering] or above that doesn't set [Need.Bridged], so it
// can approve an OAuth grant but can't create a personal access token,
// claim an agent, or make admin changes. Tokens and agent sessions
// inherit their human's methods, so it holds for them too. Stepping up
// with another factor lifts the restriction.
func (p Principal) BridgedOnly() bool { return bridgedOnly(p.Methods) }

// CheckStrong returns nil when p is a human session that authenticated
// within maxAge of now with a factor stronger than a recovery code. It
// returns [ErrStepUpRequired] when p isn't fresh, and
// [ErrStrongerFactorRequired] when p is fresh but [Principal.RecoveryOnly].
// Operations that create long-lived credentials or change factors use it.
func (p Principal) CheckStrong(now time.Time, maxAge time.Duration) error {
	switch {
	case !p.Fresh(now, maxAge):
		return ErrStepUpRequired
	case p.RecoveryOnly():
		return ErrStrongerFactorRequired
	}
	return nil
}

// DenyReason returns the [EventAccessDenied] reason for an error from
// [Principal.CheckStrong].
func DenyReason(err error) Reason {
	if errors.Is(err, ErrStrongerFactorRequired) {
		return ReasonRecoveryOnly
	}
	return ReasonNotFresh
}

// Has reports whether the principal holds scope.
func (p Principal) Has(scope string) bool {
	_, found := slices.BinarySearch(p.Scopes, scope)
	return found
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the principal stored by [WithPrincipal], if any.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

const (
	maxScopes   = 64
	maxScopeLen = 128
	maxIDLen    = 256
)

// normalizeScopes validates scopes and returns them sorted and deduplicated.
// A scope is 1 to 128 printable, non-space characters.
func normalizeScopes(in []string) ([]string, error) {
	if len(in) > maxScopes {
		return nil, fmt.Errorf("%w: more than %d scopes", ErrInvalidInput, maxScopes)
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if err := validateToken(s, maxScopeLen); err != nil {
			return nil, fmt.Errorf("%w: scope %q: %w", ErrInvalidInput, s, err)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// isSubset reports whether every element of sub is in super. Both must be
// sorted.
func isSubset(sub, super []string) bool {
	for _, s := range sub {
		if _, found := slices.BinarySearch(super, s); !found {
			return false
		}
	}
	return true
}

func validateID(kind, id string) error {
	if err := validateToken(id, maxIDLen); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidInput, kind, err)
	}
	return nil
}

type validationError string

func (e validationError) Error() string { return string(e) }

const (
	errEmpty    validationError = "empty"
	errTooLong  validationError = "too long"
	errBadChars validationError = "contains spaces or control characters"
)

func validateToken(s string, maxLen int) error {
	switch {
	case s == "":
		return errEmpty
	case len(s) > maxLen:
		return errTooLong
	}
	for _, r := range s {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return errBadChars
		}
	}
	return nil
}
