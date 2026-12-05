package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
)

// ErrKeyRequired is returned when a service created with
// [RequireAgentKeys] is asked to create an agent session that isn't bound
// to a key.
var ErrKeyRequired = errors.New("auth: agent sessions must be bound to a key")

// ErrProofReplayed is the error that [KeyProof.Spend] returns for a proof
// that was already used.
var ErrProofReplayed = errors.New("auth: proof of possession was already used")

// Reasons for rejecting a token because of its key binding.
const (
	// ReasonKeyRequired means a token bound to a key arrived without a
	// proof of possession, for example as a Bearer token.
	ReasonKeyRequired Reason = "key_required"
	// ReasonKeyMismatch means the proof was signed by a key other than
	// the one the token is bound to.
	ReasonKeyMismatch Reason = "key_mismatch"
	// ReasonProofTokenMismatch means the proof's access token hash (ath)
	// doesn't match the token it came with.
	ReasonProofTokenMismatch Reason = "proof_token_mismatch"
	// ReasonNotKeyBound means a proof of possession came with a token that
	// isn't bound to a key.
	ReasonNotKeyBound Reason = "not_key_bound"
	// ReasonProofReplayed means the proof was already used.
	ReasonProofReplayed Reason = "proof_replayed"
)

// KeyProof is a checked proof of possession of a private key, such as a
// DPoP proof (RFC 9449), that comes with a token. Package dpop builds it;
// pass it in the context with [WithKeyProof].
//
// A token bound to a key authenticates only with a KeyProof whose
// Thumbprint is the session's KeyThumbprint, whose TokenHash covers the
// token, and whose Spend reports it fresh. A token that isn't bound to a
// key is rejected with a KeyProof, unless AllowUnbound is set.
type KeyProof struct {
	// Thumbprint is the RFC 7638 JWK SHA-256 thumbprint, base64url
	// without padding, of the key that signed the proof.
	Thumbprint string
	// TokenHash is the proof's ath claim: the base64url SHA-256 hash of
	// the token, without padding.
	TokenHash string
	// Failure, when set, says why the proof failed its checks. Every
	// token presented with a failed proof is rejected for that reason.
	Failure Reason
	// AllowUnbound accepts a token that isn't bound to a key, for a proof
	// that binds a token being issued, as at a token endpoint. TokenHash
	// is then ignored for an unbound token.
	AllowUnbound bool
	// Spend records the proof's ID and returns [ErrProofReplayed] when it
	// was already recorded. The service calls it once, after the token
	// authenticates and agrees with the proof, so only callers holding a
	// live token can record IDs. Any other error is a server
	// error, not a rejection. A KeyProof without Spend is rejected.
	Spend func(ctx context.Context) error
}

type keyProofKey struct{}

// WithKeyProof returns a copy of ctx carrying p, for [Service.Authenticate]
// and the other calls that accept a token. Only code that checked the
// proof, such as package dpop, should call it.
func WithKeyProof(ctx context.Context, p KeyProof) context.Context {
	return context.WithValue(ctx, keyProofKey{}, p)
}

// KeyProofFrom returns the proof stored by [WithKeyProof], if any.
func KeyProofFrom(ctx context.Context) (KeyProof, bool) {
	p, ok := ctx.Value(keyProofKey{}).(KeyProof)
	return p, ok
}

// RequireAgentKeys refuses to create agent sessions that aren't bound to a
// key: [Service.Delegate], [Service.ClaimAgent], and
// [Service.RegisterAgent] fail with [ErrKeyRequired] unless the request or
// its parent names a key. Unbound agent sessions created before keep
// working until they end.
func RequireAgentKeys() Option { return func(s *Service) { s.requireKeys = true } }

// thumbprintLen is the length of a base64url SHA-256 digest without
// padding.
const thumbprintLen = 43

// validateThumbprint checks that jkt is a base64url SHA-256 digest
// without padding.
func validateThumbprint(jkt string) error {
	if len(jkt) != thumbprintLen {
		return fmt.Errorf("%w: key thumbprint must be %d base64url characters", ErrInvalidInput, thumbprintLen)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(jkt); err != nil {
		return fmt.Errorf("%w: key thumbprint is not base64url", ErrInvalidInput)
	}
	return nil
}

// bindKey returns the key binding of a new agent session: requested when
// set, or else the parent's. It refuses an unbound session under
// RequireAgentKeys.
func (s *Service) bindKey(parent, requested string) (string, error) {
	switch {
	case requested != "":
		if err := validateThumbprint(requested); err != nil {
			return "", err
		}
		return requested, nil
	case parent != "":
		return parent, nil
	case s.requireKeys:
		return "", ErrKeyRequired
	}
	return "", nil
}

// TokenHash returns the ath claim value for a token: its base64url SHA-256
// hash without padding (RFC 9449, section 4.2).
func TokenHash(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// checkKey rejects rec unless the KeyProof in ctx, if any, agrees with its
// key binding, and spends the proof.
func (s *Service) checkKey(ctx context.Context, rec *SessionRecord, raw, action string) error {
	p, ok := KeyProofFrom(ctx)
	if !ok && rec.KeyThumbprint == "" {
		return nil
	}
	if reason := keyReason(p, ok, rec, raw); reason != ReasonNone {
		return s.rejectToken(ctx, action, reason, rec)
	}
	err := p.Spend(ctx)
	switch {
	case errors.Is(err, ErrProofReplayed):
		return s.rejectToken(ctx, action, ReasonProofReplayed, rec)
	case err != nil:
		return fmt.Errorf("auth: recording proof of possession: %w", err)
	}
	return nil
}

// keyReason returns why the proof p, present when ok, can't be used with
// rec and raw, or ReasonNone.
func keyReason(p KeyProof, ok bool, rec *SessionRecord, raw string) Reason {
	switch {
	case !ok:
		return ReasonKeyRequired
	case p.Failure != ReasonNone:
		return p.Failure
	case p.Spend == nil:
		return ReasonProofReplayed
	case rec.KeyThumbprint == "" && p.AllowUnbound:
		return ReasonNone
	case rec.KeyThumbprint == "":
		return ReasonNotKeyBound
	case !equalStrings(p.Thumbprint, rec.KeyThumbprint):
		return ReasonKeyMismatch
	case !equalStrings(p.TokenHash, TokenHash(raw)):
		return ReasonProofTokenMismatch
	}
	return ReasonNone
}

func equalStrings(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
