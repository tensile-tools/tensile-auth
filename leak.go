package auth

import (
	"context"
	"errors"

	"tensile.tools/auth/internal/token"
)

// maxSourceLen caps the bytes of Event.Source. URLs of files in a
// repository are often longer than the 128 bytes of other fields.
const maxSourceLen = 512

// RevokeLeaked handles a token that a secret scanner found in public, for
// example in a commit. When raw is a token this service issued, it revokes
// the token's session and every session delegated from it, records a
// token_leaked event with source, and returns true. It does so whether the
// token is current, rotated out, expired, or already revoked: a rotated-out
// token in public means the session's tokens are exposed, and an expired
// parent can still have live delegated sessions.
//
// A leaked agent claim code (KindClaimCode) lets anyone who finds it claim
// the agent. RevokeLeaked deletes the unclaimed agent that holds it, with
// every session of the agent, records token_leaked with the agent and
// source, and returns true. The agent has to sign up again. A code that was
// already used, or whose agent expired, matches nothing.
//
// For anything else, such as a malformed token, a token of another brand,
// or a well-formed token that no session holds, RevokeLeaked returns false
// and records nothing, because nothing changed. A store failure returns an
// error and no result.
//
// Only call it with reports whose origin you verified, for example with
// package leakscan. A leak report isn't a use of the token: it doesn't
// update the session's last use and isn't rate limited.
func (s *Service) RevokeLeaked(ctx context.Context, raw, source string) (bool, error) {
	kind, perr := token.Parse(raw, s.brand)
	if perr != nil {
		// A malformed token is a false positive, not a failure.
		return false, nil //nolint:nilerr // see above
	}
	h := token.Hash(raw)
	if kind == token.KindClaimCode {
		return s.revokeLeakedClaim(ctx, h, source)
	}
	rec, match, err := s.store.SessionByHash(ctx, h)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, storeErr("find session", err)
	}
	if !hashMatches(&rec, match, h) || rec.Kind != sessionKindOf(kind) {
		return false, nil
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventTokenLeaked, At: s.now(),
		User: rec.User, Agent: rec.Agent, Session: rec.ID, Parent: rec.Parent,
		Source: cleanFieldTo(source, maxSourceLen),
	}
	n, err := s.store.RevokeTree(ctx, rec.ID, ev)
	switch {
	case errors.Is(err, ErrNotFound):
		// Prune deleted the session after the lookup: it had expired,
		// and so had everything delegated from it.
		return true, nil
	case err != nil:
		return false, storeErr("revoke leaked session", err)
	}
	ev.Count = n
	s.emit(ctx, ev)
	return true, nil
}

// revokeLeakedClaim deletes the unclaimed agent whose claim code hash is h.
func (s *Service) revokeLeakedClaim(ctx context.Context, h [32]byte, source string) (bool, error) {
	st, ok := s.store.(SignupStore)
	if !ok {
		return false, nil
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventTokenLeaked, At: s.now(),
		Source: cleanFieldTo(source, maxSourceLen),
	}
	a, n, err := st.DeleteSignup(ctx, h, ev)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, storeErr("delete leaked signup", err)
	}
	ev.Agent, ev.Count = a.ID, n
	s.emit(ctx, ev)
	return true, nil
}
