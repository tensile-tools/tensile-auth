package auth

import (
	"context"
	"fmt"
	"slices"
	"time"

	"tensile.tools/auth/internal/token"
)

// PATFreshFor is how recently the human must have authenticated to create
// a personal access token.
const PATFreshFor = 10 * time.Minute

// EventPATCreated records a new personal access token. Parent is the
// session that created it.
const EventPATCreated EventKind = "pat_created"

// PATSpec describes a personal access token to create.
type PATSpec struct {
	// Name is shown to the human, for example "CI deploys". It is 1 to 100
	// bytes.
	Name string
	// Scopes the token holds. They must be a subset of the owner's.
	Scopes []string
	// TTL is the token's lifetime. Zero means Policy.PATDefault; it can't
	// exceed Policy.PATMax.
	TTL time.Duration
}

// CreatePAT creates a personal access token for the human behind owner. A
// token that isn't used for Policy.PATIdle stops working.
//
// owner must be a human session that authenticated within [PATFreshFor],
// so a stolen session, token, or agent can't mint a long-lived credential;
// otherwise CreatePAT returns [ErrStepUpRequired]. A session whose only
// factor is a recovery code gets [ErrStrongerFactorRequired]. The token never rotates
// and is never fresh. It isn't tied to owner's session: it ends when it
// expires, or with [Service.Revoke] or [Service.RevokeUser]. A quota set
// with [WithQuota] can refuse it with [ErrQuotaExceeded].
func (s *Service) CreatePAT(ctx context.Context, owner Principal, spec PATSpec) (Token, SessionInfo, error) {
	now := s.now()
	if err := s.Require(ctx, owner, NeedCreatePAT); err != nil {
		return Token{}, SessionInfo{}, err
	}
	if err := validateName(spec.Name); err != nil {
		return Token{}, SessionInfo{}, err
	}
	scopes, err := normalizeScopes(spec.Scopes)
	if err != nil {
		return Token{}, SessionInfo{}, err
	}
	if !isSubset(scopes, owner.Scopes) {
		s.RecordAccessDenied(ctx, owner, ActionCreatePAT, ReasonScopeExceeded)
		return Token{}, SessionInfo{}, ErrScopeExceeded
	}
	ttl := spec.TTL
	switch {
	case ttl < 0:
		return Token{}, SessionInfo{}, fmt.Errorf("%w: negative TTL", ErrInvalidInput)
	case ttl == 0:
		ttl = s.policy.PATDefault
	case ttl > s.policy.PATMax:
		return Token{}, SessionInfo{}, ErrExpiryExceeded
	}
	if qerr := s.checkQuota(ctx, ActionCreatePAT, owner, ""); qerr != nil {
		return Token{}, SessionInfo{}, qerr
	}
	rec := SessionRecord{
		Kind:            SessionPAT,
		User:            owner.User,
		Name:            spec.Name,
		Scopes:          scopes,
		CreatedAt:       now,
		AuthenticatedAt: owner.AuthenticatedAt,
		Methods:         slices.Clone(owner.Methods),
		LastSeenAt:      now,
		IdleTimeout:     min(s.policy.PATIdle, ttl),
		ExpiresAt:       now.Add(ttl),
	}
	ev := Event{Client: ClientFrom(ctx), Kind: EventPATCreated, At: now, User: owner.User, Parent: owner.Session}
	tok, err := s.insert(ctx, &rec, token.KindPAT, &ev)
	if err != nil {
		return Token{}, SessionInfo{}, err
	}
	s.emit(ctx, ev)
	return tok, infoOf(&rec), nil
}

func infoOf(r *SessionRecord) SessionInfo {
	return SessionInfo{
		ID: r.ID, Kind: r.Kind, Agent: r.Agent, Parent: r.Parent, Name: r.Name, Client: r.Client, Depth: r.Depth,
		Scopes: slices.Clone(r.Scopes), CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt,
		ExpiresAt: r.ExpiresAt, RevokedAt: r.RevokedAt,
		AuthenticatedAt: r.AuthenticatedAt, Methods: slices.Clone(r.Methods), IdleTimeout: r.IdleTimeout,
		KeyThumbprint: r.KeyThumbprint, Device: r.Device, UserAgent: r.UserAgent, RotatedAt: r.RotatedAt,
		Resource: r.Resource,
	}
}
