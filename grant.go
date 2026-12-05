package auth

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"tensile.tools/auth/internal/token"
)

// Audit event kinds for OAuth grants. Each names the OAuth client in
// Factor.
const (
	// EventOAuthGranted records a new OAuth grant: a refresh token, or a
	// lone access token for a client that gets no refresh token. Parent is
	// the human session that approved it.
	EventOAuthGranted EventKind = "oauth_granted"
	// EventOAuthTokenIssued records an access token issued under a
	// refresh token. Parent is the refresh token's session.
	EventOAuthTokenIssued EventKind = "oauth_token_issued" //nolint:gosec // G101: an event name, not a credential
)

// DefaultAccessTTL is the lifetime of an OAuth access token issued with a
// refresh token, when GrantSpec.AccessTTL is zero.
const DefaultAccessTTL = time.Hour

// GrantFreshFor is how recently the human must have authenticated for
// [Service.Grant]. It covers an approval within [PATFreshFor] followed by
// a device's wait of up to 15 minutes for its token; the oauth package
// checks PATFreshFor when the human approves.
const GrantFreshFor = 30 * time.Minute

const maxClientIDLen = 255

// GrantSpec describes the tokens to issue to an OAuth client.
type GrantSpec struct {
	// Client is the OAuth client ID. Required.
	Client string
	// Scopes the tokens hold. They must be a subset of the owner's, or of
	// the refresh token's on refresh. Empty on refresh means all of the
	// refresh token's scopes.
	Scopes []string
	// AccessTTL is the access token's lifetime. Zero means
	// [DefaultAccessTTL] with a refresh token and Policy.OAuthMax without
	// one. It can't exceed Policy.OAuthMax.
	AccessTTL time.Duration
	// Refresh also issues a refresh token, which [Service.RefreshGrant]
	// exchanges for new access tokens. Ignored on refresh.
	Refresh bool
	// Resource is the resource (RFC 8707) the tokens are for, such as an
	// MCP server's canonical URI, at most 512 bytes. Every token of the
	// grant carries it as Principal.Resource, for its whole life. Empty
	// means a token without an audience. On refresh, empty keeps the
	// grant's resource, and any other value must equal it.
	Resource string
}

// Grant holds the tokens issued to an OAuth client.
type Grant struct {
	// Access authenticates requests. It is a SessionOAuth token.
	Access Token
	// Refresh obtains new access tokens. It is zero unless a refresh token
	// was issued.
	Refresh Token
	// Principal is the access token's principal.
	Principal Principal
}

// Grant issues OAuth tokens to a client on behalf of the human behind
// owner, after the human approved the request. owner must be a human
// session that authenticated within [GrantFreshFor], because the grant can
// outlive it by up to a year; otherwise Grant returns
// [ErrStepUpRequired], or [ErrStrongerFactorRequired] when a recovery
// code is its only factor. owner's session must still be live when the grant
// is issued, so revoking the session that approved a pending request
// cancels it; otherwise Grant returns [ErrParentInactive]. The oauth
// package calls it; applications rarely need to.
//
// The grant isn't tied to owner's session: it ends when it expires, after
// Policy.OAuthIdle without use, or with [Service.Revoke] on its refresh
// token's or access token's session, or [Service.RevokeUser]. Revoking a
// refresh token revokes every access token issued under it.
func (s *Service) Grant(ctx context.Context, owner Principal, spec GrantSpec) (Grant, error) {
	if owner.Kind != SessionHuman || owner.Session == "" {
		return Grant{}, fmt.Errorf("%w: only a human session can approve an OAuth grant", ErrInvalidInput)
	}
	if err := s.Require(ctx, owner, NeedGrant); err != nil {
		return Grant{}, err
	}
	if err := validateClient(spec.Client); err != nil {
		return Grant{}, err
	}
	if err := validateResource(spec.Resource); err != nil {
		return Grant{}, err
	}
	scopes, err := normalizeScopes(spec.Scopes)
	if err != nil {
		return Grant{}, err
	}
	if !isSubset(scopes, owner.Scopes) {
		s.RecordAccessDenied(ctx, owner, ActionGrant, ReasonScopeExceeded)
		return Grant{}, ErrScopeExceeded
	}
	ttl, err := s.accessTTL(spec)
	if err != nil {
		return Grant{}, err
	}
	if liveErr := s.approverLive(ctx, owner); liveErr != nil {
		return Grant{}, liveErr
	}
	g, err := s.grant(ctx, owner, spec, scopes, ttl)
	if err != nil {
		return Grant{}, err
	}
	// Check again after the insert: a revocation that committed in
	// between is seen here, and one that commits later revokes the grant
	// too when it revokes the user.
	if err = s.approverLive(ctx, owner); err != nil {
		root := g.Principal.Session
		if g.Principal.Parent != "" {
			root = g.Principal.Parent
		}
		s.revokeUnissued(ctx, root)
		return Grant{}, err
	}
	return g, nil
}

// approverLive returns ErrParentInactive unless owner's session is live.
func (s *Service) approverLive(ctx context.Context, owner Principal) error {
	recs, err := s.store.ListSessions(ctx, owner.User)
	if err != nil {
		return storeErr("list sessions", err)
	}
	now := s.now()
	for i := range recs {
		r := &recs[i]
		if r.ID == owner.Session {
			if r.Kind != SessionHuman || !r.RevokedAt.IsZero() || !now.Before(r.ExpiresAt) {
				return ErrParentInactive
			}
			return nil
		}
	}
	return ErrParentInactive
}

func (s *Service) grant(ctx context.Context, owner Principal, spec GrantSpec, scopes []string, ttl time.Duration) (Grant, error) {
	now := s.now()
	base := SessionRecord{
		User:            owner.User,
		Client:          spec.Client,
		Resource:        spec.Resource,
		Scopes:          scopes,
		CreatedAt:       now,
		AuthenticatedAt: owner.AuthenticatedAt,
		Methods:         slices.Clone(owner.Methods),
		LastSeenAt:      now,
	}
	granted := Event{
		Client: ClientFrom(ctx), Kind: EventOAuthGranted, At: now, User: owner.User,
		Parent: owner.Session, Factor: spec.Client,
	}
	if !spec.Refresh {
		rec := base
		rec.Kind = SessionOAuth
		rec.IdleTimeout = min(s.policy.OAuthIdle, ttl)
		rec.ExpiresAt = now.Add(ttl)
		access, insertErr := s.insert(ctx, &rec, token.KindOAuthAccess, &granted)
		if insertErr != nil {
			return Grant{}, insertErr
		}
		s.emit(ctx, granted)
		return Grant{Access: access, Principal: principalOf(&rec)}, nil
	}
	root := base
	root.Kind = SessionRefresh
	root.IdleTimeout = s.policy.OAuthIdle
	root.ExpiresAt = now.Add(s.policy.OAuthMax)
	refresh, err := s.insert(ctx, &root, token.KindOAuthRefresh, &granted)
	if err != nil {
		return Grant{}, err
	}
	s.emit(ctx, granted)
	access, p, err := s.issueAccess(ctx, &root, scopes, ttl, now)
	if err != nil {
		s.revokeUnissued(ctx, root.ID)
		return Grant{}, err
	}
	return Grant{Access: access, Refresh: refresh, Principal: p}, nil
}

// RefreshGrant exchanges a refresh token for a new access token and a new
// refresh token. The old refresh token keeps working for
// Policy.RotateGrace, so that a retry after a lost response succeeds only
// as a conflict; presenting it after that revokes the grant and every
// access token issued under it.
//
// spec.Client must be the client the refresh token was issued to, and
// spec.Scopes must be a subset of its scopes. Every failure matches
// [ErrUnauthenticated] except a concurrent refresh, which returns
// [ErrRotateConflict], a scope or lifetime the grant doesn't allow, and
// store failures.
func (s *Service) RefreshGrant(ctx context.Context, raw string, spec GrantSpec) (Grant, error) {
	rec, match, err := s.lookup(ctx, raw, "oauth.refresh", lookupRefresh)
	if err != nil {
		return Grant{}, err
	}
	switch {
	case rec.Kind != SessionRefresh:
		return Grant{}, s.rejectToken(ctx, "oauth.refresh", ReasonKindMismatch, &rec)
	case rec.Client != spec.Client:
		return Grant{}, s.rejectToken(ctx, "oauth.refresh", ReasonClientMismatch, &rec)
	case spec.Resource != "" && spec.Resource != rec.Resource:
		s.RecordAccessDenied(ctx, principalOf(&rec), "oauth.refresh", ReasonAudienceMismatch)
		return Grant{}, ErrResourceMismatch
	case match != MatchCurrent:
		return Grant{}, ErrRotateConflict
	}
	scopes := rec.Scopes
	if len(spec.Scopes) > 0 {
		if scopes, err = normalizeScopes(spec.Scopes); err != nil {
			return Grant{}, err
		}
		if !isSubset(scopes, rec.Scopes) {
			s.RecordAccessDenied(ctx, principalOf(&rec), "oauth.refresh", ReasonScopeExceeded)
			return Grant{}, ErrScopeExceeded
		}
	}
	spec.Refresh = true
	ttl, err := s.accessTTL(spec)
	if err != nil {
		return Grant{}, err
	}
	now := s.now()
	access, p, err := s.issueAccess(ctx, &rec, scopes, ttl, now)
	if err != nil {
		return Grant{}, err
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindOAuthRefresh)
	if err != nil {
		s.revokeUnissued(ctx, p.Session)
		return Grant{}, err
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventSessionRotated, At: now, User: rec.User,
		Session: rec.ID, Factor: rec.Client,
	}
	swap := Swap{Old: token.Hash(raw), Next: token.Hash(secret), GraceUntil: now.Add(s.policy.RotateGrace)}
	if err := s.store.SwapToken(ctx, rec.ID, swap, ev); err != nil {
		s.revokeUnissued(ctx, p.Session)
		return Grant{}, storeErr("swap refresh token", err)
	}
	s.emit(ctx, ev)
	return Grant{Access: access, Refresh: newToken(secret, s.prefixLen), Principal: p}, nil
}

// issueAccess creates an access token under the refresh session root.
func (s *Service) issueAccess(
	ctx context.Context, root *SessionRecord, scopes []string, ttl time.Duration, now time.Time,
) (Token, Principal, error) {
	expires := minTime(now.Add(ttl), root.ExpiresAt)
	rec := SessionRecord{
		Kind:            SessionOAuth,
		User:            root.User,
		Client:          root.Client,
		Resource:        root.Resource,
		Parent:          root.ID,
		Scopes:          slices.Clone(scopes),
		CreatedAt:       now,
		AuthenticatedAt: root.AuthenticatedAt,
		Methods:         slices.Clone(root.Methods),
		LastSeenAt:      now,
		IdleTimeout:     expires.Sub(now),
		ExpiresAt:       expires,
	}
	ev := Event{
		Client: ClientFrom(ctx), Kind: EventOAuthTokenIssued, At: now, User: root.User,
		Parent: root.ID, Factor: root.Client,
	}
	tok, err := s.insert(ctx, &rec, token.KindOAuthAccess, &ev)
	if err != nil {
		return Token{}, Principal{}, err
	}
	s.emit(ctx, ev)
	return tok, principalOf(&rec), nil
}

// revokeUnissued revokes a session whose token was never revealed, after
// a later step failed. A failure only leaves a session nobody holds a
// token for, so it is logged, not returned.
func (s *Service) revokeUnissued(ctx context.Context, id SessionID) {
	ev := Event{Client: ClientFrom(ctx), Kind: EventSessionRevoked, At: s.now(), Session: id}
	if _, err := s.store.RevokeTree(ctx, id, ev); err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "revoking an unissued OAuth token failed",
			slog.String("session", string(id)), slog.String("error", err.Error()))
	}
}

func (s *Service) accessTTL(spec GrantSpec) (time.Duration, error) {
	switch ttl := spec.AccessTTL; {
	case ttl < 0:
		return 0, fmt.Errorf("%w: negative AccessTTL", ErrInvalidInput)
	case ttl > s.policy.OAuthMax:
		return 0, ErrExpiryExceeded
	case ttl > 0:
		return ttl, nil
	case spec.Refresh:
		return min(DefaultAccessTTL, s.policy.OAuthMax), nil
	default:
		return s.policy.OAuthMax, nil
	}
}

// Inspect returns the principal of any token that authenticates, refresh
// tokens included, for OAuth introspection and revocation. Every failure
// matches [ErrUnauthenticated], as with [Service.Authenticate]. Don't use
// it to authenticate requests: a refresh token's principal must never be
// accepted as a caller. Inspect doesn't need a [KeyProof] for a token bound
// to a key, and reports the binding in Principal.KeyThumbprint.
func (s *Service) Inspect(ctx context.Context, raw string) (Principal, error) {
	rec, _, err := s.lookup(ctx, raw, "inspect", lookupInspect)
	if err != nil {
		return Principal{}, err
	}
	return principalOf(&rec), nil
}

// maxResourceLen bounds GrantSpec.Resource.
const maxResourceLen = 512

func validateResource(r string) error {
	if r == "" {
		return nil
	}
	if err := validateToken(r, maxResourceLen); err != nil {
		return fmt.Errorf("%w: resource: %w", ErrInvalidInput, err)
	}
	return nil
}

func validateClient(id string) error {
	if err := validateToken(id, maxClientIDLen); err != nil {
		return fmt.Errorf("%w: client: %w", ErrInvalidInput, err)
	}
	return nil
}
