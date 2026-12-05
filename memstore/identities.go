package memstore

import (
	"cmp"
	"context"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.IdentityStore = (*Store)(nil)

type identityKey struct{ issuer, subject string }

// identitiesLocked returns the identities. The caller holds s.mu.
func (s *Store) identitiesLocked() map[identityKey]auth.IdentityRecord {
	if s.identities == nil {
		s.identities = map[identityKey]auth.IdentityRecord{}
	}
	return s.identities
}

// InsertIdentity implements [auth.IdentityStore].
func (s *Store) InsertIdentity(_ context.Context, r auth.IdentityRecord, first bool, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.identitiesLocked()
	key := identityKey{r.Issuer, r.Subject}
	if _, dup := ids[key]; dup {
		return auth.ErrFactorExists
	}
	if first && (s.hasIdentityLocked(r.User) || s.hasFactorLocked(r.User) || s.hasEmailLocked(r.User)) {
		return auth.ErrFactorExists
	}
	ids[key] = r
	s.appendEvent(ev)
	return nil
}

func (s *Store) hasIdentityLocked(u auth.UserID) bool {
	for _, r := range s.identitiesLocked() {
		if r.User == u {
			return true
		}
	}
	return false
}

// hasEmailLocked reports whether u has an address. The caller holds s.mu.
func (s *Store) hasEmailLocked(u auth.UserID) bool {
	_, ok := s.emailOfLocked(u)
	return ok
}

// hasFactorLocked reports whether u has a passkey credential, a recovery
// code, or a TOTP factor. The caller holds s.mu.
func (s *Store) hasFactorLocked(u auth.UserID) bool {
	f := s.factorsLocked()
	if _, ok := f.totp[u]; ok {
		return true
	}
	for id := range f.credentials {
		if f.credentials[id].User == u {
			return true
		}
	}
	for _, owner := range f.recovery {
		if owner == u {
			return true
		}
	}
	return false
}

// IdentityByKey implements [auth.IdentityStore].
func (s *Store) IdentityByKey(_ context.Context, issuer, subject string) (auth.IdentityRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.identitiesLocked()[identityKey{issuer, subject}]
	if !ok {
		return auth.IdentityRecord{}, auth.ErrNotFound
	}
	return r, nil
}

// ListIdentities implements [auth.IdentityStore].
func (s *Store) ListIdentities(_ context.Context, u auth.UserID) ([]auth.IdentityRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.IdentityRecord
	for _, r := range s.identitiesLocked() {
		if r.User == u {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b auth.IdentityRecord) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.Issuer, b.Issuer), cmp.Compare(a.Subject, b.Subject))
	})
	return out, nil
}

// TouchIdentity implements [auth.IdentityStore].
func (s *Store) TouchIdentity(_ context.Context, issuer, subject string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.identitiesLocked()
	key := identityKey{issuer, subject}
	r, ok := ids[key]
	if !ok {
		return auth.ErrNotFound
	}
	if at.After(r.LastUsedAt) {
		r.LastUsedAt = at
		ids[key] = r
	}
	return nil
}

// DeleteIdentity implements [auth.IdentityStore].
func (s *Store) DeleteIdentity(_ context.Context, u auth.UserID, issuer, subject string, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.identitiesLocked()
	key := identityKey{issuer, subject}
	if r, ok := ids[key]; !ok || r.User != u {
		return auth.ErrNotFound
	}
	delete(ids, key)
	s.appendEvent(ev)
	return nil
}

// deleteIdentitiesLocked deletes every identity of u. The caller holds
// s.mu.
func (s *Store) deleteIdentitiesLocked(u auth.UserID) {
	for key, r := range s.identitiesLocked() {
		if r.User == u {
			delete(s.identities, key)
		}
	}
}
