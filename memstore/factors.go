package memstore

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.FactorStore = (*Store)(nil)

type factors struct {
	totp        map[auth.UserID]auth.TOTPRecord
	recovery    map[[32]byte]auth.UserID
	ceremonies  map[[32]byte]auth.Ceremony
	handles     map[auth.UserID][]byte
	credentials map[string]auth.CredentialRecord // keyed by string(ID)
}

func (s *Store) factorsLocked() *factors {
	if s.f == nil {
		s.f = &factors{
			totp:        map[auth.UserID]auth.TOTPRecord{},
			recovery:    map[[32]byte]auth.UserID{},
			ceremonies:  map[[32]byte]auth.Ceremony{},
			handles:     map[auth.UserID][]byte{},
			credentials: map[string]auth.CredentialRecord{},
		}
	}
	return s.f
}

// PutCeremony implements [auth.FactorStore].
func (s *Store) PutCeremony(_ context.Context, c auth.Ceremony) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	if _, ok := f.ceremonies[c.ID]; ok {
		return auth.ErrConflict
	}
	c.Data = bytes.Clone(c.Data)
	f.ceremonies[c.ID] = c
	return nil
}

// ConsumeCeremony implements [auth.FactorStore].
func (s *Store) ConsumeCeremony(_ context.Context, id [32]byte, now time.Time, kinds ...string) (auth.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	c, ok := f.ceremonies[id]
	if !ok || !slices.Contains(kinds, c.Kind) {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	delete(f.ceremonies, id)
	if !now.Before(c.ExpiresAt) {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	c.Data = bytes.Clone(c.Data)
	return c, nil
}

// CeremonyByID implements [auth.FactorStore].
func (s *Store) CeremonyByID(_ context.Context, id [32]byte, now time.Time) (auth.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.factorsLocked().ceremonies[id]
	if !ok || !now.Before(c.ExpiresAt) {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	c.Data = bytes.Clone(c.Data)
	return c, nil
}

// UserHandle implements [auth.FactorStore].
func (s *Store) UserHandle(_ context.Context, u auth.UserID, fresh []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	if h, ok := f.handles[u]; ok {
		return bytes.Clone(h), nil
	}
	if fresh == nil {
		return nil, auth.ErrNotFound
	}
	f.handles[u] = bytes.Clone(fresh)
	return bytes.Clone(fresh), nil
}

// UserByHandle implements [auth.FactorStore].
func (s *Store) UserByHandle(_ context.Context, h []byte) (auth.UserID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for u, handle := range s.factorsLocked().handles {
		if bytes.Equal(handle, h) {
			return u, nil
		}
	}
	return "", auth.ErrNotFound
}

// InsertCredential implements [auth.FactorStore].
func (s *Store) InsertCredential(_ context.Context, c auth.CredentialRecord, first bool, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	if _, dup := f.credentials[string(c.ID)]; dup {
		return auth.ErrFactorExists
	}
	if first && s.hasFactorLocked(c.User) {
		return auth.ErrFactorExists
	}
	f.credentials[string(c.ID)] = cloneCredential(&c)
	s.appendEvent(ev)
	return nil
}

// CredentialByID implements [auth.FactorStore].
func (s *Store) CredentialByID(_ context.Context, id []byte) (auth.CredentialRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.factorsLocked().credentials[string(id)]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	return cloneCredential(&c), nil
}

// ListCredentials implements [auth.FactorStore].
func (s *Store) ListCredentials(_ context.Context, u auth.UserID) ([]auth.CredentialRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.CredentialRecord
	creds := s.factorsLocked().credentials
	for id := range creds {
		if c := creds[id]; c.User == u {
			out = append(out, cloneCredential(&c))
		}
	}
	slices.SortFunc(out, func(a, b auth.CredentialRecord) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), bytes.Compare(a.ID, b.ID))
	})
	return out, nil
}

// UpdateCredentialUse implements [auth.FactorStore].
func (s *Store) UpdateCredentialUse(_ context.Context, id []byte, prevCount uint32, c auth.CredentialRecord, ev *auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	cur, ok := f.credentials[string(id)]
	switch {
	case !ok:
		return auth.ErrNotFound
	case cur.SignCount != prevCount:
		return auth.ErrConflict
	}
	cur.SignCount, cur.BackupState, cur.LastUsedAt = c.SignCount, c.BackupState, c.LastUsedAt
	if !c.CloneWarnedAt.IsZero() {
		cur.CloneWarnedAt = c.CloneWarnedAt
	}
	cur.Data = bytes.Clone(c.Data)
	f.credentials[string(id)] = cur
	if ev != nil {
		s.appendEvent(*ev)
	}
	return nil
}

// DeleteCredential implements [auth.FactorStore].
func (s *Store) DeleteCredential(_ context.Context, u auth.UserID, id []byte, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	c, ok := f.credentials[string(id)]
	if !ok || c.User != u {
		return auth.ErrNotFound
	}
	delete(f.credentials, string(id))
	s.appendEvent(ev)
	return nil
}

// RenameCredential implements [auth.FactorStore].
func (s *Store) RenameCredential(_ context.Context, u auth.UserID, id []byte, name string, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	c, ok := f.credentials[string(id)]
	if !ok || c.User != u {
		return auth.ErrNotFound
	}
	c.Name = name
	f.credentials[string(id)] = c
	s.appendEvent(ev)
	return nil
}

// DeleteUserFactors implements [auth.FactorStore].
func (s *Store) DeleteUserFactors(_ context.Context, u auth.UserID, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	for id := range f.credentials {
		if f.credentials[id].User == u {
			delete(f.credentials, id)
		}
	}
	delete(f.handles, u)
	delete(f.totp, u)
	f.deleteRecovery(u)
	s.deleteIdentitiesLocked(u)
	s.deleteEmailLocked(u)
	s.appendEvent(ev)
	return nil
}

// ReplaceRecoveryCodes implements [auth.FactorStore].
func (s *Store) ReplaceRecoveryCodes(_ context.Context, u auth.UserID, hashes [][32]byte, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	f.deleteRecovery(u)
	for _, h := range hashes {
		f.recovery[h] = u
	}
	s.appendEvent(ev)
	return nil
}

// ConsumeRecoveryCode implements [auth.FactorStore].
func (s *Store) ConsumeRecoveryCode(_ context.Context, h [32]byte, ev auth.Event) (auth.UserID, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	u, ok := f.recovery[h]
	if !ok {
		return "", 0, auth.ErrNotFound
	}
	delete(f.recovery, h)
	ev.User = u
	s.appendEvent(ev)
	return u, f.countRecovery(u), nil
}

// RecoveryCodeOwner implements [auth.FactorStore].
func (s *Store) RecoveryCodeOwner(_ context.Context, h [32]byte) (auth.UserID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.factorsLocked().recovery[h]; ok {
		return u, nil
	}
	return "", auth.ErrNotFound
}

// CountRecoveryCodes implements [auth.FactorStore].
func (s *Store) CountRecoveryCodes(_ context.Context, u auth.UserID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factorsLocked().countRecovery(u), nil
}

func (f *factors) deleteRecovery(u auth.UserID) {
	for h, owner := range f.recovery {
		if owner == u {
			delete(f.recovery, h)
		}
	}
}

func (f *factors) countRecovery(u auth.UserID) int {
	n := 0
	for _, owner := range f.recovery {
		if owner == u {
			n++
		}
	}
	return n
}

// DeleteExpiredCeremonies implements [auth.FactorStore].
func (s *Store) DeleteExpiredCeremonies(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	n := 0
	for id := range f.ceremonies {
		if f.ceremonies[id].ExpiresAt.Before(before) {
			delete(f.ceremonies, id)
			n++
		}
	}
	return n, nil
}

func cloneCredential(c *auth.CredentialRecord) auth.CredentialRecord {
	out := *c
	out.ID, out.Data = bytes.Clone(c.ID), bytes.Clone(c.Data)
	return out
}

// PutTOTP implements [auth.FactorStore].
func (s *Store) PutTOTP(_ context.Context, r auth.TOTPRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	if cur, ok := f.totp[r.User]; ok && !cur.ConfirmedAt.IsZero() && cur.DisabledAt.IsZero() {
		return auth.ErrFactorExists
	}
	r.Sealed = bytes.Clone(r.Sealed)
	f.totp[r.User] = r
	return nil
}

// TOTP implements [auth.FactorStore].
func (s *Store) TOTP(_ context.Context, u auth.UserID) (auth.TOTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.factorsLocked().totp[u]
	if !ok {
		return auth.TOTPRecord{}, auth.ErrNotFound
	}
	r.Sealed = bytes.Clone(r.Sealed)
	return r, nil
}

// AdvanceTOTP implements [auth.FactorStore].
func (s *Store) AdvanceTOTP(_ context.Context, u auth.UserID, step int64, at time.Time, sealed []byte, ev *auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	r, ok := f.totp[u]
	switch {
	case !ok:
		return auth.ErrNotFound
	case step <= r.LastStep || !r.DisabledAt.IsZero():
		return auth.ErrConflict
	}
	r.LastStep, r.Failures = step, 0
	if r.ConfirmedAt.IsZero() {
		r.ConfirmedAt = at
	}
	if sealed != nil {
		r.Sealed = bytes.Clone(sealed)
	}
	f.totp[u] = r
	if ev != nil {
		s.appendEvent(*ev)
	}
	return nil
}

// FailTOTP implements [auth.FactorStore].
func (s *Store) FailTOTP(_ context.Context, u auth.UserID, limit int, at time.Time, lockEv auth.Event) (failures int, locked bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	r, ok := f.totp[u]
	if !ok {
		return 0, false, auth.ErrNotFound
	}
	r.Failures++
	if r.DisabledAt.IsZero() && r.Failures >= limit {
		r.DisabledAt = at
		s.appendEvent(lockEv)
	}
	f.totp[u] = r
	return r.Failures, !r.DisabledAt.IsZero(), nil
}

// DeleteTOTP implements [auth.FactorStore].
func (s *Store) DeleteTOTP(_ context.Context, u auth.UserID, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.factorsLocked()
	if _, ok := f.totp[u]; !ok {
		return auth.ErrNotFound
	}
	delete(f.totp, u)
	s.appendEvent(ev)
	return nil
}
