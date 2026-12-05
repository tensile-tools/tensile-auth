package memstore

import (
	"context"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.EmailStore = (*Store)(nil)

// emailsLocked returns the addresses by key and the passwords by user,
// creating them on first use. The caller holds s.mu.
func (s *Store) emailsLocked() (emails map[string]auth.EmailRecord, passwords map[auth.UserID]auth.PasswordRecord) {
	if s.emails == nil {
		s.emails = map[string]auth.EmailRecord{}
		s.passwords = map[auth.UserID]auth.PasswordRecord{}
	}
	return s.emails, s.passwords
}

// emailOfLocked returns u's address. The caller holds s.mu.
func (s *Store) emailOfLocked(u auth.UserID) (auth.EmailRecord, bool) {
	emails, _ := s.emailsLocked()
	for _, r := range emails {
		if r.User == u {
			return r, true
		}
	}
	return auth.EmailRecord{}, false
}

// deleteEmailLocked deletes u's address and password. The caller holds
// s.mu.
func (s *Store) deleteEmailLocked(u auth.UserID) {
	emails, passwords := s.emailsLocked()
	if r, ok := s.emailOfLocked(u); ok {
		delete(emails, r.Key)
	}
	delete(passwords, u)
}

// ClaimEmail implements [auth.EmailStore].
func (s *Store) ClaimEmail(_ context.Context, c auth.EmailClaim) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.First && s.hasMethodLocked(c.Record.User) {
		return auth.ErrFactorExists
	}
	evict, replace, err := s.planClaimLocked(&c)
	if err != nil {
		return err
	}
	emails, passwords := s.emailsLocked()
	r, u := c.Record, c.Record.User
	if evict != "" {
		s.deleteEmailLocked(evict)
		rel := c.Released
		rel.User = evict
		s.appendEvent(rel)
	}
	if replace != "" {
		delete(emails, replace)
	}
	if held, ok := emails[r.Key]; ok {
		held.Address = r.Address
		if held.VerifiedAt.IsZero() {
			held.VerifiedAt = r.VerifiedAt
		}
		r = held
	}
	emails[r.Key] = r
	if c.Hash != "" {
		passwords[u] = auth.PasswordRecord{User: u, Hash: c.Hash, Version: passwords[u].Version + 1, ChangedAt: c.At}
	}
	for i := range c.Events {
		s.appendEvent(c.Events[i])
	}
	return nil
}

// hasMethodLocked reports whether u has any sign-in method. The caller
// holds s.mu.
func (s *Store) hasMethodLocked(u auth.UserID) bool {
	_, passwords := s.emailsLocked()
	_, hasPassword := passwords[u]
	return s.hasEmailLocked(u) || hasPassword || s.hasIdentityLocked(u) || s.hasFactorLocked(u)
}

// planClaimLocked runs the holder and own-address checks of a claim, and
// returns the unverified holder to evict and the user's other address to
// delete. The caller holds s.mu.
func (s *Store) planClaimLocked(c *auth.EmailClaim) (evict auth.UserID, replace string, err error) {
	emails, _ := s.emailsLocked()
	r := &c.Record
	if held, ok := emails[r.Key]; ok && held.User != r.User {
		if held.Verified() || r.VerifiedAt.IsZero() {
			return "", "", auth.ErrFactorExists
		}
		evict = held.User
	}
	if own, ok := s.emailOfLocked(r.User); ok && own.Key != r.Key {
		if !c.Replace {
			return "", "", auth.ErrFactorExists
		}
		replace = own.Key
	}
	return evict, replace, nil
}

// EmailByUser implements [auth.EmailStore].
func (s *Store) EmailByUser(_ context.Context, u auth.UserID) (auth.EmailRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.emailOfLocked(u)
	if !ok {
		return auth.EmailRecord{}, auth.ErrNotFound
	}
	return r, nil
}

// PasswordByEmail implements [auth.EmailStore].
func (s *Store) PasswordByEmail(_ context.Context, key string) (auth.EmailRecord, auth.PasswordRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	emails, passwords := s.emailsLocked()
	r, ok := emails[key]
	if !ok {
		return auth.EmailRecord{}, auth.PasswordRecord{}, auth.ErrNotFound
	}
	return r, passwords[r.User], nil
}

// Password implements [auth.EmailStore].
func (s *Store) Password(_ context.Context, u auth.UserID) (auth.PasswordRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, passwords := s.emailsLocked()
	pw, ok := passwords[u]
	if !ok {
		return auth.PasswordRecord{}, auth.ErrNotFound
	}
	return pw, nil
}

// VerifyEmail implements [auth.EmailStore].
func (s *Store) VerifyEmail(_ context.Context, u auth.UserID, key string, at time.Time, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	emails, _ := s.emailsLocked()
	r, ok := emails[key]
	switch {
	case !ok || r.User != u:
		return auth.ErrNotFound
	case r.Verified():
		return nil
	}
	r.VerifiedAt = at
	emails[key] = r
	s.appendEvent(ev)
	return nil
}

// SetPassword implements [auth.EmailStore].
func (s *Store) SetPassword(_ context.Context, set auth.PasswordSet, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, passwords := s.emailsLocked()
	r, ok := s.emailOfLocked(set.User)
	if !ok || (set.Key != "" && (r.Key != set.Key || !r.Verified())) {
		return auth.ErrNotFound
	}
	pw, has := passwords[set.User]
	switch {
	case set.Want == 0 && has, set.Want != 0 && (!has || pw.Version != set.Want):
		return auth.ErrConflict
	}
	passwords[set.User] = auth.PasswordRecord{User: set.User, Hash: set.Hash, Version: set.Want + 1, ChangedAt: set.At}
	s.appendEvent(ev)
	return nil
}

// RehashPassword implements [auth.EmailStore].
func (s *Store) RehashPassword(_ context.Context, u auth.UserID, old, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, passwords := s.emailsLocked()
	pw, ok := passwords[u]
	switch {
	case !ok:
		return auth.ErrNotFound
	case pw.Hash != old:
		return auth.ErrConflict
	}
	pw.Hash = hash
	passwords[u] = pw
	return nil
}

// DeletePassword implements [auth.EmailStore].
func (s *Store) DeletePassword(_ context.Context, u auth.UserID, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, passwords := s.emailsLocked()
	if _, ok := passwords[u]; !ok {
		return auth.ErrNotFound
	}
	delete(passwords, u)
	s.appendEvent(ev)
	return nil
}

// DeleteEmail implements [auth.EmailStore].
func (s *Store) DeleteEmail(_ context.Context, u auth.UserID, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.emailOfLocked(u); !ok {
		return auth.ErrNotFound
	}
	s.deleteEmailLocked(u)
	s.appendEvent(ev)
	return nil
}
