package memstore

import (
	"bytes"
	"cmp"
	"context"
	"slices"

	auth "tensile.tools/auth"
)

var _ auth.TransferStore = (*Store)(nil)

// ExportUsers implements [auth.TransferStore]. It copies every record
// under the lock, then calls fn without it, so fn may use the store.
func (s *Store) ExportUsers(ctx context.Context, fn func(auth.UserExport) error) error {
	s.mu.Lock()
	users := s.exportLocked()
	s.mu.Unlock()
	for i := range users {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(users[i]); err != nil {
			return err
		}
	}
	return nil
}

// exportLocked returns a copy of every user's sign-in records, in user ID
// order. The caller holds s.mu.
func (s *Store) exportLocked() []auth.UserExport {
	by := map[auth.UserID]*auth.UserExport{}
	user := func(u auth.UserID) *auth.UserExport {
		if by[u] == nil {
			by[u] = &auth.UserExport{User: u}
		}
		return by[u]
	}
	emails, passwords := s.emailsLocked()
	for _, r := range emails {
		user(r.User).Email = &r
	}
	for _, p := range passwords {
		user(p.User).Password = &p
	}
	f := s.factorsLocked()
	for u, h := range f.handles {
		user(u).Handle = bytes.Clone(h)
	}
	for id := range f.credentials {
		c := f.credentials[id]
		x := user(c.User)
		x.Credentials = append(x.Credentials, cloneCredential(&c))
	}
	for u := range f.totp {
		r := f.totp[u]
		r.Sealed = bytes.Clone(r.Sealed)
		user(u).TOTP = &r
	}
	for h, u := range f.recovery {
		x := user(u)
		x.RecoveryCodes = append(x.RecoveryCodes, h)
	}
	for _, r := range s.identitiesLocked() {
		x := user(r.User)
		x.Identities = append(x.Identities, r)
	}
	out := make([]auth.UserExport, 0, len(by))
	for _, x := range by {
		slices.SortFunc(x.Credentials, func(a, b auth.CredentialRecord) int { return bytes.Compare(a.ID, b.ID) })
		slices.SortFunc(x.RecoveryCodes, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		slices.SortFunc(x.Identities, func(a, b auth.IdentityRecord) int {
			return cmp.Or(cmp.Compare(a.Issuer, b.Issuer), cmp.Compare(a.Subject, b.Subject))
		})
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b auth.UserExport) int { return cmp.Compare(a.User, b.User) })
	return out
}

// ExportAgents implements [auth.TransferStore].
func (s *Store) ExportAgents(ctx context.Context, fn func(auth.Agent) error) error {
	s.mu.Lock()
	var agents []auth.Agent
	for _, a := range s.agents {
		if a.Owner != "" {
			agents = append(agents, cloneAgent(a))
		}
	}
	s.mu.Unlock()
	slices.SortFunc(agents, func(a, b auth.Agent) int { return cmp.Compare(a.ID, b.ID) })
	for i := range agents {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(agents[i]); err != nil {
			return err
		}
	}
	return nil
}

// ImportUsers implements [auth.TransferStore].
func (s *Store) ImportUsers(_ context.Context, in auth.Import, ev auth.Event) (auth.ImportResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !in.Merge && s.hasSignInRecordsLocked() {
		return auth.ImportResult{}, auth.ErrTargetNotEmpty
	}
	// Plan first against the store and the records planned so far, so a
	// refused import changes nothing.
	p := importPlan{
		s: s, emails: map[string]bool{}, handles: map[string]bool{}, creds: map[string]bool{},
		codes: map[[32]byte]bool{}, ids: map[identityKey]bool{}, users: map[auth.UserID]bool{}, agents: map[auth.AgentID]bool{},
	}
	var res auth.ImportResult
	var users []*auth.UserExport
	for i := range in.Users {
		u := &in.Users[i]
		if record := p.userConflict(u); record != "" {
			res.Skipped = append(res.Skipped, auth.ImportConflict{User: u.User, Record: record})
			continue
		}
		p.reserve(u)
		users = append(users, u)
	}
	var agents []auth.Agent
	for i := range in.Agents {
		a := &in.Agents[i]
		if !p.users[a.Owner] {
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictOwner})
			continue
		}
		if _, ok := s.agents[a.ID]; ok || p.agents[a.ID] {
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictAgent})
			continue
		}
		p.agents[a.ID] = true
		agents = append(agents, cloneAgent(a))
	}
	if len(res.Skipped) > 0 && !in.Merge {
		return res, auth.ErrImportConflict
	}
	for _, u := range users {
		s.importUserLocked(u)
	}
	for i := range agents {
		s.agents[agents[i].ID] = &agents[i]
	}
	res.Users, res.Agents = len(users), len(agents)
	ev.Count = res.Users
	s.appendEvent(ev)
	return res, nil
}

// hasSignInRecordsLocked reports whether the store holds any record that
// ExportUsers exports. The caller holds s.mu.
func (s *Store) hasSignInRecordsLocked() bool {
	emails, passwords := s.emailsLocked()
	f := s.factorsLocked()
	return len(emails) > 0 || len(passwords) > 0 || len(f.handles) > 0 || len(f.credentials) > 0 ||
		len(f.totp) > 0 || len(f.recovery) > 0 || len(s.identitiesLocked()) > 0
}

// importPlan finds conflicts with the store and among the records of
// one import.
type importPlan struct {
	s       *Store
	emails  map[string]bool
	handles map[string]bool
	creds   map[string]bool
	codes   map[[32]byte]bool
	ids     map[identityKey]bool
	users   map[auth.UserID]bool
	agents  map[auth.AgentID]bool
}

// userConflict returns what u's first conflicting record collides with,
// or empty. The caller holds s.mu.
func (p *importPlan) userConflict(u *auth.UserExport) string {
	s, f := p.s, p.s.factorsLocked()
	_, hasHandle := f.handles[u.User]
	if p.users[u.User] || s.hasMethodLocked(u.User) || hasHandle {
		return auth.ConflictUser
	}
	emails, _ := s.emailsLocked()
	if u.Email != nil {
		if _, ok := emails[u.Email.Key]; ok || p.emails[u.Email.Key] {
			return auth.ConflictEmail
		}
	}
	if u.Handle != nil && (p.handles[string(u.Handle)] || handleTaken(f.handles, u.Handle)) {
		return auth.ConflictHandle
	}
	return p.factorConflict(u)
}

// factorConflict returns what u's first conflicting credential, recovery
// code, or identity collides with, or empty. The caller holds s.mu.
func (p *importPlan) factorConflict(u *auth.UserExport) string {
	s, f := p.s, p.s.factorsLocked()
	for i := range u.Credentials {
		id := u.Credentials[i].ID
		if _, ok := f.credentials[string(id)]; ok || p.creds[string(id)] {
			return auth.ConflictCredential
		}
	}
	for _, h := range u.RecoveryCodes {
		if _, ok := f.recovery[h]; ok || p.codes[h] {
			return auth.ConflictRecoveryCode
		}
	}
	for _, r := range u.Identities {
		key := identityKey{r.Issuer, r.Subject}
		if _, ok := s.identitiesLocked()[key]; ok || p.ids[key] {
			return auth.ConflictIdentity
		}
	}
	return ""
}

// handleTaken reports whether any user holds the handle h.
func handleTaken(handles map[auth.UserID][]byte, h []byte) bool {
	for _, held := range handles {
		if bytes.Equal(held, h) {
			return true
		}
	}
	return false
}

// reserve records u's keys, so a later user with the same keys conflicts.
func (p *importPlan) reserve(u *auth.UserExport) {
	p.users[u.User] = true
	if u.Email != nil {
		p.emails[u.Email.Key] = true
	}
	if u.Handle != nil {
		p.handles[string(u.Handle)] = true
	}
	for i := range u.Credentials {
		p.creds[string(u.Credentials[i].ID)] = true
	}
	for _, h := range u.RecoveryCodes {
		p.codes[h] = true
	}
	for _, r := range u.Identities {
		p.ids[identityKey{r.Issuer, r.Subject}] = true
	}
}

// importUserLocked stores every record of u, which has no conflicts. The
// caller holds s.mu.
func (s *Store) importUserLocked(u *auth.UserExport) {
	emails, passwords := s.emailsLocked()
	if u.Email != nil {
		r := *u.Email
		r.User = u.User
		emails[r.Key] = r
	}
	if u.Password != nil {
		r := *u.Password
		r.User = u.User
		passwords[u.User] = r
	}
	f := s.factorsLocked()
	if u.Handle != nil {
		f.handles[u.User] = bytes.Clone(u.Handle)
	}
	for i := range u.Credentials {
		c := cloneCredential(&u.Credentials[i])
		c.User = u.User
		f.credentials[string(c.ID)] = c
	}
	if u.TOTP != nil {
		r := *u.TOTP
		r.User, r.Sealed = u.User, bytes.Clone(r.Sealed)
		f.totp[u.User] = r
	}
	for _, h := range u.RecoveryCodes {
		f.recovery[h] = u.User
	}
	ids := s.identitiesLocked()
	for _, r := range u.Identities {
		r.User = u.User
		ids[identityKey{r.Issuer, r.Subject}] = r
	}
}
