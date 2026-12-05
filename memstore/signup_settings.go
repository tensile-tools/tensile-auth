package memstore

import (
	"context"
	"slices"

	auth "tensile.tools/auth"
)

var _ auth.SignupSettingsStore = (*Store)(nil)

// SignupOverride implements [auth.SignupSettingsStore].
func (s *Store) SignupOverride(context.Context) (auth.SignupOverride, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneOverride(s.override), s.overrideVersion, nil
}

// PutSignupOverride implements [auth.SignupSettingsStore].
func (s *Store) PutSignupOverride(_ context.Context, o auth.SignupOverride, version int64, ev auth.Event) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version != s.overrideVersion {
		return 0, auth.ErrConflict
	}
	s.override, s.overrideVersion = cloneOverride(o), version+1
	ev.Count = int(s.overrideVersion)
	s.appendEvent(ev)
	return s.overrideVersion, nil
}

func cloneOverride(o auth.SignupOverride) auth.SignupOverride {
	o.Scopes = slices.Clone(o.Scopes)
	o.DenyTypes = slices.Clone(o.DenyTypes)
	return o
}
