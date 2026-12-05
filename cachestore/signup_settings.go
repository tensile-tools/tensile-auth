package cachestore

import (
	"context"

	auth "tensile.tools/auth"
)

// signupSettings adds [auth.SignupSettingsStore] to a Store whose wrapped
// store has it.
type signupSettings struct {
	c  *cache
	st auth.SignupSettingsStore
}

var _ auth.SignupSettingsStore = signupSettings{}

// SignupOverride implements [auth.SignupSettingsStore] by passing through.
func (s signupSettings) SignupOverride(ctx context.Context) (auth.SignupOverride, int64, error) {
	return s.st.SignupOverride(ctx)
}

// PutSignupOverride implements [auth.SignupSettingsStore] and clears the
// cache, because narrowing the sandbox changes what cached unclaimed
// sessions may hold.
func (s signupSettings) PutSignupOverride(ctx context.Context, o auth.SignupOverride, version int64, ev auth.Event) (int64, error) {
	v, err := s.st.PutSignupOverride(ctx, o, version, ev)
	s.c.Invalidate()
	return v, err
}
