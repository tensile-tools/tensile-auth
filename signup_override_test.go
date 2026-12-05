package auth_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

func newOverrideFixture(t *testing.T) (*fixture, auth.Principal) {
	t.Helper()
	f := newSignupFixture(t, auth.SignupPolicy{Scopes: sandbox, MaxUnclaimed: 10}, auth.WithSignupOverrides())
	_, admin := f.freshHuman(t, "admin")
	return f, admin
}

func TestOverridesCanOnlyNarrow(t *testing.T) {
	t.Parallel()
	f, admin := newOverrideFixture(t)
	ctx := t.Context()
	for name, o := range map[string]auth.SignupOverride{
		"a larger quota":           {MaxUnclaimed: 11},
		"a longer claim window":    {ClaimWindow: 8 * 24 * time.Hour},
		"a scope outside the code": {Scopes: []string{"repo:own:read", "admin"}},
	} {
		if _, err := f.svc.SetSignupOverride(ctx, admin, o, 0); !errors.Is(err, auth.ErrWidens) {
			t.Errorf("%s: err = %v, want ErrWidens", name, err)
		}
	}
	// Narrowing works and applies at once: fewer scopes, a lower quota,
	// another denied type, and verified types required.
	v, err := f.svc.SetSignupOverride(ctx, admin, auth.SignupOverride{
		Scopes: []string{"repo:own:read"}, MaxUnclaimed: 2, DenyTypes: []string{"Bad-Bot"},
	}, 0)
	if err != nil || v != 1 {
		t.Fatalf("SetSignupOverride = %d, %v", v, err)
	}
	st := f.svc.SignupSettings(t.Context())
	if !slices.Equal(st.Scopes, []string{"repo:own:read"}) || st.MaxUnclaimed != 2 ||
		!slices.Equal(st.DenyTypes, []string{"bad-bot"}) || st.Paused {
		t.Fatalf("settings in effect = %+v", st)
	}
	if code := f.svc.SignupCodeSettings(); code.MaxUnclaimed != 10 || len(code.Scopes) != 2 {
		t.Fatalf("code settings changed: %+v", code)
	}
	reg := f.register(t)
	p, err := f.svc.Authenticate(ctx, reg.Token.Reveal())
	if err != nil || !slices.Equal(p.Scopes, []string{"repo:own:read"}) {
		t.Fatalf("a new agent holds %v (%v), want only repo:own:read", p.Scopes, err)
	}
	_, err = f.svc.RegisterAgent(ctx, auth.SignupRequest{Name: "Denied", Type: "bad-bot"})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonTypeDenied)
}

func TestPauseStopsSignupsButNotExistingAgents(t *testing.T) {
	t.Parallel()
	f, admin := newOverrideFixture(t)
	reg := f.register(t)
	if _, err := f.svc.SetSignupOverride(t.Context(), admin, auth.SignupOverride{Paused: true}, 0); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Late", Type: "claude-code"})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonSignupPaused)
	if _, err = f.svc.Authenticate(t.Context(), reg.Token.Reveal()); err != nil {
		t.Fatalf("an agent that signed up before the pause stopped working: %v", err)
	}
	if !f.svc.SignupSettings(t.Context()).Paused {
		t.Fatal("settings don't say signup is paused")
	}
}

func TestChangingOverridesNeedsAFreshMultiFactorHumanAndTheVersion(t *testing.T) {
	t.Parallel()
	f, admin := newOverrideFixture(t)
	ctx := t.Context()
	_, plain := f.human(t, "plain") // no proofs: not multi-factor
	if _, err := f.svc.SetSignupOverride(ctx, plain, auth.SignupOverride{Paused: true}, 0); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("a single-factor session: err = %v, want ErrStepUpRequired", err)
	}
	if _, err := f.svc.SetSignupOverride(auth.WithActor(ctx, admin), admin, auth.SignupOverride{Paused: true}, 0); err != nil {
		t.Fatal(err)
	}
	// Someone else changed it since: a stale version is refused.
	if _, err := f.svc.SetSignupOverride(ctx, admin, auth.SignupOverride{}, 0); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("a stale version: err = %v, want ErrConflict", err)
	}
	f.clock.Advance(auth.SignupOverrideFreshFor + time.Second)
	if _, err := f.svc.SetSignupOverride(ctx, admin, auth.SignupOverride{}, 1); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("a stale session: err = %v, want ErrStepUpRequired", err)
	}
	// The change is audited with its actor and the new override.
	evs, err := f.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventSignupSettingsChanged}, Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].Count != 1 || evs[0].Actor.User != "admin" || evs[0].Detail != `{"paused":true,"scopes":null}` {
		t.Fatalf("events = %+v, %v", evs, err)
	}
}

func TestOtherServersSeeAChangeWithinSeconds(t *testing.T) {
	t.Parallel()
	f, admin := newOverrideFixture(t)
	other := f.withSignup(t, auth.WithSignup(auth.SignupPolicy{Scopes: sandbox, MaxUnclaimed: 10}), auth.WithSignupOverrides())
	if _, err := f.svc.SetSignupOverride(t.Context(), admin, auth.SignupOverride{Paused: true}, 0); err != nil {
		t.Fatal(err)
	}
	// The other server's copy is fresh for up to 5 seconds, then reloads.
	f.clock.Advance(6 * time.Second)
	_, err := other.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Elsewhere", Type: "claude-code"})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonSignupPaused)
}

// overrideOutage fails SignupOverride, as a store that's unreachable.
type overrideOutage struct{ *memstore.Store }

func (overrideOutage) SignupOverride(context.Context) (auth.SignupOverride, int64, error) {
	return auth.SignupOverride{}, 0, errors.New("database unreachable")
}

func TestAServerThatNeverLoadedTheOverrideFailsClosed(t *testing.T) {
	t.Parallel()
	store := overrideOutage{memstore.New()}
	svc, err := auth.New(store, auth.WithSignup(auth.SignupPolicy{Scopes: sandbox}), auth.WithSignupOverrides())
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.RegisterAgent(t.Context(), auth.SignupRequest{Name: "Early", Type: "claude-code"})
	wantReason(t, err, auth.ErrSignupRejected, auth.ReasonSignupPaused)
	if st := svc.SignupSettings(t.Context()); !st.Paused || len(st.Scopes) != 0 {
		t.Fatalf("settings while the override can't load = %+v, want paused with an empty sandbox", st)
	}
}

func TestOverridesNeedToBeTurnedOn(t *testing.T) {
	t.Parallel()
	f := newSignupFixture(t, signupPolicy())
	_, admin := f.freshHuman(t, "admin")
	if _, err := f.svc.SetSignupOverride(t.Context(), admin, auth.SignupOverride{Paused: true}, 0); !errors.Is(err, auth.ErrOverridesOff) {
		t.Fatalf("err = %v, want ErrOverridesOff", err)
	}
	if f.svc.SignupOverridesOn() {
		t.Fatal("overrides report on without WithSignupOverrides")
	}
}
