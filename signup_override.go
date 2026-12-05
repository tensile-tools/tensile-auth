package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// SignupOverride narrows the signup policy set in code, at runtime, from
// the store. It can only narrow: it can pause signup, lower the quota,
// shorten the claim window, take scopes out of the sandbox, deny more
// agent types, and require verified types. It can't turn signup on, widen
// anything, or change the hooks, which are code. A compromised admin can
// therefore stop signups but never open them up.
//
// The zero SignupOverride changes nothing. Turn overrides on with
// [WithSignupOverrides].
type SignupOverride struct {
	// Paused stops new signups. Agents already signed up keep working.
	Paused bool `json:"paused,omitempty"`
	// MaxUnclaimed lowers the quota. Zero keeps the code value.
	MaxUnclaimed int `json:"max_unclaimed,omitempty"`
	// ClaimWindow shortens how long new unclaimed agents live. Zero keeps
	// the code value.
	ClaimWindow time.Duration `json:"claim_window,omitempty"`
	// Scopes, when not nil, replaces the sandbox with these scopes, which
	// must be in the code sandbox. An empty, non-nil list empties it.
	Scopes []string `json:"scopes"`
	// DenyTypes adds agent types to the code deny list.
	DenyTypes []string `json:"deny_types,omitempty"`
	// RequireVerifiedType, when true, requires verified agent types even if
	// the code policy doesn't.
	RequireVerifiedType bool `json:"require_verified_type,omitempty"`
}

// SignupSettingsStore is implemented by stores that keep a
// [SignupOverride]. memstore, sqlitestore, and pgstore implement it.
type SignupSettingsStore interface {
	// SignupOverride returns the stored override and its version, or the
	// zero override and version 0 when none is stored.
	SignupOverride(ctx context.Context) (SignupOverride, int64, error)
	// PutSignupOverride stores o as version+1, but only if the stored
	// version is version; otherwise it returns ErrConflict. It records ev,
	// with Count set to the new version, in the same transaction, and
	// returns the new version.
	PutSignupOverride(ctx context.Context, o SignupOverride, version int64, ev Event) (int64, error)
}

// Errors for signup overrides.
var (
	// ErrOverridesOff means the service doesn't use signup overrides, or
	// signup is off in code.
	ErrOverridesOff = errors.New("auth: signup overrides are off")
	// ErrWidens means a SignupOverride would widen the code policy.
	ErrWidens = errors.New("auth: a signup override can only narrow the code policy")
)

// ReasonSignupPaused is recorded when a signup is refused because an
// override paused signup, or because the service hasn't loaded the
// override yet.
const ReasonSignupPaused Reason = "signup_paused"

// EventSignupSettingsChanged is an admin changing the signup override.
// Count is the new version, Detail the override as JSON, and Actor who
// changed it.
const EventSignupSettingsChanged EventKind = "signup_settings_changed"

const (
	// overrideRefresh is how stale a server's copy of the override may be
	// before the next use reloads it.
	overrideRefresh = 5 * time.Second
	// overrideLoadTimeout bounds one load of the override.
	overrideLoadTimeout = 2 * time.Second
	// SignupOverrideFreshFor is how recently the human changing the
	// override must have authenticated.
	SignupOverrideFreshFor = 10 * time.Minute
)

// WithSignupOverrides makes the service read a [SignupOverride] from the
// store, which must implement [SignupSettingsStore], and apply it on top of
// the code policy. Every server reloads it at most 5 seconds after use
// finds it stale, and at once after a change made through it. A server
// that hasn't loaded it yet refuses new signups and holds unclaimed agents
// to an empty sandbox, so a pause can never be missed.
func WithSignupOverrides() Option {
	return func(s *Service) { s.overrides = &overrideCache{} }
}

// overrideCache is a server's copy of the stored override.
type overrideCache struct {
	state   atomic.Pointer[overrideState]
	loading sync.Mutex
}

type overrideState struct {
	o        SignupOverride
	version  int64
	loadedAt time.Time
}

// checkOverrides checks that overrides can work, and loads the override
// once. A failed load is logged, and the service starts paused until a
// later use loads it.
func (s *Service) checkOverrides() error {
	if s.overrides == nil || s.signup == nil {
		return nil
	}
	if _, ok := s.store.(SignupSettingsStore); !ok {
		return fmt.Errorf("%w: WithSignupOverrides needs a store that implements SignupSettingsStore", ErrInvalidInput)
	}
	ctx, cancel := context.WithTimeout(context.Background(), overrideLoadTimeout)
	defer cancel()
	if err := s.loadOverride(ctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "auth: loading the signup override failed; signup is paused until it loads",
			slog.String("error", err.Error()))
	}
	return nil
}

// signupPolicy returns the signup policy in effect: the code policy
// narrowed by the override, or nil when signup is off in code. paused
// reports whether new signups are stopped.
func (s *Service) signupPolicy(ctx context.Context) (p *SignupPolicy, paused bool) {
	if s.signup == nil {
		return nil, false
	}
	if s.overrides == nil {
		return s.signup, false
	}
	st := s.overrideState(ctx)
	if st == nil {
		closed := *s.signup
		closed.Scopes = []string{}
		return &closed, true
	}
	eff := narrow(s.signup, &st.o)
	return eff, st.o.Paused
}

// overrideState returns the cached override, reloading it first when it
// is stale and no other request is reloading it. It returns nil when the
// override has never loaded.
func (s *Service) overrideState(ctx context.Context) *overrideState {
	c := s.overrides
	st := c.state.Load()
	if st != nil && s.now().Sub(st.loadedAt) < overrideRefresh {
		return st
	}
	if !c.loading.TryLock() {
		return st
	}
	defer c.loading.Unlock()
	// The reload ignores the request's cancellation, so a client that
	// hangs up can't leave every server on an old override.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overrideLoadTimeout)
	defer cancel()
	if err := s.loadOverride(lctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "auth: loading the signup override failed; keeping the last one",
			slog.String("error", err.Error()))
	}
	return c.state.Load()
}

func (s *Service) loadOverride(ctx context.Context) error {
	st, ok := s.store.(SignupSettingsStore)
	if !ok {
		return errors.New("auth: the store doesn't implement SignupSettingsStore")
	}
	o, v, err := st.SignupOverride(ctx)
	if err != nil {
		return err
	}
	s.overrides.state.Store(&overrideState{o: o, version: v, loadedAt: s.now()})
	return nil
}

// narrow returns code narrowed by o.
func narrow(code *SignupPolicy, o *SignupOverride) *SignupPolicy {
	p := *code
	if o.MaxUnclaimed > 0 {
		p.MaxUnclaimed = min(p.MaxUnclaimed, o.MaxUnclaimed)
	}
	if o.ClaimWindow > 0 {
		p.ClaimWindow = min(p.ClaimWindow, o.ClaimWindow)
		p.SessionIdle = min(p.SessionIdle, p.ClaimWindow)
	}
	if o.Scopes != nil {
		p.Scopes = slices.DeleteFunc(slices.Clone(o.Scopes), func(sc string) bool {
			_, found := slices.BinarySearch(code.Scopes, sc)
			return !found
		})
	}
	if len(o.DenyTypes) > 0 {
		p.DenyTypes = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(code.DenyTypes), o.DenyTypes...))))
	}
	p.RequireVerifiedType = code.RequireVerifiedType || o.RequireVerifiedType
	return &p
}

// SignupOverrideNow returns the stored override and its version, read
// from the store.
func (s *Service) SignupOverrideNow(ctx context.Context) (SignupOverride, int64, error) {
	if s.signup == nil || s.overrides == nil {
		return SignupOverride{}, 0, ErrOverridesOff
	}
	if err := s.loadOverride(ctx); err != nil {
		return SignupOverride{}, 0, storeErr("load signup override", err)
	}
	st := s.overrides.state.Load()
	return st.o, st.version, nil
}

// SetSignupOverride replaces the override with o, if the stored version
// is still version, and returns the new version. who must be a human who
// authenticated within [SignupOverrideFreshFor] with more than one factor.
// It returns [ErrWidens] when o would widen the code policy,
// [ErrConflict] when someone changed the override since version, and
// [ErrStepUpRequired] when who isn't fresh and multi-factor.
func (s *Service) SetSignupOverride(ctx context.Context, who Principal, o SignupOverride, version int64) (int64, error) {
	if s.signup == nil || s.overrides == nil {
		return 0, ErrOverridesOff
	}
	if err := s.Require(ctx, who, NeedSignupOverride); err != nil {
		return 0, err
	}
	o, err := s.checkOverride(o)
	if err != nil {
		return 0, err
	}
	detail, err := json.Marshal(o)
	if err != nil {
		return 0, fmt.Errorf("auth: encoding signup override: %w", err)
	}
	st, ok := s.store.(SignupSettingsStore)
	if !ok {
		return 0, ErrOverridesOff
	}
	now := s.now()
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSignupSettingsChanged, At: now,
		User: who.User, Session: who.Session, Detail: string(detail),
	}
	v, err := st.PutSignupOverride(ctx, o, version, ev)
	switch {
	case errors.Is(err, ErrConflict):
		return 0, ErrConflict
	case err != nil:
		return 0, storeErr("store signup override", err)
	}
	ev.Count = int(v)
	s.overrides.state.Store(&overrideState{o: o, version: v, loadedAt: now})
	s.emit(ctx, ev)
	return v, nil
}

// checkOverride normalizes o and rejects anything that would widen the
// code policy, naming the field.
func (s *Service) checkOverride(o SignupOverride) (SignupOverride, error) {
	code := s.signup
	switch {
	case o.MaxUnclaimed < 0 || o.MaxUnclaimed > code.MaxUnclaimed:
		return o, fmt.Errorf("%w: MaxUnclaimed must be 0 to %d", ErrWidens, code.MaxUnclaimed)
	case o.ClaimWindow < 0 || o.ClaimWindow > code.ClaimWindow:
		return o, fmt.Errorf("%w: ClaimWindow must be 0 to %v", ErrWidens, code.ClaimWindow)
	case o.ClaimWindow > 0 && o.ClaimWindow < time.Minute:
		return o, fmt.Errorf("%w: ClaimWindow must be at least a minute", ErrInvalidInput)
	}
	if o.Scopes != nil {
		scopes, err := normalizeScopes(o.Scopes)
		if err != nil {
			return o, err
		}
		if !isSubset(scopes, code.Scopes) {
			return o, fmt.Errorf("%w: Scopes must be in the code sandbox %v", ErrWidens, code.Scopes)
		}
		o.Scopes = scopes
		if o.Scopes == nil {
			o.Scopes = []string{}
		}
	}
	deny := make([]string, 0, len(o.DenyTypes))
	for _, t := range o.DenyTypes {
		n, err := normalizeType(t)
		if err != nil {
			return o, err
		}
		deny = append(deny, n)
	}
	o.DenyTypes = slices.Compact(slices.Sorted(slices.Values(deny)))
	if len(o.DenyTypes) == 0 {
		o.DenyTypes = nil
	}
	return o, nil
}
