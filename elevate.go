package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Purpose names what a purpose-scoped step-up allows: an operation and the
// resource it acts on, for example For("secrets.edit", "repo:acme/api:prod").
type Purpose struct {
	Name     string `json:"name"`
	Resource string `json:"resource,omitempty"`
}

// For returns the purpose name on resource.
func For(name, resource string) Purpose { return Purpose{Name: name, Resource: resource} }

// IsZero reports whether p names no purpose.
func (p Purpose) IsZero() bool { return p.Name == "" && p.Resource == "" }

func (p Purpose) validate() error {
	if p.Name == "" || len(p.Name) > maxScopeLen || len(p.Resource) > maxIDLen {
		return fmt.Errorf("%w: a purpose needs a Name of 1 to %d bytes and a Resource of at most %d", ErrInvalidInput, maxScopeLen, maxIDLen)
	}
	return nil
}

// MaxElevation is the longest an elevation from [Service.Elevate] is
// kept. A need's Within decides how long it counts, up to this.
const MaxElevation = time.Hour

// EventSessionElevated records [Service.Elevate]. Detail holds the
// purpose as JSON.
const EventSessionElevated EventKind = "session_elevated"

const ceremonyElevation = "auth.elevation"

type elevation struct {
	Methods []Method  `json:"methods"`
	At      time.Time `json:"at"`
}

func elevationKey(s SessionID, p Purpose) [32]byte {
	return sha256.Sum256([]byte("elevation\x00" + string(s) + "\x00" + p.Name + "\x00" + p.Resource))
}

// Elevate steps the session behind p up for one purpose only, with fresh
// proofs. Unlike [Service.StepUp], it doesn't rotate the token or make the
// session generally fresh: only needs with the same Purpose count it. So
// confirming once to edit one repository's production secrets doesn't
// also allow deleting the organization from a tab left open. It returns
// when the elevation was proved; [Service.Elevation] reports it later.
// Like [Service.StepUp], it refuses any [MethodFederated] proof, and
// password proofs on an account with a passkey or a confirmed TOTP factor.
func (s *Service) Elevate(ctx context.Context, p Principal, purpose Purpose, proofs ...Proof) (time.Time, error) {
	if p.IsAgent() || p.Kind != SessionHuman || p.Session == "" {
		return time.Time{}, fmt.Errorf("%w: only a human session can be elevated", ErrInvalidInput)
	}
	if err := purpose.validate(); err != nil {
		return time.Time{}, err
	}
	fs, ok := s.store.(FactorStore)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: elevation needs a FactorStore", ErrInvalidInput)
	}
	now := s.now()
	if err := s.liveHumanSession(ctx, p, now); err != nil {
		return time.Time{}, err
	}
	// Refuse any federated proof, not only federated proofs alone: beside a
	// password it would hide that the password is the strongest proof.
	if slices.ContainsFunc(proofs, func(pr Proof) bool { return pr.Method == MethodFederated }) {
		return time.Time{}, fmt.Errorf("%w: a federated sign-in can't elevate a session", ErrInvalidInput)
	}
	methods, at, err := checkProofs(p.User, proofs, now)
	if err != nil {
		return time.Time{}, err
	}
	if rerr := s.refusePasswordProofs(ctx, p, actionElevate, proofs); rerr != nil {
		return time.Time{}, rerr
	}
	if serr := s.spendReserved(ctx, proofs); serr != nil {
		return time.Time{}, serr
	}
	data, err := json.Marshal(elevation{Methods: methods, At: at})
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: encoding an elevation: %w", err)
	}
	c := Ceremony{ID: elevationKey(p.Session, purpose), Kind: ceremonyElevation, User: p.User, Binding: string(p.Session), Data: data, ExpiresAt: at.Add(MaxElevation)}
	if err = replaceCeremony(ctx, fs, c, now); err != nil {
		return time.Time{}, fmt.Errorf("auth: storing an elevation: %w", err)
	}
	detail, err := json.Marshal(purpose)
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: encoding a purpose: %w", err)
	}
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionElevated, At: now, User: p.User,
		Session: p.Session, Methods: methods, Factor: factorsOf(proofs), Detail: string(detail),
	}
	if err = s.store.RecordEvent(ctx, ev); err != nil {
		return time.Time{}, storeErr("record elevation", err)
	}
	s.emit(ctx, ev)
	return at, nil
}

// liveHumanSession returns nil when p.Session is a live human session of
// p.User, so a principal built by hand, or one whose session was revoked
// or expired, can't be elevated.
func (s *Service) liveHumanSession(ctx context.Context, p Principal, now time.Time) error {
	recs, err := s.store.ListSessions(ctx, p.User)
	if err != nil {
		return storeErr("list sessions", err)
	}
	for i := range recs {
		r := &recs[i]
		if r.ID == p.Session {
			if r.Kind != SessionHuman || !r.RevokedAt.IsZero() || !now.Before(r.ExpiresAt) {
				return ErrParentInactive
			}
			return nil
		}
	}
	return ErrParentInactive
}

// Elevation returns when p's session was elevated for purpose, or the
// zero time when it wasn't, or its elevation is older than
// [MaxElevation]. Use it to show a labeled timer, such as "Editing
// acme/api prod secrets: 8 min".
func (s *Service) Elevation(ctx context.Context, p Principal, purpose Purpose) (time.Time, error) {
	e, err := s.elevation(ctx, p, purpose)
	return e.At, err
}

func (s *Service) elevation(ctx context.Context, p Principal, purpose Purpose) (elevation, error) {
	fs, ok := s.store.(FactorStore)
	if !ok || p.Session == "" || p.IsAgent() {
		return elevation{}, nil
	}
	c, err := fs.CeremonyByID(ctx, elevationKey(p.Session, purpose), s.now())
	switch {
	case errors.Is(err, ErrNotFound):
		return elevation{}, nil
	case err != nil:
		return elevation{}, fmt.Errorf("auth: reading an elevation: %w", err)
	case c.Kind != ceremonyElevation || c.User != p.User:
		return elevation{}, nil
	}
	var e elevation
	if err := json.Unmarshal(c.Data, &e); err != nil {
		return elevation{}, fmt.Errorf("auth: decoding an elevation: %w", err)
	}
	return e, nil
}

// purposeView returns p as a need with a purpose sees it: authenticated
// when, and with the methods, its elevation for that purpose says, or
// never authenticated when there is none. Plain freshness never counts.
func (s *Service) purposeView(ctx context.Context, p Principal, purpose Purpose) (Principal, error) {
	e, err := s.elevation(ctx, p, purpose)
	if err != nil {
		return p, err
	}
	p.AuthenticatedAt = e.At
	if !e.At.IsZero() {
		p.Methods = mergeMethods(p.Methods, e.Methods)
	}
	return p, nil
}

// replaceCeremony stores c in place of any ceremony of the same ID and
// kind, for state that a newer record supersedes, such as an elevation.
func replaceCeremony(ctx context.Context, fs FactorStore, c Ceremony, now time.Time) error {
	if _, err := fs.ConsumeCeremony(ctx, c.ID, now, c.Kind); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return fs.PutCeremony(ctx, c)
}
