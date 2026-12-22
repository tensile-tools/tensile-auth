package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// DefaultRecoveryHold is how long, after a recovery code is used, needs
// with HoldAfterRecovery stay refused. See [WithRecoveryHold].
const DefaultRecoveryHold = time.Hour

// UndoWindow is how long after a recovery sign-in another device can undo
// it with [Service.UndoRecovery].
const UndoWindow = 72 * time.Hour

const maxRecoveryHold = 7 * 24 * time.Hour

// WithRecoveryHold sets how long, after a recovery code is used on an
// account, the account can't do what needs with HoldAfterRecovery guard:
// create a personal access token, approve an OAuth grant, or claim an
// agent. The hold covers every session of the account, including one
// that later added a passkey, so a stolen recovery code buys an attacker
// nothing durable before the person notices. Zero turns the hold off, for
// example on a self-hosted server with one administrator; the maximum is
// 7 days. The default is [DefaultRecoveryHold]. Undoing the recovery
// with [Service.UndoRecovery] lifts the hold.
func WithRecoveryHold(d time.Duration) Option {
	return func(s *Service) { s.recoveryHold = &d }
}

// CodeRecoveryHold means a need with HoldAfterRecovery was refused
// because a recovery code was used on the account recently.
const CodeRecoveryHold ProblemCode = "recovery_hold"

// ReasonRecoveryHold is recorded with [EventAccessDenied] for refusals
// with [CodeRecoveryHold].
const ReasonRecoveryHold Reason = "recovery_hold"

// EventRecoveryUndone records [Service.UndoRecovery]. Session is the
// recovered session, and Detail holds the [UndoResult] as JSON. The
// account's remaining recovery codes are deleted in the same
// transaction.
const EventRecoveryUndone EventKind = "recovery_undone"

// validateGuards checks what WithNeeds and WithRecoveryHold set.
func (s *Service) validateGuards() error {
	for _, n := range s.needs {
		if err := n.validate(); err != nil {
			return err
		}
	}
	if h := s.recoveryHold; h != nil && (*h < 0 || *h > maxRecoveryHold) {
		return fmt.Errorf("%w: the recovery hold must be 0 to %v", ErrInvalidInput, maxRecoveryHold)
	}
	return nil
}

func (s *Service) holdFor() time.Duration {
	if s.recoveryHold == nil {
		return DefaultRecoveryHold
	}
	return *s.recoveryHold
}

// recoveryHoldUntil returns when the hold on u ends, or the zero time when
// there is none. Every sign-in or step-up with a recovery code inside the
// hold holds the account, until the recovery it started is undone; undoing
// one recovery never lifts the hold of another.
func (s *Service) recoveryHoldUntil(ctx context.Context, u UserID) (time.Time, error) {
	hold := s.holdFor()
	if hold == 0 || u == "" {
		return time.Time{}, nil
	}
	now := s.now()
	uses, err := s.recoveryUses(ctx, u, now.Add(-hold))
	if err != nil {
		return time.Time{}, err
	}
	for i := range uses {
		if until := uses[i].At.Add(hold); until.After(now) {
			return until, nil
		}
	}
	return time.Time{}, nil
}

// recoveryUses returns u's sign-ins and step-ups with a recovery code
// from since on that haven't been undone, newest first. It pages through
// every event in the window, so no number of other sign-ins can push a
// recovery out of it.
func (s *Service) recoveryUses(ctx context.Context, u UserID, since time.Time) ([]Event, error) {
	f := EventFilter{
		User: u, Kinds: []EventKind{EventSessionStarted, EventSessionSteppedUp, EventRecoveryUndone},
		Descending: true, Limit: maxEventLimit,
	}
	undone := map[SessionID]bool{}
	var out []Event
	for {
		evs, err := s.store.ListEvents(ctx, f)
		if err != nil {
			return nil, storeErr("read recovery events", err)
		}
		for i := range evs {
			ev := &evs[i]
			if ev.At.Before(since) {
				return out, nil
			}
			switch {
			case ev.Kind == EventRecoveryUndone:
				undone[ev.Session] = true
			case slices.Contains(ev.Methods, MethodRecovery) && !undone[ev.Session]:
				out = append(out, *ev)
			}
		}
		if len(evs) < f.Limit {
			return out, nil
		}
		f.BeforeSeq = evs[len(evs)-1].Seq
	}
}

// RecoverySignIn is a session started with a recovery code that can still
// be undone.
type RecoverySignIn struct {
	// Session is the session the recovery code started.
	Session SessionID
	// At is when it started.
	At time.Time
	// Client is the client key the application set, such as an IP prefix.
	Client string
	// UndoBy is when [Service.UndoRecovery] stops accepting it.
	UndoBy time.Time
}

// RecoverySignIns lists u's sign-ins with a recovery code from the last
// [UndoWindow] that haven't been undone, newest first. Show them to u's
// other signed-in devices with a "That wasn't me" action that calls
// [Service.UndoRecovery].
func (s *Service) RecoverySignIns(ctx context.Context, u UserID) ([]RecoverySignIn, error) {
	if u == "" {
		return nil, fmt.Errorf("%w: empty user", ErrInvalidInput)
	}
	uses, err := s.recoveryUses(ctx, u, s.now().Add(-UndoWindow))
	if err != nil {
		return nil, err
	}
	var out []RecoverySignIn
	for i := range uses {
		if ev := &uses[i]; ev.Kind == EventSessionStarted {
			out = append(out, RecoverySignIn{Session: ev.Session, At: ev.At, Client: ev.Client, UndoBy: ev.At.Add(UndoWindow)})
		}
	}
	return out, nil
}

// NeedUndoRecovery is the need [Service.UndoRecovery] checks.
// [WithNeeds] tightens it.
var NeedUndoRecovery = Need{Action: "recovery.undo", Assurance: AssuranceSingle, Within: 10 * time.Minute, Human: true}

// ErrUndoNotAllowed means [Service.UndoRecovery] came from a session that
// started at or after the recovery, or that used a recovery code itself:
// either could be the attacker's.
var ErrUndoNotAllowed = NewError("auth: undo needs a session from before the recovery", Problem{
	Status: 403, Code: "undo_not_allowed", Title: "Use another device",
	Fix: "Undo the recovery from a device that was signed in before it.",
})

// UndoResult says what [Service.UndoRecovery] reversed.
type UndoResult struct {
	// Sessions is how many sessions, tokens, and grants were revoked.
	Sessions int `json:"sessions"`
	// Agents is how many agents were disabled.
	Agents int `json:"agents"`
	// Passkeys is how many passkeys were removed.
	Passkeys int `json:"passkeys"`
	// TOTP is true when a TOTP factor was removed.
	TOTP bool `json:"totp"`
	// Password is true when a password set or changed since was deleted.
	Password bool `json:"password"`
	// Email is true when an address set or changed since was deleted.
	Email bool `json:"email"`
	// Identities is how many external identities were unlinked.
	Identities int `json:"identities"`
}

// UndoRecovery reverses a recovery sign-in that the person behind by says
// wasn't them. by must meet [NeedUndoRecovery] and come from a session that
// started before the recovery and never used a recovery code. In one call
// it:
//
//   - revokes the recovered session and every session, personal access
//     token, and OAuth grant of the account created since, except by's
//     own session
//   - disables every agent created or claimed since
//   - removes every passkey and TOTP factor added since
//   - deletes a password set or changed since, and an address added or
//     changed since, when the store is an [EmailStore]
//   - unlinks every external identity linked since, when the store is an
//     [IdentityStore]
//   - deletes the account's remaining recovery codes, which may have
//     leaked together; generate a new set from by's session next
//
// It lifts the recovery hold, unless another recovery inside the hold
// remains. It returns [ErrNotFound] when
// recovered isn't one of [Service.RecoverySignIns], and
// [ErrUndoNotAllowed] when by's session is too new.
func (s *Service) UndoRecovery(ctx context.Context, by Principal, recovered SessionID) (UndoResult, error) {
	if err := s.Require(ctx, by, NeedUndoRecovery); err != nil {
		return UndoResult{}, err
	}
	fs, ok := s.store.(FactorStore)
	if !ok {
		return UndoResult{}, fmt.Errorf("%w: undoing a recovery needs a FactorStore", ErrInvalidInput)
	}
	list, err := s.RecoverySignIns(ctx, by.User)
	if err != nil {
		return UndoResult{}, err
	}
	i := slices.IndexFunc(list, func(r RecoverySignIn) bool { return r.Session == recovered })
	if i < 0 {
		return UndoResult{}, ErrNotFound
	}
	at := list[i].At
	// A factor added since the recovery can start a session between the
	// pass over sessions and the pass over factors, and that session can add
	// another factor. So repeat until a round finds nothing left to undo.
	var res UndoResult
	for range maxUndoRounds {
		before := res
		if uerr := s.undoRound(ctx, fs, by, recovered, at, &res); uerr != nil {
			return res, uerr
		}
		if res == before {
			break
		}
	}
	detail, err := json.Marshal(res)
	if err != nil {
		return res, fmt.Errorf("auth: encoding an undo: %w", err)
	}
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventRecoveryUndone, At: s.now(),
		User: by.User, Session: recovered, Detail: string(detail),
	}
	if err = fs.ReplaceRecoveryCodes(ctx, by.User, nil, ev); err != nil {
		return res, fmt.Errorf("auth: deleting recovery codes: %w", err)
	}
	s.emit(ctx, ev)
	return res, nil
}

// maxUndoRounds bounds the rounds of [Service.UndoRecovery]. Without
// anyone racing it, the second round finds nothing.
const maxUndoRounds = 5

// undoRound undoes everything it finds that was created at or after at.
func (s *Service) undoRound(ctx context.Context, fs FactorStore, by Principal, recovered SessionID, at time.Time, res *UndoResult) error {
	if err := s.undoSessions(ctx, by, recovered, at, res); err != nil {
		return err
	}
	if err := s.undoAgents(ctx, by.User, at, res); err != nil {
		return err
	}
	if err := s.undoFactors(ctx, fs, by, at, res); err != nil {
		return err
	}
	if err := s.undoEmail(ctx, by, at, res); err != nil {
		return err
	}
	return s.undoIdentities(ctx, by, at, res)
}

// undoSessions revokes the recovered session and every session of by's
// account created at or after at, except by's own. It returns
// [ErrUndoNotAllowed] when by's session isn't from before at.
func (s *Service) undoSessions(ctx context.Context, by Principal, recovered SessionID, at time.Time, res *UndoResult) error {
	sessions, err := s.Sessions(ctx, by.User)
	if err != nil {
		return err
	}
	mine := slices.IndexFunc(sessions, func(si SessionInfo) bool { return si.ID == by.Session })
	if by.Session == recovered || mine < 0 || !sessions[mine].CreatedAt.Before(at) || slices.Contains(by.Methods, MethodRecovery) {
		return ErrUndoNotAllowed
	}
	for i := range sessions {
		si := &sessions[i]
		if si.ID == by.Session || !si.RevokedAt.IsZero() || (si.ID != recovered && si.CreatedAt.Before(at)) {
			continue
		}
		if rerr := s.Revoke(ctx, si.ID); rerr != nil && !errors.Is(rerr, ErrNotFound) {
			return rerr
		}
		res.Sessions++
	}
	return nil
}

func (s *Service) undoAgents(ctx context.Context, u UserID, at time.Time, res *UndoResult) error {
	after := AgentID("")
	for {
		agents, err := s.Agents(ctx, AgentFilter{Owner: u, After: after, Limit: 1000})
		if err != nil {
			return err
		}
		for i := range agents {
			a := &agents[i]
			if a.DisabledAt.IsZero() && (!a.CreatedAt.Before(at) || !a.ClaimedAt.Before(at)) {
				if rerr := s.RevokeAgent(ctx, a.ID); rerr != nil && !errors.Is(rerr, ErrNotFound) {
					return rerr
				}
				res.Agents++
			}
		}
		if len(agents) < 1000 {
			return nil
		}
		after = agents[len(agents)-1].ID
	}
}

func (s *Service) undoFactors(ctx context.Context, fs FactorStore, by Principal, at time.Time, res *UndoResult) error {
	now := s.now()
	creds, err := fs.ListCredentials(ctx, by.User)
	if err != nil {
		return fmt.Errorf("auth: listing passkeys: %w", err)
	}
	for i := range creds {
		c := &creds[i]
		if c.CreatedAt.Before(at) {
			continue
		}
		ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventPasskeyRemoved, At: now, User: by.User, Session: by.Session, Factor: "passkey"}
		if derr := fs.DeleteCredential(ctx, by.User, c.ID, ev); derr != nil && !errors.Is(derr, ErrNotFound) {
			return fmt.Errorf("auth: removing a passkey: %w", derr)
		}
		s.emit(ctx, ev)
		res.Passkeys++
	}
	t, err := fs.TOTP(ctx, by.User)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("auth: reading TOTP: %w", err)
	case t.CreatedAt.Before(at):
		return nil
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventTOTPRemoved, At: now, User: by.User, Session: by.Session, Factor: "totp"}
	if err := fs.DeleteTOTP(ctx, by.User, ev); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("auth: removing TOTP: %w", err)
	}
	s.emit(ctx, ev)
	res.TOTP = true
	return nil
}

// undoEmail deletes a password whose ChangedAt is at or after at, and an
// address whose CreatedAt is, so a stolen recovery code can't leave a
// password or an address behind. It does nothing for a store that isn't
// an [EmailStore].
func (s *Service) undoEmail(ctx context.Context, by Principal, at time.Time, res *UndoResult) error {
	es, ok := s.store.(EmailStore)
	if !ok {
		return nil
	}
	now := s.now()
	pw, err := es.Password(ctx, by.User)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return fmt.Errorf("auth: reading the password: %w", err)
	case !pw.ChangedAt.Before(at):
		ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventPasswordRemoved, At: now, User: by.User, Session: by.Session, Factor: "password"}
		if derr := es.DeletePassword(ctx, by.User, ev); derr != nil && !errors.Is(derr, ErrNotFound) {
			return fmt.Errorf("auth: removing a password: %w", derr)
		}
		s.emit(ctx, ev)
		res.Password = true
	}
	r, err := es.EmailByUser(ctx, by.User)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("auth: reading the address: %w", err)
	case r.CreatedAt.Before(at):
		return nil
	}
	ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventEmailRemoved, At: now, User: by.User, Session: by.Session, Factor: s.EmailLabel(r.Key)}
	if err := es.DeleteEmail(ctx, by.User, ev); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("auth: removing an address: %w", err)
	}
	s.emit(ctx, ev)
	res.Email = true
	return nil
}

// undoIdentities unlinks every external identity linked at or after at, so
// a stolen recovery code can't leave a way to sign in behind. It does
// nothing for a store that isn't an [IdentityStore].
func (s *Service) undoIdentities(ctx context.Context, by Principal, at time.Time, res *UndoResult) error {
	is, ok := s.store.(IdentityStore)
	if !ok {
		return nil
	}
	ids, err := is.ListIdentities(ctx, by.User)
	if err != nil {
		return fmt.Errorf("auth: listing identities: %w", err)
	}
	for i := range ids {
		r := &ids[i]
		if r.CreatedAt.Before(at) {
			continue
		}
		// The pseudonym is the one the federation package puts in its labels.
		factor := "federated"
		if s.auditKeySet {
			factor += ":" + s.Pseudonym("federated-factor", []byte(r.Issuer), []byte(r.Subject))
		}
		ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventIdentityUnlinked, At: s.now(), User: by.User, Session: by.Session, Factor: factor}
		derr := is.DeleteIdentity(ctx, by.User, r.Issuer, r.Subject, ev)
		if errors.Is(derr, ErrNotFound) {
			continue
		}
		if derr != nil {
			return fmt.Errorf("auth: unlinking an identity: %w", derr)
		}
		s.emit(ctx, ev)
		res.Identities++
	}
	return nil
}
