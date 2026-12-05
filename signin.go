package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"tensile.tools/auth/internal/token"
)

// PendingTTL is how long a pending sign-in waits for its remaining
// factors. A recovery code it reserved stays unspent if it expires.
const PendingTTL = 5 * time.Minute

const ceremonyPendingSignIn = "auth.pending_sign_in"

// Pending is a sign-in that has its first proof and waits for the factors
// in Needs. Pass Token to [Service.CompleteSignIn] with a proof for each.
type Pending struct {
	// Token identifies the pending sign-in, for example "tsi_…": a
	// checksummed token of its own kind, so secret scanners recognize it
	// and it never authenticates a request. It is a secret: keep it in an
	// HttpOnly cookie or the server-side form state, never in a URL. It
	// works with CompleteSignIn once.
	Token string
	// User is the account signing in.
	User UserID
	// Needs lists the methods still required, for example [totp]. When it
	// is empty, call CompleteSignIn at once.
	Needs []Method
	// First is the proof the sign-in started with. Pass it to factors that
	// need a first factor, such as totp.TOTP.Verify.
	First Proof
	// Until is when the pending sign-in expires.
	Until time.Time
}

// ErrSignInIncomplete means [Service.CompleteSignIn] got a pending token
// that is unknown, expired, or already used, or proofs that don't cover
// what the pending sign-in needs. The pending sign-in is spent either
// way: start signing in again.
var ErrSignInIncomplete = NewError("auth: pending sign-in can't complete", Problem{
	Status: 401, Code: "sign_in_incomplete", Title: "Start signing in again",
	Fix: "Your sign-in expired or is missing a step. Sign in again.",
})

type pendingData struct {
	First     pendingProof `json:"first"`
	Scopes    []string     `json:"scopes,omitempty"`
	Needs     []Method     `json:"needs,omitempty"`
	Device    string       `json:"device,omitempty"`
	UserAgent string       `json:"ua,omitempty"`
}

// pendingProof is a [Proof] as a pending sign-in stores it.
type pendingProof struct {
	User         UserID    `json:"user"`
	Method       Method    `json:"method"`
	Factor       string    `json:"factor,omitempty"`
	At           time.Time `json:"at"`
	UserVerified bool      `json:"uv,omitempty"`
	Reserved     []byte    `json:"reserved,omitempty"`
}

func storeProof(p Proof) pendingProof {
	out := pendingProof{User: p.User, Method: p.Method, Factor: p.Factor, At: p.At, UserVerified: p.UserVerified}
	if p.Reserved != ([32]byte{}) {
		out.Reserved = p.Reserved[:]
	}
	return out
}

func (p pendingProof) proof() Proof {
	out := Proof{User: p.User, Method: p.Method, Factor: p.Factor, At: p.At, UserVerified: p.UserVerified}
	copy(out.Reserved[:], p.Reserved)
	return out
}

// BeginSignIn starts a sign-in with a first proof and returns what else
// the account needs. A passkey needs nothing more. Any other first proof,
// such as a recovery code or a federated sign-in, needs TOTP when the
// account has confirmed TOTP, even while it is locked, so locking TOTP
// can't remove the second factor. o.Scopes apply to the session that
// [Service.CompleteSignIn] starts; o.Proofs and o.AuthenticatedAt must be
// empty. A recovery code that [recovery.Codes.Check] reserved stays
// unspent until the sign-in completes.
func (s *Service) BeginSignIn(ctx context.Context, first Proof, o StartOptions) (Pending, error) {
	if len(o.Proofs) > 0 || !o.AuthenticatedAt.IsZero() {
		return Pending{}, fmt.Errorf("%w: BeginSignIn takes the first proof itself, not Proofs or AuthenticatedAt", ErrInvalidInput)
	}
	if err := validateID("user", string(first.User)); err != nil {
		return Pending{}, err
	}
	scopes, err := normalizeScopes(o.Scopes)
	if err != nil {
		return Pending{}, err
	}
	now := s.now()
	if _, _, err = checkProofs(first.User, []Proof{first}, now); err != nil {
		return Pending{}, err
	}
	fs, ok := s.store.(FactorStore)
	if !ok {
		return Pending{}, fmt.Errorf("%w: pending sign-ins need a FactorStore", ErrInvalidInput)
	}
	needs, err := s.secondFactors(ctx, fs, first)
	if err != nil {
		return Pending{}, err
	}
	raw, h, err := s.pendingToken()
	if err != nil {
		return Pending{}, err
	}
	data, err := json.Marshal(pendingData{First: storeProof(first), Scopes: scopes, Needs: needs, Device: o.Device, UserAgent: o.UserAgent})
	if err != nil {
		return Pending{}, fmt.Errorf("auth: encoding a pending sign-in: %w", err)
	}
	until := now.Add(PendingTTL)
	c := Ceremony{ID: h, Kind: ceremonyPendingSignIn, User: first.User, Data: data, ExpiresAt: until}
	if err := fs.PutCeremony(ctx, c); err != nil {
		return Pending{}, fmt.Errorf("auth: storing a pending sign-in: %w", err)
	}
	return Pending{Token: raw, User: first.User, Needs: needs, First: first, Until: until}, nil
}

// secondFactors returns the methods a sign-in that started with first
// still needs.
func (s *Service) secondFactors(ctx context.Context, fs FactorStore, first Proof) ([]Method, error) {
	if first.Method == MethodPasskey || first.Method == MethodTOTP {
		return nil, nil
	}
	t, err := fs.TOTP(ctx, first.User)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("auth: reading TOTP for a sign-in: %w", err)
	case t.ConfirmedAt.IsZero():
		return nil, nil
	}
	return []Method{MethodTOTP}, nil
}

func (s *Service) pendingToken() (raw string, hash [32]byte, err error) {
	raw, err = token.Generate(s.rand, s.brand, token.KindPendingSignIn)
	if err != nil {
		return "", [32]byte{}, fmt.Errorf("auth: generating a pending sign-in: %w", err)
	}
	return raw, token.Hash(raw), nil
}

// CompleteSignIn finishes a pending sign-in with a proof for each method
// it needs, spends any recovery code it reserved, and starts the session.
// The pending token works once, even when CompleteSignIn fails; on
// failure it returns [ErrSignInIncomplete], or [ErrFactorRejected] when
// the reserved recovery code was spent elsewhere in the meantime.
func (s *Service) CompleteSignIn(ctx context.Context, pending string, proofs ...Proof) (Token, Principal, error) {
	fs, ok := s.store.(FactorStore)
	if kind, perr := token.Parse(pending, s.brand); !ok || perr != nil || kind != token.KindPendingSignIn {
		return Token{}, Principal{}, ErrSignInIncomplete
	}
	c, err := fs.ConsumeCeremony(ctx, token.Hash(pending), s.now(), ceremonyPendingSignIn)
	switch {
	case errors.Is(err, ErrNotFound):
		return Token{}, Principal{}, ErrSignInIncomplete
	case err != nil:
		return Token{}, Principal{}, fmt.Errorf("auth: reading a pending sign-in: %w", err)
	case c.Kind != ceremonyPendingSignIn:
		return Token{}, Principal{}, ErrSignInIncomplete
	}
	var d pendingData
	if err := json.Unmarshal(c.Data, &d); err != nil {
		return Token{}, Principal{}, fmt.Errorf("auth: decoding a pending sign-in: %w", err)
	}
	first := d.First.proof()
	for _, m := range d.Needs {
		if !slices.ContainsFunc(proofs, func(p Proof) bool { return p.Method == m && p.User == first.User }) {
			return Token{}, Principal{}, ErrSignInIncomplete
		}
	}
	// The first proof may be older than MaxProofAge by now; the pending
	// sign-in, which lasts at most PendingTTL, vouches for it.
	if now := s.now(); now.Sub(first.At) > MaxProofAge-time.Minute {
		first.At = now.Add(time.Minute - MaxProofAge)
	}
	return s.StartSession(ctx, first.User, StartOptions{
		Scopes: d.Scopes, Proofs: append([]Proof{first}, proofs...), Device: d.Device, UserAgent: d.UserAgent,
	})
}

// PendingSignIn returns the pending sign-in behind pending without using
// it up: who is signing in, what they still need, and the first proof, for
// factors that need one, such as totp.TOTP.Verify. Token is empty. It
// returns [ErrSignInIncomplete] for an unknown, used, or expired token.
func (s *Service) PendingSignIn(ctx context.Context, pending string) (Pending, error) {
	fs, ok := s.store.(FactorStore)
	if kind, err := token.Parse(pending, s.brand); !ok || err != nil || kind != token.KindPendingSignIn {
		return Pending{}, ErrSignInIncomplete
	}
	c, err := fs.CeremonyByID(ctx, token.Hash(pending), s.now())
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && c.Kind != ceremonyPendingSignIn):
		return Pending{}, ErrSignInIncomplete
	case err != nil:
		return Pending{}, fmt.Errorf("auth: reading a pending sign-in: %w", err)
	}
	var d pendingData
	if err := json.Unmarshal(c.Data, &d); err != nil {
		return Pending{}, fmt.Errorf("auth: decoding a pending sign-in: %w", err)
	}
	first := d.First.proof()
	return Pending{User: first.User, Needs: d.Needs, First: first, Until: c.ExpiresAt}, nil
}

// spendReserved spends the recovery codes that proofs reserved, in order.
// It runs after the proofs are validated and before the session changes,
// so a code is spent only for a sign-in or step-up that is otherwise
// valid.
func (s *Service) spendReserved(ctx context.Context, proofs []Proof) error {
	for _, p := range proofs {
		if p.Reserved == ([32]byte{}) {
			continue
		}
		fs, ok := s.store.(FactorStore)
		if p.Method != MethodRecovery || !ok {
			return fmt.Errorf("%w: only a recovery-code proof can reserve a code", ErrInvalidInput)
		}
		ev := Event{Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventRecoveryCodeUsed, At: s.now(), Factor: p.Factor}
		u, left, err := fs.ConsumeRecoveryCode(ctx, p.Reserved, ev)
		switch {
		case errors.Is(err, ErrNotFound):
			s.Runtime().Report(ctx, "recovery.redeem", p.User, RejectFactor(ReasonFactorUnknown))
			return RejectFactor(ReasonFactorUnknown)
		case err != nil:
			return fmt.Errorf("auth: spending a recovery code: %w", err)
		case u != p.User:
			return RejectFactor(ReasonFactorInvalid)
		}
		ev.User, ev.Count = u, left
		s.emit(ctx, ev)
	}
	return nil
}
