// Package recovery issues and redeems recovery codes: one-time codes a
// human keeps offline to sign in when they lose their passkeys.
//
// [Codes.Generate] returns 10 codes of 120 bits each, formatted as six
// groups of four Crockford base32 characters, for example
// "7Q2M-9XKD-4HPR-T0VB-3JWN-8YCE". Only their SHA-256 hashes are stored, and
// generating a new set replaces the old one. [Codes.Redeem] consumes a code
// in one store operation, so a code works at most once, and returns an
// [auth.Proof] with the recovery method.
//
// A session started from a recovery code is single-factor
// (auth.Principal.MultiFactor reports false). Ask the user to add a new
// passkey, and offer to sign out every other session.
package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// Count is how many codes [Codes.Generate] returns.
const Count = 10

// FreshFor is how recently a session must have authenticated to generate
// codes.
const FreshFor = 10 * time.Minute

// NeedGenerate is the need [Codes.Generate] checks. auth.WithNeeds
// tightens it. It works from a session whose only factor is a recovery
// code, so a person who used a code can replace the set.
var NeedGenerate = auth.Need{Action: "recovery.generate", Assurance: auth.AssuranceRecovering, Within: FreshFor, Human: true}

// ActionRedeem is the limiter action for [Codes.Redeem].
const ActionRedeem = "recovery.redeem"

const (
	codeBytes  = 15 // 120 bits
	codeLen    = 24 // base32 characters for 15 bytes
	groupLen   = 4
	crockford  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	factorName = "recovery"
)

var encoding = base32.NewEncoding(crockford).WithPadding(base32.NoPadding)

// Codes issues and redeems recovery codes. It is safe for concurrent use.
type Codes struct {
	rt    auth.Runtime
	store auth.FactorStore
}

// New returns Codes that store hashes in store and use svc's clock,
// limiter, and logger.
func New(svc *auth.Service, store auth.FactorStore) (*Codes, error) {
	if svc == nil || store == nil {
		return nil, errors.New("recovery: nil service or store")
	}
	return &Codes{rt: svc.Runtime(), store: store}, nil
}

// Generate returns a new set of codes for the human behind who, replacing
// any earlier set. who must have authenticated within [FreshFor]. Show the
// codes once; they can't be read back.
func (c *Codes) Generate(ctx context.Context, who auth.Principal) ([]string, error) {
	now := c.rt.Now()
	if err := c.rt.Require(ctx, who, NeedGenerate); err != nil {
		return nil, err
	}
	codes := make([]string, Count)
	hashes := make([][32]byte, Count)
	for i := range codes {
		var raw [codeBytes]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("recovery: generating codes: %w", err)
		}
		plain := encoding.EncodeToString(raw[:])
		codes[i], hashes[i] = format(plain), sha256.Sum256([]byte(plain))
	}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventRecoveryCodesCreated, At: now, User: who.User, Session: who.Session,
		Factor: factorName, Count: Count,
	}
	if err := c.store.ReplaceRecoveryCodes(ctx, who.User, hashes, ev); err != nil {
		return nil, fmt.Errorf("recovery: storing codes: %w", err)
	}
	c.rt.Observe(ctx, ev)
	return codes, nil
}

// Redeem consumes a code and returns a proof for its user and how many
// codes they have left. Spaces, dashes, and letter case are ignored, and
// the commonly confused letters O, I, and L are read as 0, 1, and 1. Any
// failure returns [auth.ErrFactorRejected].
func (c *Codes) Redeem(ctx context.Context, code string) (auth.Proof, int, error) {
	if err := c.rt.Allow(ctx, ActionRedeem, ""); err != nil {
		return auth.Proof{}, 0, err
	}
	proof, left, err := c.redeem(ctx, code)
	c.rt.Report(ctx, ActionRedeem, proof.User, err)
	return proof, left, err
}

// Check verifies a code without spending it and returns a proof that
// reserves it. Pass the proof to auth.Service.BeginSignIn, StartSession, or
// StepUp: the service spends the code when the session starts, so leaving
// halfway, for example at a TOTP prompt, keeps the code. Two sign-ins
// holding the same code can't both finish: spending is atomic. Any failure
// returns [auth.ErrFactorRejected].
func (c *Codes) Check(ctx context.Context, code string) (auth.Proof, error) {
	if err := c.rt.Allow(ctx, ActionRedeem, ""); err != nil {
		return auth.Proof{}, err
	}
	proof, err := c.check(ctx, code)
	c.rt.Report(ctx, ActionRedeem, proof.User, err)
	return proof, err
}

func (c *Codes) check(ctx context.Context, code string) (auth.Proof, error) {
	plain, ok := normalize(code)
	if !ok {
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	h := sha256.Sum256([]byte(plain))
	user, err := c.store.RecoveryCodeOwner(ctx, h)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	case err != nil:
		return auth.Proof{}, fmt.Errorf("recovery: checking code: %w", err)
	}
	return auth.Proof{User: user, Method: auth.MethodRecovery, Factor: factorName, At: c.rt.Now(), Reserved: h}, nil
}

func (c *Codes) redeem(ctx context.Context, code string) (auth.Proof, int, error) {
	plain, ok := normalize(code)
	if !ok {
		return auth.Proof{}, 0, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	now := c.rt.Now()
	ev := auth.Event{Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), Kind: auth.EventRecoveryCodeUsed, At: now, Factor: factorName}
	user, left, err := c.store.ConsumeRecoveryCode(ctx, sha256.Sum256([]byte(plain)), ev)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.Proof{}, 0, auth.RejectFactor(auth.ReasonFactorUnknown)
	case err != nil:
		return auth.Proof{}, 0, fmt.Errorf("recovery: redeeming code: %w", err)
	}
	ev.User, ev.Count = user, left
	c.rt.Observe(ctx, ev)
	return auth.Proof{User: user, Method: auth.MethodRecovery, Factor: factorName, At: now}, left, nil
}

// ActionConfirm is the limiter action for [Codes.Confirm].
const ActionConfirm = "recovery.confirm"

// NeedConfirm is the need [Codes.Confirm] checks: a human session, even
// one whose only factor is a recovery code.
var NeedConfirm = auth.Need{Action: ActionConfirm, Assurance: auth.AssuranceRecovering, Human: true}

// Confirm checks that code is one of who's unused codes, without spending
// it, and records auth.EventRecoveryCodesConfirmed: the person saved the
// set. Ask for one code back right after showing them. Under an
// auth.RecoveryGate, a full session waits for it, and generating a new set
// voids it. A wrong code returns [auth.ErrFactorRejected]; a store that
// can't record events is an error, because the confirmation couldn't
// last.
func (c *Codes) Confirm(ctx context.Context, who auth.Principal, code string) error {
	if err := c.rt.Allow(ctx, ActionConfirm, who.User); err != nil {
		return err
	}
	if err := c.rt.Require(ctx, who, NeedConfirm); err != nil {
		return err
	}
	rec, ok := c.store.(interface {
		RecordEvent(ctx context.Context, ev auth.Event) error
	})
	if !ok {
		return errors.New("recovery: the store can't record events, so a confirmation can't last")
	}
	proof, err := c.check(ctx, code)
	if err == nil && proof.User != who.User {
		err = auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	c.rt.Report(ctx, ActionConfirm, who.User, err)
	if err != nil {
		return err
	}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventRecoveryCodesConfirmed, At: c.rt.Now(), User: who.User, Session: who.Session, Factor: factorName,
	}
	if err = rec.RecordEvent(ctx, ev); err != nil {
		return fmt.Errorf("recovery: recording the confirmation: %w", err)
	}
	c.rt.Observe(ctx, ev)
	return nil
}

// Remaining returns how many unused codes the user has.
func (c *Codes) Remaining(ctx context.Context, u auth.UserID) (int, error) {
	n, err := c.store.CountRecoveryCodes(ctx, u)
	if err != nil {
		return 0, fmt.Errorf("recovery: counting codes: %w", err)
	}
	return n, nil
}

// normalize returns the canonical form of a typed code, or false if it
// can't be a code.
func normalize(code string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case ' ', '-':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(crockford, r) {
			return "", false
		}
		b.WriteRune(r)
		if b.Len() > codeLen {
			return "", false
		}
	}
	if b.Len() != codeLen {
		return "", false
	}
	return b.String(), true
}

// format splits a code into dash-separated groups.
func format(plain string) string {
	groups := make([]string, 0, codeLen/groupLen)
	for i := 0; i < len(plain); i += groupLen {
		groups = append(groups, plain[i:i+groupLen])
	}
	return strings.Join(groups, "-")
}
