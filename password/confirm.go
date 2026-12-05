package password

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/emailcode"
)

// Confirmer is who presents a code to [Passwords.Confirm].
type Confirmer struct {
	// Principal is the session of the request, or zero.
	Principal auth.Principal
	// Binding is the browser binding of the request, or empty.
	Binding string
	// Password is the password typed on the confirmation page, or empty.
	Password string
}

// Confirmation is what [Passwords.Confirm] did.
type Confirmation struct {
	// Kind is KindVerify, KindSignUp, KindAdd, or KindChangeEmail.
	Kind    string      `json:"kind"`
	User    auth.UserID `json:"user"`
	Address string      `json:"address"`
	// Created is true when the NewUser hook created the account in this
	// call.
	Created bool `json:"created"`
}

var confirmKinds = []string{KindVerify, KindSignUp, KindAdd, KindChangeEmail}

// Confirm redeems a code from a verify, confirm_sign_up, confirm_add, or
// confirm_change message: the link code, or the typed code. A code alone
// never confirms anything: the caller must also be the party that holds
// the account's session or password, or, for a sign-up, the browser that
// signed up or the password it chose. Otherwise an attacker could sign up
// with someone else's address and wait for its owner to open the link. A
// typed code works only on the device that started the flow, which
// proves that by itself.
//
// When the caller shows none of what the code's kind needs, Confirm
// returns [ErrSignInToConfirm] and keeps the code. A wrong password spends
// the code. Every other failure is [ErrCodeInvalid]. Confirm never returns
// a proof and never starts a session.
func (p *Passwords) Confirm(ctx context.Context, code string, by Confirmer) (Confirmation, error) {
	if err := p.rt.Allow(ctx, ActionConfirm, ""); err != nil {
		return Confirmation{}, err
	}
	if emailcode.IsTyped(code) {
		return p.confirmTyped(ctx, code, by)
	}
	c, err := emailcode.Peek(ctx, p.rt, p.store, code, confirmKinds...)
	if err != nil {
		return Confirmation{}, codeErr(err)
	}
	d, err := decode(&c)
	if err != nil {
		return Confirmation{}, err
	}
	if err = p.authorize(ctx, &c, &d, by); err != nil {
		if errors.Is(err, auth.ErrFactorRejected) {
			// A wrong password spends the code.
			if _, rerr := emailcode.Redeem(ctx, p.rt, p.store, code, confirmKinds...); rerr != nil && !errors.Is(rerr, emailcode.ErrInvalid) {
				return Confirmation{}, rerr
			}
			return Confirmation{}, ErrCodeInvalid
		}
		return Confirmation{}, err
	}
	return p.confirmed(ctx, c, &d, by)
}

// confirmed spends c and runs its effect.
func (p *Passwords) confirmed(ctx context.Context, c emailcode.Code, d *codeData, by Confirmer) (Confirmation, error) {
	c, err := emailcode.Spend(ctx, p.rt, p.store, c, confirmKinds...)
	if err != nil {
		return Confirmation{}, codeErr(err)
	}
	switch c.Kind {
	case KindVerify:
		return p.confirmVerify(ctx, &c, d)
	case KindSignUp:
		return p.confirmSignUp(ctx, d)
	case KindAdd:
		return p.confirmAdd(ctx, &c, d)
	default:
		return p.confirmChange(ctx, &c, d, by)
	}
}

// confirmTyped confirms with a typed code, which works only on the device
// that started the flow: the browser that signed up, or the session that
// asked for the code. Holding that device is what the code's kind needs,
// so no password is asked for. A typed code anywhere else is
// [ErrCodeInvalid].
func (p *Passwords) confirmTyped(ctx context.Context, code string, by Confirmer) (Confirmation, error) {
	type candidate struct {
		device string
		kinds  []string
	}
	var candidates []candidate
	if d := bindingDevice(by.Binding); d != "" {
		// Only the browser that signed up holds a binding.
		candidates = append(candidates, candidate{d, []string{KindSignUp, KindVerify}})
	}
	if humanOf(by.Principal, by.Principal.User) {
		candidates = append(candidates, candidate{sessionDevice(by.Principal), []string{KindVerify, KindAdd, KindChangeEmail}})
	}
	for _, cand := range candidates {
		c, err := p.peekTyped(ctx, ActionConfirm, code, cand.device, cand.kinds...)
		switch {
		case errors.Is(err, emailcode.ErrInvalid):
			continue
		case err != nil:
			return Confirmation{}, err
		}
		if cand.device == sessionDevice(by.Principal) && c.User != by.Principal.User {
			return Confirmation{}, ErrCodeInvalid
		}
		d, err := decode(&c)
		if err != nil {
			return Confirmation{}, err
		}
		return p.confirmed(ctx, c, &d, by)
	}
	return Confirmation{}, ErrCodeInvalid
}

func codeErr(err error) error {
	if errors.Is(err, emailcode.ErrInvalid) {
		return ErrCodeInvalid
	}
	return err
}

// authorize returns nil when by shows what the code's kind needs,
// [ErrSignInToConfirm] when by shows nothing, and an error matching
// auth.ErrFactorRejected for a wrong password.
func (p *Passwords) authorize(ctx context.Context, c *emailcode.Code, d *codeData, by Confirmer) error {
	switch c.Kind {
	case KindSignUp:
		return p.authorizeSignUp(ctx, c, d, by)
	case KindAdd:
		if humanOf(by.Principal, c.User) {
			return nil
		}
		return ErrSignInToConfirm
	default: // KindVerify and KindChangeEmail
		if humanOf(by.Principal, c.User) {
			return nil
		}
		if by.Password == "" {
			return ErrSignInToConfirm
		}
		if _, err := p.checkCurrent(ctx, ActionConfirm, c.User, by.Password); err != nil {
			if errors.Is(err, ErrNoPassword) {
				return auth.RejectFactor(auth.ReasonFactorUnknown)
			}
			return err
		}
		return nil
	}
}

// authorizeSignUp accepts the browser that signed up, or the password
// the sign-up chose.
func (p *Passwords) authorizeSignUp(ctx context.Context, c *emailcode.Code, d *codeData, by Confirmer) error {
	if by.Binding != "" && c.Binding != "" && subtle.ConstantTimeCompare([]byte(by.Binding), []byte(c.Binding)) == 1 {
		return nil
	}
	if by.Password == "" {
		return ErrSignInToConfirm
	}
	h, err := parsePHC(d.Hash)
	if err != nil {
		return ErrCodeInvalid
	}
	ok, err := p.matches(ctx, h, p.forCheck(by.Password))
	switch {
	case err != nil:
		return err
	case !ok:
		rej := auth.RejectFactor(auth.ReasonFactorInvalid)
		p.rt.Report(ctx, ActionConfirm, "", rej)
		return rej
	}
	return nil
}

// forCheck prepares a typed password for a check: the byte bound, valid
// UTF-8, and NFC.
func (p *Passwords) forCheck(password string) string {
	n, _ := p.forms(password)
	return n
}

// forms prepares a typed password for a check, as forCheck does, and also
// returns the bytes as typed, which a bcrypt hash from another product
// may hold. Both are empty for a password outside the byte bound or not
// valid UTF-8.
func (p *Passwords) forms(password string) (normalized, typed string) {
	if !p.policy.fits(password) {
		return "", ""
	}
	return normalize(password), password
}

func (p *Passwords) confirmVerify(ctx context.Context, c *emailcode.Code, d *codeData) (Confirmation, error) {
	ev := p.event(ctx, auth.EventEmailVerified, c.User, p.svc.EmailLabel(d.Key))
	switch err := p.store.VerifyEmail(ctx, c.User, d.Key, p.rt.Now(), ev); {
	case errors.Is(err, auth.ErrNotFound):
		return Confirmation{}, ErrCodeInvalid
	case err != nil:
		return Confirmation{}, fmt.Errorf("password: confirming the address: %w", err)
	}
	p.observe(ctx, ev)
	rec, err := p.store.EmailByUser(ctx, c.User)
	if err != nil {
		return Confirmation{}, fmt.Errorf("password: reading the address: %w", err)
	}
	return Confirmation{Kind: KindVerify, User: c.User, Address: rec.Address}, nil
}

func (p *Passwords) confirmSignUp(ctx context.Context, d *codeData) (Confirmation, error) {
	if p.cfg.NewUser == nil {
		p.send(ctx, Message{Kind: MessageSignUpClosed, To: d.Address})
		return Confirmation{}, ErrCodeInvalid
	}
	u, err := p.cfg.NewUser(ctx, NewUser{Address: d.Address, Key: d.Key, Verified: true, State: d.State})
	switch {
	case err != nil:
		return Confirmation{}, fmt.Errorf("password: the sign-up hook: %w", err)
	case u == "":
		p.send(ctx, Message{Kind: MessageSignUpClosed, To: d.Address})
		return Confirmation{}, ErrCodeInvalid
	}
	label := p.svc.EmailLabel(d.Key)
	evs := []auth.Event{
		p.event(ctx, auth.EventEmailAdded, u, label), p.event(ctx, auth.EventEmailVerified, u, label),
		p.event(ctx, auth.EventPasswordSet, u, "password"),
	}
	if cerr := p.claim(ctx, u, d, true, false, evs); cerr != nil {
		return Confirmation{}, cerr
	}
	return Confirmation{Kind: KindSignUp, User: u, Address: d.Address, Created: true}, nil
}

func (p *Passwords) confirmAdd(ctx context.Context, c *emailcode.Code, d *codeData) (Confirmation, error) {
	switch _, err := p.store.Password(ctx, c.User); {
	case err == nil:
		return Confirmation{}, ErrCodeInvalid
	case !errors.Is(err, auth.ErrNotFound):
		return Confirmation{}, fmt.Errorf("password: reading the password: %w", err)
	}
	label := p.svc.EmailLabel(d.Key)
	evs := []auth.Event{
		p.event(ctx, auth.EventEmailAdded, c.User, label), p.event(ctx, auth.EventEmailVerified, c.User, label),
		p.event(ctx, auth.EventPasswordSet, c.User, "password"),
	}
	if err := p.claim(ctx, c.User, d, false, true, evs); err != nil {
		return Confirmation{}, err
	}
	p.send(ctx, Message{Kind: MessagePasswordAdded, To: d.Address, User: c.User})
	return Confirmation{Kind: KindAdd, User: c.User, Address: d.Address}, nil
}

func (p *Passwords) confirmChange(ctx context.Context, c *emailcode.Code, d *codeData, by Confirmer) (Confirmation, error) {
	label := p.svc.EmailLabel(d.Key)
	evs := []auth.Event{p.event(ctx, auth.EventEmailChanged, c.User, label), p.event(ctx, auth.EventEmailVerified, c.User, label)}
	if humanOf(by.Principal, c.User) {
		evs[0].Session = by.Principal.Session
	}
	data := *d
	data.Hash = "" // an address change keeps the password
	if err := p.claim(ctx, c.User, &data, false, true, evs); err != nil {
		return Confirmation{}, err
	}
	if d.OldVerified {
		p.send(ctx, Message{Kind: MessageEmailChanged, To: d.OldAddress, User: c.User, Other: d.Address})
	}
	return Confirmation{Kind: KindChangeEmail, User: c.User, Address: d.Address}, nil
}

// claim gives the code's address to u, verified, with the code's hash as
// the password when it has one. A claim that loses to a verified holder
// is ErrCodeInvalid.
func (p *Passwords) claim(ctx context.Context, u auth.UserID, d *codeData, first, replace bool, evs []auth.Event) error {
	now := p.rt.Now()
	released := p.event(ctx, auth.EventEmailReleased, "", p.svc.EmailLabel(d.Key))
	err := p.store.ClaimEmail(ctx, auth.EmailClaim{
		Record: auth.EmailRecord{Key: d.Key, Address: d.Address, User: u, CreatedAt: now, VerifiedAt: now},
		Hash:   d.Hash, At: now, First: first, Replace: replace, Events: evs, Released: released,
	})
	switch {
	case errors.Is(err, auth.ErrFactorExists):
		return ErrCodeInvalid
	case err != nil:
		return fmt.Errorf("password: claiming the address: %w", err)
	}
	p.observe(ctx, evs...)
	return nil
}
