package password

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	auth "tensile.tools/auth"
)

// SignUpInput is a sign-up.
type SignUpInput struct {
	Address  string
	Password string
	// Binding ties the confirmation to this browser, for example a random
	// value in a cookie. It is required.
	Binding string
	// State is passed to the NewUser hook, at most 4,096 bytes.
	State []byte
}

// SignUp starts a sign-up. It returns nil for every address, or an error
// that depends only on the input: a [*PolicyError], [ErrEmailInvalid], or
// auth.ErrThrottled. The address owner learns what happened by email.
// Every path does one Argon2 hash, one read, one ceremony write, and
// sends one message:
//
//   - A free address with VerifyFirst, and an address held unverified,
//     get a confirm_sign_up code; Confirm creates the account.
//   - A free address with VerifyLater creates the account at once, with
//     an unverified address, and gets a verify code.
//   - An address held verified gets an account_exists notice.
//   - With a nil NewUser hook, or one that refuses, the address gets a
//     sign_up_closed notice.
func (p *Passwords) SignUp(ctx context.Context, in SignUpInput) error {
	if err := p.rt.Allow(ctx, ActionSignUp, ""); err != nil {
		return err
	}
	address, key, hash, err := p.prepareSignUp(ctx, in)
	if err != nil {
		return err
	}
	device := bindingDevice(in.Binding)
	rec, _, err := p.store.PasswordByEmail(ctx, key)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		if p.cfg.Verification == VerifyLater && p.cfg.NewUser != nil {
			return p.createNow(ctx, in, address, key, hash)
		}
	case err != nil:
		return fmt.Errorf("password: reading the address: %w", err)
	case rec.Verified():
		return p.notice(ctx, KindSignUp, device, Message{Kind: MessageAccountExists, To: rec.Address, User: rec.User})
	}
	if p.cfg.NewUser == nil {
		return p.notice(ctx, KindSignUp, device, Message{Kind: MessageSignUpClosed, To: address})
	}
	c, err := p.issue(ctx, KindSignUp, "", in.Binding, device, &codeData{Key: key, Address: address, Hash: hash, State: in.State})
	if err != nil {
		return err
	}
	p.send(ctx, c.message(MessageConfirmSignUp, address, ""))
	return nil
}

// prepareSignUp checks a sign-up's input, the policy, the address, the
// limit for the address, and the breached-password check, in that order,
// and returns the trimmed address, its key, and the password's hash.
func (p *Passwords) prepareSignUp(ctx context.Context, in SignUpInput) (address, key, hash string, err error) {
	if in.Binding == "" || len(in.State) > maxState {
		return "", "", "", fmt.Errorf("%w: a sign-up needs a Binding, and State of at most %d bytes", auth.ErrInvalidInput, maxState)
	}
	address = strings.TrimSpace(in.Address)
	key, kerr := NormalizeEmail(address)
	n, err := p.checkLocal(ctx, in.Password, key, address, "")
	switch {
	case err != nil:
		return "", "", "", err
	case kerr != nil:
		return "", "", "", kerr
	}
	if terr := p.rt.AllowTarget(ctx, ActionSignUp, p.targetKey(key, nil)); terr != nil {
		return "", "", "", terr
	}
	if berr := p.checkBreached(ctx, n); berr != nil {
		return "", "", "", berr
	}
	hash, err = p.hash(ctx, n)
	return address, key, hash, err
}

// notice stores a decoy ceremony and sends m, so the path does the same
// work as one that issues a code of kind flow for device.
func (p *Passwords) notice(ctx context.Context, flow, device string, m Message) error {
	if err := p.decoy(ctx, flow, device); err != nil {
		return err
	}
	p.send(ctx, m)
	return nil
}

// createNow is the VerifyLater path for a free address: the hook creates
// the account, which claims the address unverified with the password.
func (p *Passwords) createNow(ctx context.Context, in SignUpInput, address, key, hash string) error {
	device := bindingDevice(in.Binding)
	u, err := p.cfg.NewUser(ctx, NewUser{Address: address, Key: key, State: in.State})
	switch {
	case err != nil:
		return fmt.Errorf("password: the sign-up hook: %w", err)
	case u == "":
		return p.notice(ctx, KindSignUp, device, Message{Kind: MessageSignUpClosed, To: address})
	}
	now := p.rt.Now()
	label := p.svc.EmailLabel(key)
	evs := []auth.Event{p.event(ctx, auth.EventEmailAdded, u, label), p.event(ctx, auth.EventPasswordSet, u, "password")}
	err = p.store.ClaimEmail(ctx, auth.EmailClaim{
		Record: auth.EmailRecord{Key: key, Address: address, User: u, CreatedAt: now},
		Hash:   hash, At: now, First: true, Events: evs,
	})
	if errors.Is(err, auth.ErrFactorExists) {
		p.log.LogAttrs(ctx, slog.LevelWarn, "a sign-up's address or account was taken; the hook must return only new accounts",
			slog.String("user", string(u)))
		return p.notice(ctx, KindSignUp, device, Message{Kind: MessageAccountExists, To: address})
	}
	if err != nil {
		return fmt.Errorf("password: claiming the address: %w", err)
	}
	p.observe(ctx, evs...)
	// The browser that signed up can type the code: it chose the password.
	c, err := p.issue(ctx, KindVerify, u, "", device, &codeData{Key: key})
	if err != nil {
		return err
	}
	p.send(ctx, c.message(MessageVerify, address, u))
	return nil
}

// ResendVerification issues a fresh verify code for who's address, and
// does nothing for a verified address or an account without one.
func (p *Passwords) ResendVerification(ctx context.Context, who auth.Principal) error {
	if err := p.rt.Allow(ctx, ActionResend, who.User); err != nil {
		return err
	}
	if err := p.svc.Require(ctx, who, NeedResend); err != nil {
		return err
	}
	rec, err := p.store.EmailByUser(ctx, who.User)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("password: reading the address: %w", err)
	case rec.Verified():
		return nil
	}
	if terr := p.rt.AllowTarget(ctx, ActionResend, p.targetKey(rec.Key, nil)); terr != nil {
		return terr
	}
	c, err := p.issue(ctx, KindVerify, who.User, "", sessionDevice(who), &codeData{Key: rec.Key})
	if err != nil {
		return err
	}
	p.send(ctx, c.message(MessageVerify, rec.Address, who.User))
	return nil
}
