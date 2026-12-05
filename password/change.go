package password

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/emailcode"
)

// ChangeOptions changes a password change.
type ChangeOptions struct {
	// EndOtherSessions ends every other human session, personal access
	// token, and OAuth grant of the account.
	EndOtherSessions bool
}

// RemoveOptions changes a password removal.
type RemoveOptions struct {
	// EndOtherSessions is as for ChangeOptions.
	EndOtherSessions bool
}

// Changed is the result of a change.
type Changed struct {
	// SessionsEnded counts the other sessions ended.
	SessionsEnded int `json:"sessions_ended"`
}

// ResetOptions changes what a reset ends. The zero value ends everything.
type ResetOptions struct {
	// KeepTokens keeps personal access tokens and OAuth grants, and ends
	// only human sessions, with the agent sessions delegated from them.
	// Show it unchecked.
	KeepTokens bool
	// Binding is ForgotOptions.Binding of the browser that asked for the
	// reset. A typed code works only with it; a link code needs none.
	Binding string
}

// StartResetOptions changes a reset that an administrator starts.
type StartResetOptions struct {
	// Invalidate makes the current password stop working at once and ends
	// every session, for a suspected compromise.
	Invalidate bool
}

// AddInput is a password to add to an account.
type AddInput struct {
	// Address is required when the account has no verified address.
	Address  string
	Password string
}

// Added is the result of Add.
type Added struct {
	// Set is true when the password works now. When it is false, the
	// address must be confirmed by email first.
	Set bool `json:"set"`
}

// Change changes who's password, after checking the current one. It
// requires [NeedChange] and a new password that passes the policy. A
// wrong current password returns auth.HintFactor with the code
// password_wrong. A concurrent change returns auth.ErrConflict.
func (p *Passwords) Change(ctx context.Context, who auth.Principal, current, next string, o ChangeOptions) (Changed, error) {
	if err := p.rt.Allow(ctx, ActionChange, who.User); err != nil {
		return Changed{}, err
	}
	if err := p.svc.Require(ctx, who, NeedChange); err != nil {
		return Changed{}, err
	}
	pw, err := p.checkCurrent(ctx, ActionChange, who.User, current)
	if err != nil {
		return Changed{}, err
	}
	rec, err := p.store.EmailByUser(ctx, who.User)
	if err != nil {
		return Changed{}, fmt.Errorf("password: reading the address: %w", err)
	}
	n, err := p.checkNew(ctx, next, rec.Key, rec.Address, who.User)
	if err != nil {
		return Changed{}, err
	}
	hash, err := p.hash(ctx, n)
	if err != nil {
		return Changed{}, err
	}
	ev := p.event(ctx, auth.EventPasswordChanged, who.User, "password")
	ev.Session = who.Session
	if err = p.store.SetPassword(ctx, auth.PasswordSet{User: who.User, Hash: hash, Want: pw.Version, At: ev.At}, ev); err != nil {
		return Changed{}, setErr(err)
	}
	p.observe(ctx, ev)
	p.notify(ctx, rec, MessagePasswordChanged)
	return p.endOthers(ctx, who, o.EndOtherSessions)
}

func setErr(err error) error {
	if errors.Is(err, auth.ErrConflict) || errors.Is(err, auth.ErrNotFound) {
		return auth.ErrConflict
	}
	return fmt.Errorf("password: setting the password: %w", err)
}

// notify sends a notice of kind to rec's address when it is verified. An
// unverified address was never proved to belong to the account's holder.
func (p *Passwords) notify(ctx context.Context, rec auth.EmailRecord, kind MessageKind) {
	if rec.Verified() {
		p.send(ctx, Message{Kind: kind, To: rec.Address, User: rec.User})
	}
}

func (p *Passwords) endOthers(ctx context.Context, who auth.Principal, end bool) (Changed, error) {
	if !end {
		return Changed{}, nil
	}
	n, err := p.svc.RevokeOthers(ctx, who)
	return Changed{SessionsEnded: n}, err
}

// ForgotOptions changes how a reset can finish.
type ForgotOptions struct {
	// Binding ties the reset's typed code to this browser, for example a
	// random value in a cookie. Pass the same value in
	// ResetOptions.Binding.
	Binding string
	// KnownDevice is the known-device token this browser presented, from
	// SignedIn.Device. The reset message carries a typed code only when
	// it is valid for the account and its current password version, and
	// Binding is set: otherwise an attacker could ask for a reset of
	// someone else's address from their own browser and talk the owner
	// into reading the code out. Every other reset message carries the
	// link only, which works on any device.
	KnownDevice string
}

// Forgot sends a reset code to address when it is a verified address of
// an account with a password, and a notice otherwise. It returns nil for
// every address, or auth.ErrThrottled. Every path does one read, writes
// one ceremony, and sends one message; a malformed address gets nothing.
func (p *Passwords) Forgot(ctx context.Context, address string, o ForgotOptions) error {
	if err := p.rt.Allow(ctx, ActionForgot, ""); err != nil {
		return err
	}
	key, err := NormalizeEmail(address)
	if err != nil {
		return nil //nolint:nilerr // a malformed address gets the same answer as every other.
	}
	if terr := p.rt.AllowTarget(ctx, ActionForgot, p.targetKey(key, nil)); terr != nil {
		return terr
	}
	rec, pw, err := p.store.PasswordByEmail(ctx, key)
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		return fmt.Errorf("password: reading the address: %w", err)
	}
	// One read for any presented known-device token, on every path. Only
	// the account's own trusted browser can pass, so the extra work of a
	// typed code shows only to the holder of that account's token.
	trusted := p.knownDevice(ctx, o.KnownDevice, key, rec, pw, err == nil) != nil
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return p.notice(ctx, kindReset, "", Message{Kind: MessageNoAccount, To: address})
	case !rec.Verified():
		return p.notice(ctx, kindReset, "", Message{Kind: MessageResetUnverified, To: rec.Address, User: rec.User})
	case pw.Hash == "":
		return p.notice(ctx, kindReset, "", Message{Kind: MessageResetNoPassword, To: rec.Address, User: rec.User})
	}
	device := ""
	if trusted {
		device = bindingDevice(o.Binding)
	}
	return p.sendReset(ctx, rec, pw.Version, device)
}

// sendReset issues a reset code bound to rec's key and the password
// version, with a typed code for device when it is set, sends it, and
// records the request.
func (p *Passwords) sendReset(ctx context.Context, rec auth.EmailRecord, version int64, device string) error {
	c, err := p.issue(ctx, kindReset, rec.User, "", device, &codeData{Key: rec.Key, Version: version})
	if err != nil {
		return err
	}
	p.send(ctx, c.message(MessageReset, rec.Address, rec.User))
	p.record(ctx, p.event(ctx, auth.EventPasswordResetRequested, rec.User, p.svc.EmailLabel(rec.Key)))
	return nil
}

// record appends an event that describes no change, when the store is an
// auth.Store, as every store in this module is. A failure is logged: the
// request was made either way.
func (p *Passwords) record(ctx context.Context, ev auth.Event) {
	st, ok := p.store.(auth.Store)
	if !ok {
		return
	}
	if err := st.RecordEvent(ctx, ev); err != nil {
		p.log.LogAttrs(ctx, slog.LevelWarn, "recording an event failed", slog.String("kind", string(ev.Kind)),
			slog.String("user", string(ev.User)), slog.String("error", err.Error()))
		return
	}
	p.observe(ctx, ev)
}

// Reset sets a new password with a code from a reset message, ends every
// session, and returns the user. It starts no session: the person signs in
// with the new password, and sign-in still requires TOTP when the account
// has it. A password that fails the policy keeps the code, so the person
// can choose again. A code issued before any password change, or for an
// address the account no longer holds verified, is [ErrCodeInvalid].
func (p *Passwords) Reset(ctx context.Context, code, next string, o ResetOptions) (auth.UserID, error) {
	if err := p.rt.Allow(ctx, ActionReset, ""); err != nil {
		return "", err
	}
	c, err := p.peekReset(ctx, code, o.Binding)
	if err != nil {
		return "", codeErr(err)
	}
	d, err := decode(&c)
	if err != nil {
		return "", err
	}
	n, err := p.checkNew(ctx, next, d.Key, d.Key, c.User)
	if err != nil {
		return "", err
	}
	hash, err := p.hash(ctx, n)
	if err != nil {
		return "", err
	}
	if _, err = emailcode.Spend(ctx, p.rt, p.store, c, kindReset); err != nil {
		return "", codeErr(err)
	}
	if eerr := p.endSessions(ctx, c.User, o.KeepTokens); eerr != nil {
		return "", eerr
	}
	ev := p.event(ctx, auth.EventPasswordReset, c.User, "password")
	switch err = p.store.SetPassword(ctx, auth.PasswordSet{User: c.User, Hash: hash, Want: d.Version, Key: d.Key, At: ev.At}, ev); {
	case errors.Is(err, auth.ErrConflict), errors.Is(err, auth.ErrNotFound):
		return "", ErrCodeInvalid
	case err != nil:
		return "", fmt.Errorf("password: setting the password: %w", err)
	}
	p.observe(ctx, ev)
	// End a session that started between the first revocation and the
	// new password.
	if eerr := p.endSessions(ctx, c.User, o.KeepTokens); eerr != nil {
		return "", eerr
	}
	if rec, rerr := p.store.EmailByUser(ctx, c.User); rerr == nil {
		p.notify(ctx, rec, MessagePasswordResetDone)
	}
	return c.User, nil
}

// peekReset finds a reset code from its link code, or from its typed code
// on the browser that asked for it.
func (p *Passwords) peekReset(ctx context.Context, code, binding string) (emailcode.Code, error) {
	if !emailcode.IsTyped(code) {
		return emailcode.Peek(ctx, p.rt, p.store, code, kindReset)
	}
	device := bindingDevice(binding)
	if device == "" {
		return emailcode.Code{}, emailcode.ErrInvalid
	}
	return p.peekTyped(ctx, ActionReset, code, device, kindReset)
}

// endSessions ends every session of u, or with keepTokens only the human
// sessions and what is delegated from them.
func (p *Passwords) endSessions(ctx context.Context, u auth.UserID, keepTokens bool) error {
	if !keepTokens {
		return p.svc.RevokeUser(ctx, u)
	}
	sessions, err := p.svc.Sessions(ctx, u)
	if err != nil {
		return err
	}
	for i := range sessions {
		s := &sessions[i]
		if s.Kind != auth.SessionHuman || !s.RevokedAt.IsZero() {
			continue
		}
		if err := p.svc.Revoke(ctx, s.ID); err != nil && !errors.Is(err, auth.ErrNotFound) {
			return err
		}
	}
	return nil
}

// StartReset sends a reset message to u's verified address, for an
// administrator. The administrator never sees the code and never chooses
// the password. With Invalidate, it first makes the current password stop
// working and ends every session, for a suspected compromise. It records
// the request with the actor from auth.WithActor. It returns
// [ErrNoVerifiedEmail] when u has no verified address and [ErrNoPassword]
// when u has no password. The application authorizes the caller, for
// example with an authadmin route.
func (p *Passwords) StartReset(ctx context.Context, u auth.UserID, o StartResetOptions) error {
	rec, err := p.store.EmailByUser(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return ErrNoVerifiedEmail
	case err != nil:
		return fmt.Errorf("password: reading the address: %w", err)
	case !rec.Verified():
		return ErrNoVerifiedEmail
	}
	pw, err := p.store.Password(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return ErrNoPassword
	case err != nil:
		return fmt.Errorf("password: reading the password: %w", err)
	}
	version := pw.Version
	if o.Invalidate {
		ev := p.event(ctx, auth.EventPasswordInvalidated, u, "password")
		if err = p.store.SetPassword(ctx, auth.PasswordSet{User: u, Hash: auth.PasswordInvalid, Want: version, At: ev.At}, ev); err != nil {
			return setErr(err)
		}
		p.observe(ctx, ev)
		version++
		if rerr := p.svc.RevokeUser(ctx, u); rerr != nil {
			return rerr
		}
	}
	// No device started an administrator's reset, so the message carries
	// only the link.
	return p.sendReset(ctx, rec, version, "")
}

// ChangeEmail asks to change who's address. It requires [NeedChangeEmail]
// and returns nil for every well-formed address. The account keeps its
// address until the new one is confirmed with [Passwords.Confirm]. A free
// address, or one held unverified, gets a confirm_change code; an address
// that another account holds verified gets an address_in_use notice. A
// verified old address gets change_requested.
func (p *Passwords) ChangeEmail(ctx context.Context, who auth.Principal, address string) error {
	if err := p.rt.Allow(ctx, ActionChangeEmail, who.User); err != nil {
		return err
	}
	if err := p.svc.Require(ctx, who, NeedChangeEmail); err != nil {
		return err
	}
	key, err := NormalizeEmail(address)
	if err != nil {
		return err
	}
	if terr := p.rt.AllowTarget(ctx, ActionChangeEmail, p.targetKey(key, nil)); terr != nil {
		return terr
	}
	old, err := p.store.EmailByUser(ctx, who.User)
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		return fmt.Errorf("password: reading the address: %w", err)
	}
	data := &codeData{Key: key, Address: address, Old: old.Key, OldAddress: old.Address, OldVerified: old.Verified()}
	if oerr := p.offer(ctx, who, KindChangeEmail, MessageConfirmChange, data); oerr != nil {
		return oerr
	}
	ev := p.event(ctx, auth.EventEmailChangeRequested, who.User, p.svc.EmailLabel(key))
	ev.Session = who.Session
	p.record(ctx, ev)
	if old.Verified() {
		p.send(ctx, Message{Kind: MessageChangeRequested, To: old.Address, User: who.User, Other: address})
	}
	return nil
}

// offer reads data.Key and sends a code of kind for it, or an
// address_in_use notice to the holder when another account holds it
// verified. Every path does one read, one ceremony write, and one message
// about that address.
func (p *Passwords) offer(ctx context.Context, who auth.Principal, kind string, msg MessageKind, data *codeData) error {
	rec, _, err := p.store.PasswordByEmail(ctx, data.Key)
	switch {
	case errors.Is(err, auth.ErrNotFound):
	case err != nil:
		return fmt.Errorf("password: reading the address: %w", err)
	case rec.User != who.User && rec.Verified():
		return p.notice(ctx, kind, sessionDevice(who), Message{Kind: MessageAddressInUse, To: rec.Address, User: rec.User})
	}
	c, err := p.issue(ctx, kind, who.User, "", sessionDevice(who), data)
	if err != nil {
		return err
	}
	p.send(ctx, c.message(msg, data.Address, who.User))
	return nil
}

// Add adds a password to who's account. It requires [NeedAdd] and returns
// auth.ErrFactorExists when the account has a password. When the account
// has a verified address, the password works at once and Added.Set is
// true. Otherwise Add needs AddInput.Address, and sends a confirm_add code
// to it, as ChangeEmail does; the password works once [Passwords.Confirm]
// redeems the code in a session of the account.
func (p *Passwords) Add(ctx context.Context, who auth.Principal, in AddInput) (Added, error) {
	if err := p.rt.Allow(ctx, ActionAdd, who.User); err != nil {
		return Added{}, err
	}
	if err := p.svc.Require(ctx, who, NeedAdd); err != nil {
		return Added{}, err
	}
	switch _, err := p.store.Password(ctx, who.User); {
	case err == nil:
		return Added{}, auth.ErrFactorExists
	case !errors.Is(err, auth.ErrNotFound):
		return Added{}, fmt.Errorf("password: reading the password: %w", err)
	}
	old, err := p.store.EmailByUser(ctx, who.User)
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		return Added{}, fmt.Errorf("password: reading the address: %w", err)
	}
	if old.Verified() {
		return p.addNow(ctx, who, old, in.Password)
	}
	key, err := NormalizeEmail(in.Address)
	if err != nil {
		return Added{}, err
	}
	n, err := p.checkLocal(ctx, in.Password, key, in.Address, who.User)
	if err != nil {
		return Added{}, err
	}
	if terr := p.rt.AllowTarget(ctx, ActionAdd, p.targetKey(key, nil)); terr != nil {
		return Added{}, terr
	}
	if berr := p.checkBreached(ctx, n); berr != nil {
		return Added{}, berr
	}
	hash, err := p.hash(ctx, n)
	if err != nil {
		return Added{}, err
	}
	return Added{}, p.offer(ctx, who, KindAdd, MessageConfirmAdd, &codeData{Key: key, Address: in.Address, Hash: hash})
}

// addNow sets a first password for an account with a verified address.
func (p *Passwords) addNow(ctx context.Context, who auth.Principal, rec auth.EmailRecord, password string) (Added, error) {
	n, err := p.checkNew(ctx, password, rec.Key, rec.Address, who.User)
	if err != nil {
		return Added{}, err
	}
	hash, err := p.hash(ctx, n)
	if err != nil {
		return Added{}, err
	}
	ev := p.event(ctx, auth.EventPasswordSet, who.User, "password")
	ev.Session = who.Session
	switch err = p.store.SetPassword(ctx, auth.PasswordSet{User: who.User, Hash: hash, Key: rec.Key, At: ev.At}, ev); {
	case errors.Is(err, auth.ErrConflict):
		return Added{}, auth.ErrFactorExists
	case err != nil:
		return Added{}, fmt.Errorf("password: setting the password: %w", err)
	}
	p.observe(ctx, ev)
	p.notify(ctx, rec, MessagePasswordAdded)
	return Added{Set: true}, nil
}

// Remove deletes who's password and keeps the address. It requires
// [NeedRemove] and returns [ErrLastSignInMethod] unless the account has a
// passkey or, when the store is an auth.IdentityStore, a linked identity.
func (p *Passwords) Remove(ctx context.Context, who auth.Principal, o RemoveOptions) (Changed, error) {
	if err := p.rt.Allow(ctx, ActionChange, who.User); err != nil {
		return Changed{}, err
	}
	if err := p.svc.Require(ctx, who, NeedRemove); err != nil {
		return Changed{}, err
	}
	switch _, err := p.store.Password(ctx, who.User); {
	case errors.Is(err, auth.ErrNotFound):
		return Changed{}, ErrNoPassword
	case err != nil:
		return Changed{}, fmt.Errorf("password: reading the password: %w", err)
	}
	other, err := p.hasOtherMethod(ctx, who.User)
	if err != nil {
		return Changed{}, err
	}
	if !other {
		return Changed{}, ErrLastSignInMethod
	}
	ev := p.event(ctx, auth.EventPasswordRemoved, who.User, "password")
	ev.Session = who.Session
	if err = p.store.DeletePassword(ctx, who.User, ev); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return Changed{}, ErrNoPassword
		}
		return Changed{}, fmt.Errorf("password: removing the password: %w", err)
	}
	p.observe(ctx, ev)
	if rec, rerr := p.store.EmailByUser(ctx, who.User); rerr == nil {
		p.notify(ctx, rec, MessagePasswordRemoved)
	}
	return p.endOthers(ctx, who, o.EndOtherSessions)
}

// hasOtherMethod reports whether u can sign in without a password: with a
// passkey, or a linked identity.
func (p *Passwords) hasOtherMethod(ctx context.Context, u auth.UserID) (bool, error) {
	creds, err := p.store.ListCredentials(ctx, u)
	if err != nil {
		return false, fmt.Errorf("password: listing passkeys: %w", err)
	}
	if len(creds) > 0 {
		return true, nil
	}
	is, ok := p.store.(auth.IdentityStore)
	if !ok {
		return false, nil
	}
	ids, err := is.ListIdentities(ctx, u)
	if err != nil {
		return false, fmt.Errorf("password: listing identities: %w", err)
	}
	return len(ids) > 0, nil
}
