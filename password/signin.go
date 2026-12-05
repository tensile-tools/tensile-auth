package password

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/token"
)

// SignInOptions changes a sign-in.
type SignInOptions struct {
	// Device is the known-device token the browser presented, from the
	// __Host-known cookie, or empty.
	Device string
}

// SignedIn is a successful sign-in.
type SignedIn struct {
	// Proof is the password proof. Pass it to authhttp.SignIn or
	// auth.Service.BeginSignIn, which require TOTP when the account has
	// it.
	Proof auth.Proof
	// Verified is true when the address is confirmed, so the page can ask
	// an unverified person to confirm theirs.
	Verified bool
	// Device, when set, is a new known-device token: store it as the
	// __Host-known cookie. It gives no access; it gives this browser its
	// own limit for this account, so an attacker can't slow its holder's
	// sign-ins down.
	Device Secret
}

// deviceData is what a known-device token's ceremony holds.
type deviceData struct {
	Key     string `json:"key"`
	Version int64  `json:"version"`
}

// SignIn checks address and password and returns a proof with
// auth.MethodPassword. Every failure returns auth.ErrFactorRejected and
// does the same work: one store read and one Argon2 verification, for a
// known address, an unknown one, an address without a password, and a
// malformed input. A bcrypt hash that Config.AcceptBcrypt lets through
// is the one exception: it costs up to 2 bcrypt computations instead. The client limit runs first, then the read, then the
// limit for the address.
func (p *Passwords) SignIn(ctx context.Context, address, password string, o SignInOptions) (SignedIn, error) {
	if err := p.rt.Allow(ctx, ActionSignIn, ""); err != nil {
		return SignedIn{}, err
	}
	key, kerr := NormalizeEmail(address)
	target := key
	if kerr != nil {
		key, target = "", "invalid\x00"+strings.ToLower(strings.TrimSpace(address))
	}
	password, typed := p.forms(password)
	if utf8.RuneCountInString(password) > p.policy.max {
		password, typed = "", ""
	}
	rec, pw, err := p.store.PasswordByEmail(ctx, key)
	found := err == nil && key != ""
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		return SignedIn{}, fmt.Errorf("password: reading the address: %w", err)
	}
	device := p.knownDevice(ctx, o.Device, key, rec, pw, found)
	if terr := p.rt.AllowTarget(ctx, ActionSignIn, p.targetKey(target, device)); terr != nil {
		return SignedIn{}, terr
	}
	h, own, err := p.stored(ctx, pw)
	if err != nil {
		return SignedIn{}, err
	}
	ok, err := p.verify(ctx, h, password, typed)
	if err != nil {
		return SignedIn{}, err
	}
	if !ok || !own {
		reason := auth.ReasonFactorInvalid
		if !own {
			reason = auth.ReasonFactorUnknown
		}
		rej := auth.RejectFactor(reason)
		p.rt.Report(ctx, ActionSignIn, rec.User, rej)
		return SignedIn{}, rej
	}
	p.rehash(ctx, rec.User, pw.Hash, h, password)
	out := SignedIn{
		Proof:    auth.Proof{User: rec.User, Method: auth.MethodPassword, Factor: "password", At: p.rt.Now()},
		Verified: rec.Verified(),
	}
	if device == nil {
		out.Device = p.newDevice(ctx, rec.User, key, pw.Version)
	}
	p.rt.Report(ctx, ActionSignIn, rec.User, nil)
	return out, nil
}

// knownDevice returns the hash of the presented known-device token when it
// is for the account that key names and that account's current password
// version, or nil. It costs one read for any presented token.
func (p *Passwords) knownDevice(ctx context.Context, raw, key string, rec auth.EmailRecord, pw auth.PasswordRecord, found bool) []byte {
	if raw == "" {
		return nil
	}
	if kind, err := token.Parse(raw, p.rt.Brand()); err != nil || kind != token.KindKnownDevice {
		return nil
	}
	id := token.Hash(raw)
	c, err := p.store.CeremonyByID(ctx, id, p.rt.Now())
	if err != nil || c.Kind != kindDevice {
		return nil
	}
	var d deviceData
	if json.Unmarshal(c.Data, &d) != nil || !found || c.User != rec.User || d.Key != key || d.Version != pw.Version {
		return nil
	}
	return id[:]
}

// newDevice issues a known-device token for u, or a zero Secret when that
// fails, which doesn't fail the sign-in.
func (p *Passwords) newDevice(ctx context.Context, u auth.UserID, key string, version int64) Secret {
	raw, err := token.Generate(rand.Reader, p.rt.Brand(), token.KindKnownDevice)
	if err == nil {
		var data []byte
		if data, err = json.Marshal(deviceData{Key: key, Version: version}); err == nil {
			err = p.store.PutCeremony(ctx, auth.Ceremony{
				ID: token.Hash(raw), Kind: kindDevice, User: u, Data: data, ExpiresAt: p.rt.Now().Add(deviceTTL),
			})
		}
	}
	if err != nil {
		p.log.LogAttrs(ctx, slog.LevelWarn, "issuing a known-device token failed", slog.String("user", string(u)), slog.String("error", err.Error()))
		return Secret{}
	}
	return Secret{s: raw}
}

// Verify checks the password of who's user and returns a proof for
// auth.Service.StepUp or auth.Service.Elevate, which refuse it for an
// account with a passkey or confirmed TOTP. A wrong password returns
// auth.HintFactor with the code password_wrong, because the person is
// identified; an account without a usable password returns
// [ErrNoPassword].
func (p *Passwords) Verify(ctx context.Context, who auth.Principal, password string) (auth.Proof, error) {
	if err := requireHuman(who); err != nil {
		return auth.Proof{}, err
	}
	if err := p.rt.Allow(ctx, ActionVerify, who.User); err != nil {
		return auth.Proof{}, err
	}
	if _, err := p.checkCurrent(ctx, ActionVerify, who.User, password); err != nil {
		return auth.Proof{}, err
	}
	return auth.Proof{User: who.User, Method: auth.MethodPassword, Factor: "password", At: p.rt.Now()}, nil
}

// checkCurrent verifies password against u's stored password after the
// limiter ran, reports the attempt, rehashes on success, and returns the
// stored record.
func (p *Passwords) checkCurrent(ctx context.Context, action string, u auth.UserID, password string) (auth.PasswordRecord, error) {
	pw, err := p.store.Password(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.PasswordRecord{}, ErrNoPassword
	case err != nil:
		return auth.PasswordRecord{}, fmt.Errorf("password: reading the password: %w", err)
	case pw.Hash == auth.PasswordInvalid:
		return auth.PasswordRecord{}, ErrNoPassword
	}
	h, _, err := p.stored(ctx, pw)
	if err != nil {
		return auth.PasswordRecord{}, err
	}
	password, typed := p.forms(password)
	ok, err := p.verify(ctx, h, password, typed)
	if err != nil {
		return auth.PasswordRecord{}, err
	}
	if !ok {
		rej := wrongPassword()
		p.rt.Report(ctx, action, u, rej)
		return auth.PasswordRecord{}, rej
	}
	p.rt.Report(ctx, action, u, nil)
	p.rehash(ctx, u, pw.Hash, h, password)
	return pw, nil
}
