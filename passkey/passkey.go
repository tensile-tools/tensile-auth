// Package passkey signs humans in with passkeys (WebAuthn), using
// go-webauthn. It returns an [auth.Proof] that the application passes to
// [auth.Service.StartSession] or [auth.Service.StepUp].
//
// Every passkey must be discoverable and every ceremony requires user
// verification, so a passkey alone counts as multi-factor. Sign-in before
// the user is identified is always discoverable (usernameless), so nothing
// the server returns depends on whether an account exists. Ceremony state
// is stored server-side and consumed once, by the hash of its challenge, so
// the application needs no ceremony cookie.
//
// The flows:
//
//   - First passkey for a new account: [Passkeys.BeginFirstRegistration],
//     then [Passkeys.FinishRegistration].
//   - Another passkey for a signed-in user: [Passkeys.BeginRegistration]
//     (needs a session that authenticated in the last 10 minutes), then
//     FinishRegistration.
//   - Sign-in: [Passkeys.BeginLogin], then [Passkeys.FinishLogin].
//   - Step-up: [Passkeys.BeginStepUp], then [Passkeys.FinishStepUp] for
//     the same session, then auth.Service.StepUp with the proof.
//
// Begin methods return the options JSON to pass to the browser's
// navigator.credentials.create or get. Finish methods take the browser's
// response JSON.
package passkey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	auth "tensile.tools/auth"
)

// ClonePolicy says what to do when a device-bound passkey's sign count goes
// backwards, which suggests the key was copied.
type ClonePolicy uint8

// Clone policies. Synced passkeys are always flagged only, because they
// share a count across devices.
const (
	// RejectClones rejects the sign-in and records passkey_clone_suspected.
	RejectClones ClonePolicy = iota
	// FlagClones accepts the sign-in and records passkey_clone_suspected.
	FlagClones
)

// Config configures [Passkeys].
type Config struct {
	// RPID is the relying party ID: the site's registrable domain, such as
	// "tensile.example".
	RPID string
	// RPName is shown by some authenticators.
	RPName string
	// Origins are the exact origins allowed to run ceremonies, such as
	// "https://tensile.example".
	Origins []string
	// PRF, when set, asks the browser to evaluate the PRF extension with
	// these salts at sign-in. The outputs stay in the browser; a response
	// that sends them to the server is rejected.
	PRF *PRF
	// Clone decides what happens when a device-bound passkey's sign count
	// goes backwards. The default is RejectClones.
	Clone ClonePolicy
	// CeremonyTTL bounds the time between a begin and a finish step. The
	// default is 5 minutes.
	CeremonyTTL time.Duration
}

// PRF holds the salts for the PRF extension.
type PRF struct {
	First, Second []byte
}

// User describes the person registering a passkey, for the authenticator's
// account picker. It is never used to identify them.
type User struct {
	// Name is shown in the account picker, for example an email address.
	Name string
	// DisplayName is a friendlier name, for example "Alice Liddell".
	DisplayName string
	// Label names this passkey in the user's passkey list, for example
	// "MacBook".
	Label string
	// State is application data, at most 4 KiB, that comes back in
	// Credential.State from [Passkeys.FinishRegistration]: for example the
	// display name a sign-up form collected, so the app needs no pending
	// map between the two steps. It is stored server-side with the
	// ceremony, never sent to the browser.
	State []byte
}

// Credential describes a registered passkey for display.
type Credential struct {
	ID             []byte
	Label          string
	CreatedAt      time.Time
	LastUsedAt     time.Time
	BackupEligible bool
	BackupState    bool
	PRF            bool
	// CloneWarnedAt is when a sign-count regression was last seen, or zero.
	CloneWarnedAt time.Time
	// State is User.State from the registration's begin step. It is set
	// only by FinishRegistration.
	State []byte
}

// Errors returned by this package, besides [auth.ErrFactorRejected],
// [auth.ErrThrottled], and [auth.ErrStepUpRequired].
var (
	// ErrLastFactor means removing the passkey would leave the user unable
	// to sign in.
	ErrLastFactor = errors.New("passkey: can't remove the last passkey")
	// ErrConfig means the configuration is invalid. Its message names
	// the field and the fix. It is a setup error: log it and stop the
	// server, and never pass it to auth.Describe, which turns it into a
	// bare internal error.
	ErrConfig = errors.New("passkey: invalid configuration")
)

// Reasons a registration is rejected, besides [auth.ReasonFactorInvalid]
// (the response fails verification) and [auth.ReasonCeremonyInvalid]. Use
// auth.ReasonOf to read them. They name no account, so an application may
// show them while the person signs up.
const (
	// ReasonResponseUnreadable means the browser's response isn't a
	// WebAuthn registration response. It usually means a browser extension
	// replaced the browser's passkey prompt and answered in its own format.
	ReasonResponseUnreadable auth.Reason = "response_unreadable"
	// ReasonNotVerified means the authenticator made the passkey without
	// user verification, such as Touch ID, a device PIN, or a security
	// key's PIN.
	ReasonNotVerified auth.Reason = "user_not_verified"
)

// Limiter actions this package reports.
const (
	ActionBeginFirstRegistration = "passkey.begin_first_registration"
	ActionFinishRegistration     = "passkey.finish_registration"
	ActionBeginLogin             = "passkey.begin_login"
	ActionFinishLogin            = "passkey.finish_login"
	ActionFinishStepUp           = "passkey.finish_step_up"
)

// FreshFor is how recently a session must have authenticated to add or
// remove a passkey or start a step-up registration.
const FreshFor = 10 * time.Minute

// Needs that [Passkeys.BeginRegistration] and [Passkeys.Remove] check.
// auth.WithNeeds tightens them by Action. Adding a passkey works from a
// session whose only factor is a recovery code, because that is how a
// person who lost their passkey gets back in.
var (
	NeedAdd    = auth.Need{Action: "passkey.add", Assurance: auth.AssuranceRecovering, Within: FreshFor, Human: true}
	NeedRemove = auth.Need{Action: "passkey.remove", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
)

const (
	defaultCeremonyTTL = 5 * time.Minute
	handleLen          = 64

	kindRegister      = "passkey.register"
	kindRegisterFirst = "passkey.register_first"
	kindLogin         = "passkey.login"
	kindStepUp        = "passkey.step_up"
	kindApproval      = "passkey.approval"
)

// Passkeys runs passkey ceremonies. It is safe for concurrent use.
type Passkeys struct {
	rt    auth.Runtime
	store auth.FactorStore
	wa    *webauthn.WebAuthn
	cfg   Config
}

// New returns a Passkeys that stores factors in store and uses svc's clock,
// limiter, and logger.
func New(svc *auth.Service, store auth.FactorStore, cfg Config) (*Passkeys, error) {
	switch {
	case svc == nil || store == nil:
		return nil, fmt.Errorf("%w: nil service or store", ErrConfig)
	case cfg.RPID == "":
		return nil, fmt.Errorf("%w: RPID is required: set it to the site's host name, such as %q or %q", ErrConfig, "localhost", "app.example.com")
	case strings.Contains(cfg.RPID, "://") || strings.ContainsAny(cfg.RPID, ":/"):
		return nil, fmt.Errorf("%w: RPID %q must be a host name without a scheme, port, or path, such as %q or %q; "+
			"the scheme and port belong in Origins", ErrConfig, cfg.RPID, "localhost", "app.example.com")
	case len(cfg.Origins) == 0:
		return nil, fmt.Errorf("%w: Origins is required: list each origin the browser uses, with its scheme and port, such as %q or %q",
			ErrConfig, "http://localhost:8080", "https://app.example.com")
	case cfg.CeremonyTTL < 0:
		return nil, fmt.Errorf("%w: CeremonyTTL is negative: leave it 0 for the default, or set a positive duration", ErrConfig)
	}
	if cfg.CeremonyTTL == 0 {
		cfg.CeremonyTTL = defaultCeremonyTTL
	}
	if cfg.RPName == "" {
		cfg.RPName = cfg.RPID
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: cfg.CeremonyTTL, TimeoutUVD: cfg.CeremonyTTL}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     cfg.Origins,
		Timeouts:      webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: check RPID %q and Origins %q: %w", ErrConfig, cfg.RPID, cfg.Origins, err)
	}
	return &Passkeys{rt: svc.Runtime(), store: store, wa: wa, cfg: cfg}, nil
}

// BeginFirstRegistration starts registering the first passkey of a new
// account. It succeeds only while the user has no passkey, no recovery
// codes, and no TOTP factor; that is checked again, atomically, when the
// registration finishes. Otherwise it returns [auth.ErrFactorExists], and
// the user adds a passkey with [Passkeys.BeginRegistration] from a fresh
// session. A linked external identity doesn't count, so an account that
// signs in only through a provider can add its first passkey. binding ties the
// ceremony to the browser that began it, for example a value the
// application stored in a short-lived cookie.
func (p *Passkeys) BeginFirstRegistration(ctx context.Context, id auth.UserID, u User, binding string) ([]byte, error) {
	if err := p.rt.Allow(ctx, ActionBeginFirstRegistration, ""); err != nil {
		return nil, err
	}
	if binding == "" {
		return nil, fmt.Errorf("%w: binding is required", auth.ErrInvalidInput)
	}
	creds, err := p.store.ListCredentials(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	if len(creds) > 0 {
		return nil, auth.ErrFactorExists
	}
	if err := p.noOtherFactor(ctx, id); err != nil {
		return nil, err
	}
	return p.beginRegistration(ctx, id, u, binding, kindRegisterFirst, nil)
}

// noOtherFactor returns ErrFactorExists when id has recovery codes or a
// TOTP factor.
func (p *Passkeys) noOtherFactor(ctx context.Context, id auth.UserID) error {
	n, err := p.store.CountRecoveryCodes(ctx, id)
	if err != nil {
		return fmt.Errorf("passkey: counting recovery codes: %w", err)
	}
	if n > 0 {
		return auth.ErrFactorExists
	}
	switch _, err := p.store.TOTP(ctx, id); {
	case err == nil:
		return auth.ErrFactorExists
	case !errors.Is(err, auth.ErrNotFound):
		return fmt.Errorf("passkey: reading TOTP: %w", err)
	}
	return nil
}

// BeginRegistration starts registering another passkey for the signed-in
// human behind who, whose session must have authenticated within
// [FreshFor]. Passkeys the user already has are excluded, so the same
// authenticator isn't registered twice.
func (p *Passkeys) BeginRegistration(ctx context.Context, who auth.Principal, u User) ([]byte, error) {
	if err := p.rt.Require(ctx, who, NeedAdd); err != nil {
		return nil, err
	}
	creds, err := p.store.ListCredentials(ctx, who.User)
	if err != nil {
		return nil, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	return p.beginRegistration(ctx, who.User, u, string(who.Session), kindRegister, creds)
}

// ceremonyData is what a ceremony stores between begin and finish.
type ceremonyData struct {
	Session webauthn.SessionData `json:"session"`
	Label   string               `json:"label,omitempty"`
	// Digest is the action digest of an approval ceremony.
	Digest []byte `json:"digest,omitempty"`
	// State is the app's data for a registration.
	State []byte `json:"state,omitempty"`
}

func (p *Passkeys) beginRegistration(ctx context.Context, id auth.UserID, u User, binding, kind string,
	existing []auth.CredentialRecord,
) ([]byte, error) {
	fresh := make([]byte, handleLen)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("passkey: generating user handle: %w", err)
	}
	handle, err := p.store.UserHandle(ctx, id, fresh)
	if err != nil {
		return nil, fmt.Errorf("passkey: storing user handle: %w", err)
	}
	wu, err := newWebUser(handle, u, existing)
	if err != nil {
		return nil, err
	}
	creation, session, err := p.wa.BeginRegistration(wu,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport(), webauthn.WithExtensionCredProps()))
	if err != nil {
		return nil, fmt.Errorf("passkey: beginning registration: %w", err)
	}
	if len(u.State) > maxState {
		return nil, fmt.Errorf("%w: State is at most %d bytes", auth.ErrInvalidInput, maxState)
	}
	if err := p.putCeremony(ctx, kind, id, binding, ceremonyData{Session: *session, Label: u.Label, State: u.State}); err != nil {
		return nil, err
	}
	return marshal(creation)
}

// FinishRegistration completes a registration with the browser's response
// and returns the new passkey and a proof for its user. binding must equal
// the value given when the ceremony began: the application's binding for a
// first registration, or the session ID for another one.
//
// Registration requires user verification, so the proof is as strong as a
// sign-in: pass it to auth.Service.StartSession to sign a new account in
// without a second prompt. Any failure returns [auth.ErrFactorRejected].
func (p *Passkeys) FinishRegistration(ctx context.Context, binding string, response []byte) (Credential, auth.Proof, error) {
	if err := p.rt.Allow(ctx, ActionFinishRegistration, ""); err != nil {
		return Credential{}, auth.Proof{}, err
	}
	c, proof, err := p.finishRegistration(ctx, binding, response)
	p.rt.Report(ctx, ActionFinishRegistration, proof.User, err)
	return c, proof, err
}

func (p *Passkeys) finishRegistration(ctx context.Context, binding string, response []byte) (Credential, auth.Proof, error) {
	// Registration asks only whether PRF is available, so PRF outputs here
	// come from no salt of ours. iCloud Keychain and some password managers
	// send them anyway, and a client that serializes them with JSON.stringify
	// turns each output into {}. Drop them unread instead of failing the
	// sign-up.
	parsed, err := protocol.ParseCredentialCreationResponseBytes(withoutPRFOutputs(response))
	if err != nil {
		return Credential{}, auth.Proof{}, auth.RejectFactor(ReasonResponseUnreadable)
	}
	cer, data, err := p.consume(ctx, parsed.Response.CollectedClientData.Challenge, binding, kindRegister, kindRegisterFirst)
	if err != nil {
		return Credential{}, auth.Proof{}, err
	}
	existing, err := p.store.ListCredentials(ctx, cer.User)
	if err != nil {
		return Credential{}, auth.Proof{}, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	wu, err := newWebUser(data.Session.UserID, User{}, existing)
	if err != nil {
		return Credential{}, auth.Proof{}, err
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		return Credential{}, auth.Proof{}, auth.RejectFactor(ReasonNotVerified)
	}
	cred, err := p.wa.CreateCredential(wu, data.Session, parsed)
	if err != nil || !cred.Flags.UserVerified {
		return Credential{}, auth.Proof{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	encoded, err := json.Marshal(cred)
	if err != nil {
		return Credential{}, auth.Proof{}, fmt.Errorf("passkey: encoding credential: %w", err)
	}
	now := p.rt.Now()
	rec := auth.CredentialRecord{
		ID: cred.ID, User: cer.User, Name: data.Label, SignCount: cred.Authenticator.SignCount,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		PRF: cred.Extensions.PRFEnabled != nil && *cred.Extensions.PRFEnabled, CreatedAt: now, LastUsedAt: now,
		Data: encoded,
	}
	ev := auth.Event{Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), Kind: auth.EventPasskeyAdded, At: now, User: cer.User, Factor: factorID(cred.ID)}
	if cer.Kind == kindRegister {
		ev.Session = auth.SessionID(cer.Binding)
	}
	if err := p.store.InsertCredential(ctx, rec, cer.Kind == kindRegisterFirst, ev); err != nil {
		if errors.Is(err, auth.ErrFactorExists) {
			return Credential{}, auth.Proof{}, auth.RejectFactor(auth.ReasonFactorInvalid)
		}
		return Credential{}, auth.Proof{}, fmt.Errorf("passkey: storing credential: %w", err)
	}
	p.rt.Observe(ctx, ev)
	proof := auth.Proof{User: cer.User, Method: auth.MethodPasskey, Factor: ev.Factor, At: now, UserVerified: true}
	out := toCredential(&rec)
	out.State = data.State
	return out, proof, nil
}

// maxState is the most app data a registration carries.
const maxState = 4 << 10

// NeedRename is the need [Passkeys.Rename] checks.
var NeedRename = auth.Need{Action: "passkey.rename", Assurance: auth.AssuranceRecovering, Human: true}

// Rename sets the label of one of the human's passkeys, as shown in their
// passkey list, for example "Work laptop". The label is 1 to 64 bytes. It
// returns auth.ErrNotFound for a passkey that isn't theirs.
func (p *Passkeys) Rename(ctx context.Context, who auth.Principal, credentialID []byte, label string) error {
	if err := p.rt.Require(ctx, who, NeedRename); err != nil {
		return err
	}
	if label == "" || len(label) > 64 || strings.ContainsFunc(label, unicode.IsControl) {
		return fmt.Errorf("%w: a label is 1 to 64 bytes without control characters", auth.ErrInvalidInput)
	}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), Kind: auth.EventPasskeyRenamed,
		At: p.rt.Now(), User: who.User, Session: who.Session, Factor: factorID(credentialID),
	}
	if err := p.store.RenameCredential(ctx, who.User, credentialID, label, ev); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return auth.ErrNotFound
		}
		return fmt.Errorf("passkey: renaming credential: %w", err)
	}
	p.rt.Observe(ctx, ev)
	return nil
}

// LoginOptions configures [Passkeys.BeginLogin].
type LoginOptions struct {
	// Conditional asks the browser for passkey autofill (conditional
	// mediation) instead of a modal prompt.
	Conditional bool
}

// BeginLogin starts a discoverable (usernameless) sign-in. It takes no
// identifier, so its result never depends on whether an account exists.
func (p *Passkeys) BeginLogin(ctx context.Context, o LoginOptions) ([]byte, error) {
	if err := p.rt.Allow(ctx, ActionBeginLogin, ""); err != nil {
		return nil, err
	}
	mediation := protocol.MediationDefault
	if o.Conditional {
		mediation = protocol.MediationConditional
	}
	assertion, session, err := p.wa.BeginDiscoverableMediatedLogin(mediation, p.loginOptions()...)
	if err != nil {
		return nil, fmt.Errorf("passkey: beginning sign-in: %w", err)
	}
	if err := p.putCeremony(ctx, kindLogin, "", "", ceremonyData{Session: *session}); err != nil {
		return nil, err
	}
	return marshal(assertion)
}

// BeginStepUp starts a sign-in limited to the passkeys of the human behind
// who, to step their session up. Finish it with [Passkeys.FinishStepUp] and
// pass the proof to auth.Service.StepUp.
func (p *Passkeys) BeginStepUp(ctx context.Context, who auth.Principal) ([]byte, error) {
	if who.IsAgent() || who.User == "" {
		return nil, fmt.Errorf("%w: step-up needs a human session", auth.ErrInvalidInput)
	}
	creds, err := p.store.ListCredentials(ctx, who.User)
	if err != nil {
		return nil, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	if len(creds) == 0 {
		return nil, auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	handle, err := p.store.UserHandle(ctx, who.User, nil)
	if err != nil {
		return nil, fmt.Errorf("passkey: reading user handle: %w", err)
	}
	wu, err := newWebUser(handle, User{}, creds)
	if err != nil {
		return nil, err
	}
	assertion, session, err := p.wa.BeginLogin(wu, p.loginOptions()...)
	if err != nil {
		return nil, fmt.Errorf("passkey: beginning step-up: %w", err)
	}
	if err := p.putCeremony(ctx, kindStepUp, who.User, string(who.Session), ceremonyData{Session: *session}); err != nil {
		return nil, err
	}
	return marshal(assertion)
}

func (p *Passkeys) loginOptions() []webauthn.LoginOption {
	opts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
	if p.cfg.PRF != nil {
		opts = append(opts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(
			protocol.PRFValues{First: p.cfg.PRF.First, Second: p.cfg.PRF.Second})))
	}
	return opts
}

// FinishLogin completes a sign-in with the browser's response and returns
// the proof. It doesn't finish step-ups; use [Passkeys.FinishStepUp]. Any
// failure returns [auth.ErrFactorRejected]; the cause is available to logs
// through auth.ReasonOf.
func (p *Passkeys) FinishLogin(ctx context.Context, response []byte) (auth.Proof, error) {
	if err := p.rt.Allow(ctx, ActionFinishLogin, ""); err != nil {
		return auth.Proof{}, err
	}
	proof, err := p.finishLogin(ctx, response, func(challenge string) (auth.Ceremony, ceremonyData, error) {
		return p.consumeAny(ctx, challenge, kindLogin)
	})
	p.rt.Report(ctx, ActionFinishLogin, proof.User, err)
	return proof, err
}

// FinishStepUp completes a step-up that [Passkeys.BeginStepUp] began for
// the session behind who, and returns the proof to pass to
// auth.Service.StepUp. A step-up begun in another session, even one of the
// same user, is rejected, so a response can't elevate a session it wasn't
// started for. Any failure returns [auth.ErrFactorRejected].
func (p *Passkeys) FinishStepUp(ctx context.Context, who auth.Principal, response []byte) (auth.Proof, error) {
	if err := p.rt.Allow(ctx, ActionFinishStepUp, who.User); err != nil {
		return auth.Proof{}, err
	}
	proof, err := p.finishLogin(ctx, response, func(challenge string) (auth.Ceremony, ceremonyData, error) {
		if who.Session == "" {
			return auth.Ceremony{}, ceremonyData{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
		}
		cer, data, err := p.consume(ctx, challenge, string(who.Session), kindStepUp)
		if err == nil && cer.User != who.User {
			err = auth.RejectFactor(auth.ReasonCeremonyInvalid)
		}
		return cer, data, err
	})
	p.rt.Report(ctx, ActionFinishStepUp, who.User, err)
	return proof, err
}

// consumeFunc consumes the ceremony for a challenge and checks that the
// caller may finish it.
type consumeFunc func(challenge string) (auth.Ceremony, ceremonyData, error)

func (p *Passkeys) finishLogin(ctx context.Context, response []byte, consume consumeFunc) (auth.Proof, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil || prfResultsPresent(parsed.ClientExtensionResults) {
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	cer, data, err := consume(parsed.Response.CollectedClientData.Challenge)
	if err != nil {
		return auth.Proof{}, err
	}
	user, cred, err := p.validateLogin(ctx, cer, data, parsed)
	if err != nil {
		return auth.Proof{}, err
	}
	if err := p.recordUse(ctx, user, cred); err != nil {
		return auth.Proof{}, err
	}
	return auth.Proof{
		User: user, Method: auth.MethodPasskey, Factor: factorID(cred.ID), At: p.rt.Now(), UserVerified: true,
	}, nil
}

// validateLogin checks the assertion and returns the user and the updated
// credential.
func (p *Passkeys) validateLogin(ctx context.Context, cer auth.Ceremony, data ceremonyData,
	parsed *protocol.ParsedCredentialAssertionData,
) (auth.UserID, *webauthn.Credential, error) {
	var user auth.UserID
	handler := func(_, handle []byte) (webauthn.User, error) {
		u, err := p.store.UserByHandle(ctx, handle)
		if err != nil {
			return nil, err
		}
		if bound(cer.Kind) && u != cer.User {
			return nil, auth.ErrNotFound
		}
		creds, err := p.store.ListCredentials(ctx, u)
		if err != nil {
			return nil, err
		}
		user = u
		return newWebUser(handle, User{}, creds)
	}
	var (
		cred *webauthn.Credential
		err  error
	)
	if bound(cer.Kind) {
		// The reason reaches only the audit log: the signature isn't checked
		// yet, so a hint here would tell anyone with a session which
		// credential IDs exist on other accounts.
		if other, lerr := p.store.CredentialByID(ctx, parsed.RawID); lerr == nil && other.User != cer.User {
			return "", nil, auth.RejectFactor(auth.ReasonWrongAccount)
		}
		var wu webauthn.User
		if wu, err = handler(nil, data.Session.UserID); err == nil {
			cred, err = p.wa.ValidateLogin(wu, data.Session, parsed)
		}
	} else {
		cred, err = p.wa.ValidateDiscoverableLogin(handler, data.Session, parsed)
	}
	if err != nil || cred == nil || !cred.Flags.UserVerified {
		return "", nil, auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	return user, cred, nil
}

// recordUse saves the credential's new sign count and flags, and applies
// the clone policy.
func (p *Passkeys) recordUse(ctx context.Context, user auth.UserID, cred *webauthn.Credential) error {
	stored, err := p.store.CredentialByID(ctx, cred.ID)
	if err != nil || stored.User != user {
		return auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	now := p.rt.Now()
	base := auth.Event{Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), At: now, User: user, Factor: factorID(cred.ID)}
	if cred.Authenticator.CloneWarning {
		ev := base
		ev.Kind = auth.EventPasskeyCloneSuspected
		if !stored.BackupEligible && p.cfg.Clone == RejectClones {
			// Keep the stored count; record only the warning.
			flagged := stored
			flagged.CloneWarnedAt = now
			if err := p.store.UpdateCredentialUse(ctx, cred.ID, stored.SignCount, flagged, &ev); err != nil {
				return fmt.Errorf("passkey: recording clone warning: %w", err)
			}
			p.rt.Observe(ctx, ev)
			return auth.RejectFactor(auth.ReasonCloneSuspected)
		}
		return p.saveUse(ctx, &stored, cred, now, &ev)
	}
	if cred.Flags.BackupState != stored.BackupState {
		ev := base
		ev.Kind = auth.EventPasskeyBackupChanged
		return p.saveUse(ctx, &stored, cred, now, &ev)
	}
	return p.saveUse(ctx, &stored, cred, now, nil)
}

func (p *Passkeys) saveUse(ctx context.Context, stored *auth.CredentialRecord, cred *webauthn.Credential,
	now time.Time, ev *auth.Event,
) error {
	encoded, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("passkey: encoding credential: %w", err)
	}
	next := *stored
	next.SignCount, next.BackupState, next.LastUsedAt, next.Data = cred.Authenticator.SignCount,
		cred.Flags.BackupState, now, encoded
	if ev != nil && ev.Kind == auth.EventPasskeyCloneSuspected {
		next.CloneWarnedAt = now
	}
	switch err := p.store.UpdateCredentialUse(ctx, cred.ID, stored.SignCount, next, ev); {
	case errors.Is(err, auth.ErrConflict):
		// Another sign-in with this credential won the race.
		return auth.RejectFactor(auth.ReasonFactorInvalid)
	case err != nil:
		return fmt.Errorf("passkey: saving credential use: %w", err)
	}
	if ev != nil {
		p.rt.Observe(ctx, *ev)
	}
	return nil
}

// List returns the user's passkeys, oldest first.
func (p *Passkeys) List(ctx context.Context, id auth.UserID) ([]Credential, error) {
	recs, err := p.store.ListCredentials(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	out := make([]Credential, 0, len(recs))
	for i := range recs {
		out = append(out, toCredential(&recs[i]))
	}
	return out, nil
}

// Remove deletes one of the user's passkeys. who must be a session that
// authenticated within [FreshFor] with a factor stronger than a recovery
// code. It returns [ErrLastFactor] instead of
// removing the user's only passkey when they have no recovery codes left,
// because they couldn't sign in again.
func (p *Passkeys) Remove(ctx context.Context, who auth.Principal, credentialID []byte) error {
	if err := p.rt.Require(ctx, who, NeedRemove); err != nil {
		return err
	}
	creds, err := p.store.ListCredentials(ctx, who.User)
	if err != nil {
		return fmt.Errorf("passkey: listing credentials: %w", err)
	}
	if len(creds) <= 1 {
		codes, err := p.store.CountRecoveryCodes(ctx, who.User)
		if err != nil {
			return fmt.Errorf("passkey: counting recovery codes: %w", err)
		}
		if codes == 0 {
			return ErrLastFactor
		}
	}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventPasskeyRemoved, At: p.rt.Now(), User: who.User, Session: who.Session,
		Factor: factorID(credentialID),
	}
	if err := p.store.DeleteCredential(ctx, who.User, credentialID, ev); err != nil {
		return fmt.Errorf("passkey: removing credential: %w", err)
	}
	p.rt.Observe(ctx, ev)
	return nil
}

func (p *Passkeys) putCeremony(ctx context.Context, kind string, user auth.UserID, binding string, data ceremonyData) error {
	encoded, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("passkey: encoding ceremony: %w", err)
	}
	c := auth.Ceremony{
		ID: ceremonyID(data.Session.Challenge), Kind: kind, User: user, Binding: binding,
		Data: encoded, ExpiresAt: p.rt.Now().Add(p.cfg.CeremonyTTL),
	}
	if err := p.store.PutCeremony(ctx, c); err != nil {
		return fmt.Errorf("passkey: storing ceremony: %w", err)
	}
	return nil
}

// consume consumes the ceremony for challenge and checks its kind and
// binding.
func (p *Passkeys) consume(ctx context.Context, challenge, binding string, kinds ...string) (auth.Ceremony, ceremonyData, error) {
	cer, data, err := p.consumeAny(ctx, challenge, kinds...)
	if err != nil {
		return auth.Ceremony{}, ceremonyData{}, err
	}
	if subtle.ConstantTimeCompare([]byte(cer.Binding), []byte(binding)) != 1 {
		return auth.Ceremony{}, ceremonyData{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	}
	return cer, data, nil
}

func (p *Passkeys) consumeAny(ctx context.Context, challenge string, kinds ...string) (auth.Ceremony, ceremonyData, error) {
	cer, err := p.store.ConsumeCeremony(ctx, ceremonyID(challenge), p.rt.Now(), kinds...)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.Ceremony{}, ceremonyData{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	case err != nil:
		return auth.Ceremony{}, ceremonyData{}, fmt.Errorf("passkey: consuming ceremony: %w", err)
	}
	var data ceremonyData
	if err := json.Unmarshal(cer.Data, &data); err != nil {
		return auth.Ceremony{}, ceremonyData{}, fmt.Errorf("passkey: decoding ceremony: %w", err)
	}
	for _, k := range kinds {
		if cer.Kind == k {
			return cer, data, nil
		}
	}
	return auth.Ceremony{}, ceremonyData{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
}

// ceremonyID is the store key for a challenge: its SHA-256, so the finish
// step finds the ceremony from the client's response alone.
func ceremonyID(challenge string) [32]byte { return sha256.Sum256([]byte(challenge)) }

func factorID(credentialID []byte) string { return "passkey:" + hex.EncodeToString(credentialID) }

// prfResultsPresent reports whether a response carries PRF or hmac-secret
// outputs. They must stay in the browser.
func prfResultsPresent(out protocol.AuthenticationExtensionsClientOutputs) bool {
	return (out.PRF != nil && out.PRF.Results != nil) || out.HMACGetSecret != nil
}

// withoutPRFOutputs returns a registration response without PRF results
// and hmac-secret outputs, leaving every other byte of meaning unchanged.
// The signed parts of a response are base64 strings, so re-encoding the
// JSON doesn't affect verification. A response that isn't a JSON object
// is returned as it is, for the parser to reject.
func withoutPRFOutputs(response []byte) []byte {
	var top map[string]json.RawMessage
	var ext map[string]json.RawMessage
	if json.Unmarshal(response, &top) != nil || json.Unmarshal(top["clientExtensionResults"], &ext) != nil {
		return response
	}
	var prf map[string]json.RawMessage
	if json.Unmarshal(ext["prf"], &prf) != nil {
		prf = nil
	}
	_, hmac := ext["hmacGetSecret"]
	_, results := prf["results"]
	if !hmac && !results {
		return response
	}
	delete(ext, "hmacGetSecret")
	delete(prf, "results")
	if prf != nil {
		b, err := json.Marshal(prf)
		if err != nil {
			return response
		}
		ext["prf"] = b
	}
	b, err := json.Marshal(ext)
	if err != nil {
		return response
	}
	top["clientExtensionResults"] = b
	out, err := json.Marshal(top)
	if err != nil {
		return response
	}
	return out
}

func marshal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("passkey: encoding options: %w", err)
	}
	return b, nil
}

func toCredential(r *auth.CredentialRecord) Credential {
	return Credential{
		ID: r.ID, Label: r.Name, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt,
		BackupEligible: r.BackupEligible, BackupState: r.BackupState, PRF: r.PRF, CloneWarnedAt: r.CloneWarnedAt,
	}
}

// webUser adapts a user handle and stored credentials to webauthn.User.
type webUser struct {
	handle []byte
	info   User
	creds  []webauthn.Credential
}

func newWebUser(handle []byte, info User, recs []auth.CredentialRecord) (*webUser, error) {
	wu := &webUser{handle: handle, info: info}
	for i := range recs {
		var c webauthn.Credential
		if err := json.Unmarshal(recs[i].Data, &c); err != nil {
			return nil, fmt.Errorf("passkey: decoding credential: %w", err)
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, nil
}

func (u *webUser) WebAuthnID() []byte { return u.handle }

func (u *webUser) WebAuthnName() string { return u.info.Name }

func (u *webUser) WebAuthnDisplayName() string { return u.info.DisplayName }

func (u *webUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }
