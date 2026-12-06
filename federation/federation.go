// Package federation signs humans in through external identity providers:
// Google and any other OpenID Connect issuer, with zitadel/oidc, and
// GitHub, with golang.org/x/oauth2 and GitHub's REST API. It returns an
// [auth.Proof] with [auth.MethodFederated] that the application passes to
// [auth.Service.StartSession].
//
// The package links accounts safely:
//
//   - An identity is keyed by its issuer and subject, never by an email
//     address. An identity that no account holds never attaches to an
//     existing account because an email address matches.
//   - Only a signed-in human whose session is fresh can link an identity
//     to their account ([Federation.BeginLink], [Federation.FinishLink]).
//     Every link and unlink is audited in the same transaction.
//   - The library never creates accounts. A sign-in with an unknown
//     identity calls the application's [Config.SignUp] hook, which decides
//     whether to create one, for example only for an invited address.
//   - A federated sign-in is one factor: the session it starts is never
//     fresh and never multi-factor, so it can't link or unlink identities,
//     add a passkey with passkey.Passkeys.BeginRegistration, or claim an
//     agent until it steps up with another factor. Offer such a session
//     passkey.Passkeys.BeginFirstRegistration only when the user has no
//     passkey, recovery codes, or TOTP factor; otherwise the provider
//     account alone could add a passkey and skip the user's TOTP.
//
// Every failure of a sign-in or a link returns [auth.ErrFactorRejected],
// whatever the cause; auth.ReasonOf gives the reason to logs.
//
// The flows:
//
//   - Sign-in or sign-up: [Federation.BeginSignIn] with a browser binding,
//     redirect to the URL, then [Federation.FinishSignIn] on the callback
//     with the same binding.
//   - Link: [Federation.BeginLink] from a fresh session, then
//     [Federation.FinishLink] from the same session.
//   - Unlink: [Federation.Unlink] from a fresh session.
//
// State, nonce, and the PKCE verifier stay server-side in a ceremony that
// the callback consumes once, so the application needs no ceremony cookie
// beyond the binding.
package federation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"

	auth "tensile.tools/auth"
)

// External describes an account at an identity provider, as the provider
// reported it during one sign-in.
//
// Only Issuer and Subject identify the account. Don't use Email to find an
// existing account: an email address at a provider proves nothing about
// who holds the account with that address in your application.
type External struct {
	// Provider is the [Provider.Name] the user signed in with.
	Provider string
	// Issuer and Subject identify the account.
	Issuer, Subject string
	// Email is the address the provider reported, or empty.
	Email string
	// EmailVerified is true when the provider says it verified Email.
	EmailVerified bool
	// Name is the display name the provider reported, or empty.
	Name string
	// Login is the user name at GitHub, or empty for other providers. It
	// can change; Subject can't.
	Login string
}

// Identity is an external identity linked to a user, for display.
type Identity struct {
	// Provider is the name of the configured provider with this issuer, or
	// empty when no configured provider has it.
	Provider        string
	Issuer, Subject string
	CreatedAt       time.Time
	LastUsedAt      time.Time
}

// SignUpFunc decides whether a sign-in with an identity that no account
// holds creates an account. To create one, create it in the application
// and return its user ID; the library then links the identity to it. To
// refuse, return "" and nil; the sign-in then fails like any other.
//
// Return only an account you created in this call. Never look up an
// existing account by ext.Email and return it: that hands the account to
// whoever controls the address at the provider. The library refuses an
// account that already has an identity, a passkey, recovery codes, or a
// TOTP factor, but it can't see sign-in methods that the application
// manages itself.
//
// Any error other than a refusal is a server error, returned wrapped.
type SignUpFunc func(ctx context.Context, ext External) (auth.UserID, error)

// OtherSignInFunc reports whether u can sign in some way the library
// doesn't manage, such as an application's own password or enterprise
// sign-in. [Federation.Unlink] asks it before removing a user's last
// sign-in method that the library knows about.
type OtherSignInFunc func(ctx context.Context, u auth.UserID) (bool, error)

// Config configures [Federation].
type Config struct {
	// Providers users can sign in with. Names and issuers must be unique.
	Providers []Provider
	// SignUp decides whether an unknown identity creates an account. Nil
	// means sign-in with an unknown identity always fails.
	SignUp SignUpFunc
	// OtherSignIn reports sign-in methods that the application manages.
	// Nil means the user has none.
	OtherSignIn OtherSignInFunc
	// CeremonyTTL bounds the time between a begin and a finish step. The
	// default is 10 minutes, and the most is 30 minutes.
	CeremonyTTL time.Duration
}

// Errors returned by this package, besides [auth.ErrFactorRejected],
// [auth.ErrThrottled], [auth.ErrStepUpRequired], and
// [auth.ErrFactorExists].
var (
	// ErrLastSignInMethod means unlinking the identity would leave the
	// user unable to sign in.
	ErrLastSignInMethod = errors.New("federation: can't remove the last sign-in method")
	// ErrConfig means the configuration is invalid. Its message names
	// the field and the fix. It is a setup error: log it and stop the
	// server, and never pass it to auth.Describe, which turns it into a
	// bare internal error.
	ErrConfig = errors.New("federation: invalid configuration")
)

// Reasons this package reports through auth.ReasonOf, besides
// auth.ReasonCeremonyInvalid, auth.ReasonFactorInvalid, and
// auth.ReasonFactorUnknown.
const (
	// ReasonProviderError means the provider sent an error to the
	// callback, or the code exchange or the account lookup failed.
	ReasonProviderError auth.Reason = "provider_error"
	// ReasonSignUpDeclined means the identity is unknown and the SignUp
	// hook refused it, or returned an account that already has a sign-in
	// method.
	ReasonSignUpDeclined auth.Reason = "signup_declined"
)

// Limiter actions this package reports.
const (
	ActionBeginSignIn  = "federation.begin_sign_in"
	ActionFinishSignIn = "federation.finish_sign_in"
	ActionFinishLink   = "federation.finish_link"
)

// FreshFor is how recently a session must have authenticated, with a
// factor other than a federated sign-in, to link or unlink an identity.
const FreshFor = 10 * time.Minute

// Needs that linking and unlinking check. auth.WithNeeds tightens them by
// Action. A federated sign-in alone is never fresh, so it can't link
// another identity.
var (
	NeedLink   = auth.Need{Action: "federation.link", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
	NeedUnlink = auth.Need{Action: "federation.unlink", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
)

const (
	defaultCeremonyTTL = 10 * time.Minute
	maxCeremonyTTL     = 30 * time.Minute
	defaultHTTPTimeout = 30 * time.Second
	maxNameLen         = 32
	// maxSubjectLen is the longest subject OpenID Connect Core allows.
	maxSubjectLen = 255

	kindSignIn = "federation.sign_in"
	kindLink   = "federation.link"
)

// Federation runs sign-in and linking ceremonies with identity providers.
// It is safe for concurrent use.
type Federation struct {
	svc         *auth.Service
	rt          auth.Runtime
	factors     auth.FactorStore
	ids         auth.IdentityStore
	byName      map[string]Provider
	byIssuer    map[string]Provider
	signUp      SignUpFunc
	otherSignIn OtherSignInFunc
	ttl         time.Duration
}

// Store is what [Federation] needs from a store: ceremonies and passkey
// credentials from auth.FactorStore, and identities. memstore,
// sqlitestore, and pgstore implement it.
type Store interface {
	auth.FactorStore
	auth.IdentityStore
}

// New returns a Federation that keeps ceremonies and identities in store
// and uses svc's clock, limiter, observer, and logger.
func New(svc *auth.Service, store Store, cfg Config) (*Federation, error) {
	switch {
	case svc == nil || store == nil:
		return nil, fmt.Errorf("%w: nil service or store", ErrConfig)
	case len(cfg.Providers) == 0:
		return nil, fmt.Errorf("%w: no providers", ErrConfig)
	case cfg.CeremonyTTL < 0 || cfg.CeremonyTTL > maxCeremonyTTL:
		return nil, fmt.Errorf("%w: CeremonyTTL must be 0 to %v", ErrConfig, maxCeremonyTTL)
	}
	f := &Federation{
		svc: svc, rt: svc.Runtime(), factors: store, ids: store, signUp: cfg.SignUp, otherSignIn: cfg.OtherSignIn,
		ttl: cfg.CeremonyTTL, byName: map[string]Provider{}, byIssuer: map[string]Provider{},
	}
	if f.ttl == 0 {
		f.ttl = defaultCeremonyTTL
	}
	for _, p := range cfg.Providers {
		if p == nil {
			return nil, fmt.Errorf("%w: nil provider", ErrConfig)
		}
		if _, dup := f.byName[p.Name()]; dup {
			return nil, fmt.Errorf("%w: two providers named %q", ErrConfig, p.Name())
		}
		if _, dup := f.byIssuer[p.Issuer()]; dup {
			return nil, fmt.Errorf("%w: two providers with issuer %q", ErrConfig, p.Issuer())
		}
		f.byName[p.Name()], f.byIssuer[p.Issuer()] = p, p
	}
	return f, nil
}

// ceremonyData is what a ceremony stores between begin and finish.
type ceremonyData struct {
	Provider string `json:"provider"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
}

// BeginSignIn starts a sign-in, or a sign-up, with the named provider and
// returns the URL to redirect the browser to. binding ties the ceremony to
// the browser that began it, for example a random value the application
// stored in a short-lived cookie; the callback must present the same
// value, so an attacker can't sign a victim's browser in to the
// attacker's account.
func (f *Federation) BeginSignIn(ctx context.Context, provider, binding string) (string, error) {
	if err := f.rt.Allow(ctx, ActionBeginSignIn, ""); err != nil {
		return "", err
	}
	if binding == "" {
		return "", fmt.Errorf("%w: binding is required", auth.ErrInvalidInput)
	}
	return f.begin(ctx, provider, kindSignIn, "", binding)
}

// BeginLink starts linking an identity at the named provider to the human
// behind who, whose session must have authenticated within [FreshFor]
// with a factor other than a federated sign-in. Finish it with
// [Federation.FinishLink] from the same session.
func (f *Federation) BeginLink(ctx context.Context, who auth.Principal, provider string) (string, error) {
	if err := f.rt.Require(ctx, who, NeedLink); err != nil {
		return "", err
	}
	return f.begin(ctx, provider, kindLink, who.User, string(who.Session))
}

func (f *Federation) begin(ctx context.Context, provider, kind string, user auth.UserID, binding string) (string, error) {
	p, ok := f.byName[provider]
	if !ok {
		return "", fmt.Errorf("%w: unknown provider %q", auth.ErrInvalidInput, provider)
	}
	state, err := randomString()
	if err != nil {
		return "", err
	}
	nonce, err := randomString()
	if err != nil {
		return "", err
	}
	data := ceremonyData{Provider: p.Name(), Nonce: nonce, Verifier: oauth2.GenerateVerifier()}
	encoded, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("federation: encoding ceremony: %w", err)
	}
	c := auth.Ceremony{
		ID: ceremonyID(state), Kind: kind, User: user, Binding: binding,
		Data: encoded, ExpiresAt: f.rt.Now().Add(f.ttl),
	}
	if err := f.factors.PutCeremony(ctx, c); err != nil {
		return "", fmt.Errorf("federation: storing ceremony: %w", err)
	}
	return p.authCodeURL(state, nonce, data.Verifier), nil
}

// SignIn is the result of a successful [Federation.FinishSignIn].
type SignIn struct {
	// Proof is for the user who signed in. Pass it to
	// auth.Service.StartSession.
	Proof auth.Proof
	// External is the account as the provider reported it.
	External External
	// Created is true when the SignUp hook created the account in this
	// sign-in.
	Created bool
}

// FinishSignIn completes a sign-in begun by [Federation.BeginSignIn] with
// the query of the provider's callback request and the binding given when
// it began. A known identity signs its user in. An unknown one goes to the
// SignUp hook; without a hook, or when it refuses, the sign-in fails. Any
// failure returns [auth.ErrFactorRejected].
func (f *Federation) FinishSignIn(ctx context.Context, binding string, callback url.Values) (SignIn, error) {
	if err := f.rt.Allow(ctx, ActionFinishSignIn, ""); err != nil {
		return SignIn{}, err
	}
	res, err := f.finishSignIn(ctx, binding, callback)
	f.rt.Report(ctx, ActionFinishSignIn, res.Proof.User, err)
	return res, err
}

func (f *Federation) finishSignIn(ctx context.Context, binding string, callback url.Values) (SignIn, error) {
	ext, err := f.callback(ctx, callback, func(cer *auth.Ceremony) bool {
		return cer.Kind == kindSignIn && binding != "" && equal(cer.Binding, binding)
	})
	if err != nil {
		return SignIn{}, err
	}
	now := f.rt.Now()
	rec, err := f.ids.IdentityByKey(ctx, ext.Issuer, ext.Subject)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return f.signUpWith(ctx, ext, now)
	case err != nil:
		return SignIn{}, fmt.Errorf("federation: finding identity: %w", err)
	}
	if err := f.ids.TouchIdentity(ctx, ext.Issuer, ext.Subject, now); err != nil {
		return SignIn{}, fmt.Errorf("federation: recording identity use: %w", err)
	}
	return SignIn{Proof: f.proofFor(rec.User, &ext, now), External: ext}, nil
}

// signUpWith asks the SignUp hook about an unknown identity and links it
// to the account the hook created.
func (f *Federation) signUpWith(ctx context.Context, ext External, now time.Time) (SignIn, error) {
	if f.signUp == nil {
		return SignIn{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	u, err := f.signUp(ctx, ext)
	switch {
	case err != nil:
		return SignIn{}, fmt.Errorf("federation: sign-up hook: %w", err)
	case u == "":
		return SignIn{}, auth.RejectFactor(ReasonSignUpDeclined)
	case len(u) > 256 || !utf8.ValidString(string(u)):
		return SignIn{}, fmt.Errorf("%w: the sign-up hook returned an invalid user ID", auth.ErrInvalidInput)
	}
	rec := auth.IdentityRecord{Issuer: ext.Issuer, Subject: ext.Subject, User: u, CreatedAt: now, LastUsedAt: now}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventIdentityLinked, At: now, User: u, Factor: f.factorID(&ext),
	}
	switch err := f.ids.InsertIdentity(ctx, rec, true, ev); {
	case errors.Is(err, auth.ErrFactorExists):
		// The hook returned an account that already signs in another way,
		// or a concurrent sign-in linked this identity first.
		f.rt.Logger().LogAttrs(ctx, slog.LevelWarn,
			"federation: refused to link a sign-up to an account that already has a sign-in method",
			slog.String("provider", ext.Provider), slog.String("user", string(u)))
		return SignIn{}, auth.RejectFactor(ReasonSignUpDeclined)
	case err != nil:
		return SignIn{}, fmt.Errorf("federation: linking identity: %w", err)
	}
	f.rt.Observe(ctx, ev)
	return SignIn{Proof: f.proofFor(u, &ext, now), External: ext, Created: true}, nil
}

// FinishLink completes a link begun by [Federation.BeginLink] for the
// session behind who, with the query of the provider's callback request,
// and returns the linked identity. The session must still be fresh. A
// link begun in another session, even one of the same user, is rejected.
//
// It returns [auth.ErrFactorExists] when the identity is already linked,
// to this or another account: telling the person who just proved control
// of the identity reveals nothing they couldn't learn by signing in with
// it. Any other failure returns [auth.ErrFactorRejected].
func (f *Federation) FinishLink(ctx context.Context, who auth.Principal, callback url.Values) (Identity, error) {
	if err := f.rt.Allow(ctx, ActionFinishLink, who.User); err != nil {
		return Identity{}, err
	}
	if err := f.rt.Require(ctx, who, NeedLink); err != nil {
		return Identity{}, err
	}
	id, err := f.finishLink(ctx, who, callback)
	f.rt.Report(ctx, ActionFinishLink, who.User, err)
	return id, err
}

func (f *Federation) finishLink(ctx context.Context, who auth.Principal, callback url.Values) (Identity, error) {
	ext, err := f.callback(ctx, callback, func(cer *auth.Ceremony) bool {
		return cer.Kind == kindLink && cer.User == who.User && equal(cer.Binding, string(who.Session))
	})
	if err != nil {
		return Identity{}, err
	}
	now := f.rt.Now()
	rec := auth.IdentityRecord{Issuer: ext.Issuer, Subject: ext.Subject, User: who.User, CreatedAt: now, LastUsedAt: now}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventIdentityLinked, At: now, User: who.User, Session: who.Session, Factor: f.factorID(&ext),
	}
	switch err := f.ids.InsertIdentity(ctx, rec, false, ev); {
	case errors.Is(err, auth.ErrFactorExists):
		return Identity{}, auth.ErrFactorExists
	case err != nil:
		return Identity{}, fmt.Errorf("federation: linking identity: %w", err)
	}
	f.rt.Observe(ctx, ev)
	return f.identity(&rec), nil
}

// callback consumes the ceremony named by the callback's state, checks it
// with ok, and exchanges the code with the ceremony's provider.
func (f *Federation) callback(ctx context.Context, q url.Values, ok func(*auth.Ceremony) bool) (External, error) {
	state := q.Get("state")
	if state == "" {
		return External{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	}
	cer, err := f.factors.ConsumeCeremony(ctx, ceremonyID(state), f.rt.Now(), kindSignIn, kindLink)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return External{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	case err != nil:
		return External{}, fmt.Errorf("federation: consuming ceremony: %w", err)
	case !ok(&cer):
		return External{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	}
	var data ceremonyData
	if err := json.Unmarshal(cer.Data, &data); err != nil {
		return External{}, fmt.Errorf("federation: decoding ceremony: %w", err)
	}
	p, found := f.byName[data.Provider]
	if !found {
		return External{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
	}
	return f.exchange(ctx, p, q, &data)
}

func (f *Federation) exchange(ctx context.Context, p Provider, q url.Values, data *ceremonyData) (External, error) {
	code := q.Get("code")
	switch {
	case q.Get("error") != "" || code == "":
		return External{}, auth.RejectFactor(ReasonProviderError)
	case q.Has("iss") && q.Get("iss") != p.Issuer():
		// RFC 9207: a response from another issuer is a mix-up attack.
		return External{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	ext, err := p.exchange(ctx, code, data.Verifier, data.Nonce)
	if err != nil {
		f.rt.Logger().LogAttrs(ctx, slog.LevelInfo, "federation: code exchange failed",
			slog.String("provider", p.Name()), slog.String("error", err.Error()))
		return External{}, auth.RejectFactor(ReasonProviderError)
	}
	if ext.Issuer != p.Issuer() || ext.Subject == "" || len(ext.Subject) > maxSubjectLen || !utf8.ValidString(ext.Subject) {
		return External{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	return ext, nil
}

// Unlink removes the identity with the given issuer and subject from the
// human behind who, whose session must have authenticated within
// [FreshFor] with a factor other than a federated sign-in.
//
// It returns [ErrLastSignInMethod] instead of removing the user's last
// way to sign in that the library knows about (identities, passkeys,
// recovery codes, and a usable password when the store is an
// auth.EmailStore), unless the OtherSignIn hook reports another. Two
// concurrent unlinks can both pass that check; it protects against
// mistakes, not against the account holder.
func (f *Federation) Unlink(ctx context.Context, who auth.Principal, issuer, subject string) error {
	if err := f.rt.Require(ctx, who, NeedUnlink); err != nil {
		return err
	}
	ids, err := f.ids.ListIdentities(ctx, who.User)
	if err != nil {
		return fmt.Errorf("federation: listing identities: %w", err)
	}
	var target *auth.IdentityRecord
	for i := range ids {
		if ids[i].Issuer == issuer && ids[i].Subject == subject {
			target = &ids[i]
		}
	}
	if target == nil {
		return auth.ErrNotFound
	}
	if len(ids) == 1 {
		if err := f.checkOtherSignIn(ctx, who.User); err != nil {
			return err
		}
	}
	ext := External{Provider: f.providerName(issuer), Issuer: issuer, Subject: subject}
	ev := auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventIdentityUnlinked, At: f.rt.Now(), User: who.User, Session: who.Session, Factor: f.factorID(&ext),
	}
	// End the sessions before the delete, so a failed delete leaves them
	// ended and a retry still finds the identity, and again after it, to
	// catch a sign-in that started a session in between.
	if err := f.endFederatedSessions(ctx, who); err != nil {
		return err
	}
	if err := f.ids.DeleteIdentity(ctx, who.User, issuer, subject, ev); err != nil {
		return fmt.Errorf("federation: unlinking identity: %w", err)
	}
	f.rt.Observe(ctx, ev)
	return f.endFederatedSessions(ctx, who)
}

// endFederatedSessions revokes the user's live human sessions that signed
// in through an external identity, except the caller's own. It's
// idempotent, so Unlink can run it before deleting the identity. Sessions
// don't record which identity started them, so unlinking one identity
// ends the sessions of every identity the user has linked.
func (f *Federation) endFederatedSessions(ctx context.Context, who auth.Principal) error {
	sessions, err := f.svc.Sessions(ctx, who.User)
	if err != nil {
		return fmt.Errorf("federation: listing sessions after unlinking: %w", err)
	}
	now := f.rt.Now()
	var errs []error
	for i := range sessions {
		s := &sessions[i]
		if s.ID == who.Session || s.Kind != auth.SessionHuman || !s.RevokedAt.IsZero() || !now.Before(s.ExpiresAt) ||
			!slices.Contains(s.Methods, auth.MethodFederated) {
			continue
		}
		// Keep going after a failure, so one session can't shield the rest.
		if err := f.svc.Revoke(ctx, s.ID); err != nil && !errors.Is(err, auth.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("federation: ending sessions before unlinking: %w", errors.Join(errs...))
	}
	return nil
}

// checkOtherSignIn returns ErrLastSignInMethod unless u can sign in
// without identities.
func (f *Federation) checkOtherSignIn(ctx context.Context, u auth.UserID) error {
	creds, err := f.factors.ListCredentials(ctx, u)
	if err != nil {
		return fmt.Errorf("federation: listing credentials: %w", err)
	}
	if len(creds) > 0 {
		return nil
	}
	codes, err := f.factors.CountRecoveryCodes(ctx, u)
	if err != nil {
		return fmt.Errorf("federation: counting recovery codes: %w", err)
	}
	if codes > 0 {
		return nil
	}
	if es, ok := f.factors.(auth.EmailStore); ok {
		switch pw, err := es.Password(ctx, u); {
		case err == nil && pw.Hash != auth.PasswordInvalid:
			return nil
		case err != nil && !errors.Is(err, auth.ErrNotFound):
			return fmt.Errorf("federation: reading the password: %w", err)
		}
	}
	if f.otherSignIn != nil {
		other, err := f.otherSignIn(ctx, u)
		if err != nil {
			return fmt.Errorf("federation: other sign-in hook: %w", err)
		}
		if other {
			return nil
		}
	}
	return ErrLastSignInMethod
}

// List returns the user's linked identities, oldest first.
func (f *Federation) List(ctx context.Context, u auth.UserID) ([]Identity, error) {
	recs, err := f.ids.ListIdentities(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("federation: listing identities: %w", err)
	}
	out := make([]Identity, 0, len(recs))
	for i := range recs {
		out = append(out, f.identity(&recs[i]))
	}
	return out, nil
}

func (f *Federation) identity(r *auth.IdentityRecord) Identity {
	return Identity{
		Provider: f.providerName(r.Issuer), Issuer: r.Issuer, Subject: r.Subject,
		CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt,
	}
}

func (f *Federation) providerName(issuer string) string {
	if p, ok := f.byIssuer[issuer]; ok {
		return p.Name()
	}
	return ""
}

func (f *Federation) proofFor(u auth.UserID, ext *External, now time.Time) auth.Proof {
	return auth.Proof{User: u, Method: auth.MethodFederated, Factor: f.factorID(ext), At: now}
}

// factorID names an identity in the audit log without revealing it:
// "federated:", the provider name, ":", and the [auth.Service.Pseudonym]
// of the issuer and subject under the key from [auth.WithAuditKey]. Without
// an audit key it returns "federated:" and the provider name, which names
// no identity at all.
//
// The label is for events and logs only. Nothing looks an identity up by
// it: the store keys identities by issuer and subject, so a change of key
// changes the label of every identity but leaves each one linked.
func (f *Federation) factorID(ext *External) string {
	if !f.svc.HasAuditKey() {
		return "federated:" + ext.Provider
	}
	return "federated:" + ext.Provider + ":" + f.svc.Pseudonym("federated-factor", []byte(ext.Issuer), []byte(ext.Subject))
}

// ceremonyID is the store key for a state: its SHA-256, so a leaked
// ceremony table doesn't reveal live states.
func ceremonyID(state string) [32]byte { return sha256.Sum256([]byte(state)) }

func randomString() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("federation: generating a random value: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
