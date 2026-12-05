package password

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/emailcode"
)

// Store is what the package needs from a store: factors, for codes and
// for knowing whether an account is strong, and addresses and passwords.
type Store interface {
	auth.FactorStore
	auth.EmailStore
}

// Verification says when a sign-up's address must be confirmed.
type Verification uint8

const (
	// VerifyFirst creates no account until the mailbox is confirmed. It is
	// the zero value, so the default is strict.
	VerifyFirst Verification = iota
	// VerifyLater creates the account at sign-up, with an unverified
	// address that can sign in at once. A sign-in after a sign-up then
	// shows whether the sign-up created the account: see the package's
	// design document.
	VerifyLater
)

// BreachOutage says what to do when the breached-password check fails.
type BreachOutage uint8

const (
	// AcceptOnOutage accepts the password and logs a warning. It is the
	// zero value.
	AcceptOnOutage BreachOutage = iota
	// RefuseOnOutage returns a server error.
	RefuseOnOutage
)

// NewUserFunc creates the account for a sign-up and returns its user. It
// has the contract of federation.SignUpFunc: return only an account
// created in this call, never an existing one, and return an empty user
// to refuse, for example without an invitation.
type NewUserFunc func(ctx context.Context, n NewUser) (auth.UserID, error)

// NewUser describes a sign-up for [NewUserFunc].
type NewUser struct {
	// Address is the address as the person entered it.
	Address string
	// Key is the normalized address.
	Key string
	// Verified is true when the mailbox is confirmed already.
	Verified bool
	// State is SignUpInput.State.
	State []byte
}

// ContextFunc returns more words that don't count toward a password's
// minimum length for one person, for example their name. u is empty at
// sign-up.
type ContextFunc func(ctx context.Context, address string, u auth.UserID) ([]string, error)

// BreachChecker reports whether a password appears in known breaches. The
// pwned subpackage provides one.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// Config configures [New].
type Config struct {
	// Mailer sends the messages. It is required.
	Mailer Mailer
	// NewUser creates accounts. When it is nil, sign-up is closed.
	NewUser NewUserFunc
	// Verification is VerifyFirst, the default, or VerifyLater.
	Verification Verification
	// MinLength is the shortest password, in characters: 15 by default,
	// and never less than 8.
	MinLength int
	// MaxLength is the longest password, in characters: 256 by default,
	// from 64 to 1,024.
	MaxLength int
	// ContextWords don't count toward MinLength, for example the
	// service's name. The address and its local part never count either.
	ContextWords []string
	// Context returns more such words for one person.
	Context ContextFunc
	// Breached, when set, refuses passwords it reports. It makes a
	// network call for each password set.
	Breached BreachChecker
	// BreachOutage is AcceptOnOutage, the default, or RefuseOnOutage.
	BreachOutage BreachOutage
	// Params are the Argon2id parameters; zero means DefaultParams.
	Params Params
	// AcceptBcrypt verifies bcrypt hashes imported from another product,
	// with a cost from 10 to 14, and replaces each with Argon2id on the
	// first correct password. It is off by default; with it off, a stored
	// bcrypt hash is a server error and is never computed. The library
	// never creates a bcrypt hash.
	AcceptBcrypt bool
	// MaxHashes is how many Argon2 or bcrypt computations run at once, so
	// memory use stays at most MaxHashes × Params.Memory. The default is
	// GOMAXPROCS, and at least 2.
	MaxHashes int
	// ConfirmTTL is how long a code that confirms an address works: for a
	// sign-up, an added password, an address change, and a verify message.
	// It is 24 hours by default, from 1 minute to 72 hours. Confirming an
	// address never starts a session or returns a proof, so it can outlive
	// the 10-minute limit on authentication codes.
	ConfirmTTL time.Duration
	// ResetTTL is how long a password reset code works: 10 minutes by
	// default, from 1 to 10 minutes. A reset proves possession of the
	// mailbox to set a credential, so ASVS 6.5.5 caps it at 10 minutes.
	ResetTTL time.Duration
	// Links, when set, puts a link to the application's page in every
	// message that carries a code, as Message.Link.
	Links Links
}

// Links are the pages that open the links in messages. Each is an
// absolute http or https URL without a fragment; the library appends
// "#code=" and the link code, so browsers never send the code to a server
// or in Referer. The page must change nothing when it loads: it shows a
// button that posts the code. authroutes serves such pages.
type Links struct {
	// Confirm opens codes that confirm an address.
	Confirm string
	// Reset opens password reset codes.
	Reset string
}

// Defaults and limits of the code lifetimes.
const (
	DefaultConfirmTTL = 24 * time.Hour
	MaxConfirmTTL     = emailcode.MaxTTL
	DefaultResetTTL   = emailcode.MaxProofTTL
	MaxResetTTL       = emailcode.MaxProofTTL
)

// FreshFor is how recent a session's proof must be to change a password
// or an address.
const FreshFor = 10 * time.Minute

// Needs of the package's operations. auth.WithNeeds tightens them by
// Action.
var (
	NeedChange      = auth.Need{Action: "password.change", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedAdd         = auth.Need{Action: "password.add", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedRemove      = auth.Need{Action: "password.remove", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
	NeedChangeEmail = auth.Need{Action: "password.change_email", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true, HoldAfterRecovery: true}
	NeedResend      = auth.Need{Action: "password.resend", Assurance: auth.AssuranceRecovering, Human: true}
)

// Limiter actions.
const (
	ActionSignUp      = "password.sign_up"
	ActionConfirm     = "password.confirm"
	ActionSignIn      = "password.sign_in"
	ActionVerify      = "password.verify"
	ActionChange      = "password.change"
	ActionForgot      = "password.forgot"
	ActionReset       = "password.reset"
	ActionAdd         = "password.add"
	ActionChangeEmail = "password.change_email"
	ActionResend      = "password.resend"
)

// Kinds of the codes that [Passwords.Confirm] redeems, in
// Confirmation.Kind.
const (
	KindVerify      = "password.verify"
	KindSignUp      = "password.sign_up"
	KindAdd         = "password.add"
	KindChangeEmail = "password.change_email"
)

// Kinds of the package's other ceremonies.
const (
	kindReset  = "password.reset"
	kindDecoy  = "password.decoy"
	kindDevice = "password.device"
)

// deviceTTL is how long a known-device token lives.
const deviceTTL = 90 * 24 * time.Hour

// maxState is the most SignUpInput.State holds, in bytes.
const maxState = 4096

// Passwords signs people in with an email address and a password. It is
// safe for concurrent use.
type Passwords struct {
	svc    *auth.Service
	rt     auth.Runtime
	store  Store
	cfg    Config
	policy policy
	params Params
	hashes chan struct{} // a semaphore of MaxHashes slots
	dummy  phc
	// codeParams hash typed codes; zero means emailcode.DefaultParams.
	codeParams emailcode.Params
	log        *slog.Logger
	// computed counts Argon2 computations, for tests of equal work.
	computed atomic.Int64
}

// New returns a Passwords. It returns [ErrConfig] for a nil service,
// store, or mailer; for settings outside their ranges; for Params below
// the OWASP minimum; for a service without a limiter, because password
// guessing must be throttled; and for [DevMailer] on a service without
// auth.WithDevTools.
func New(svc *auth.Service, store Store, cfg Config) (*Passwords, error) {
	if svc == nil || store == nil || cfg.Mailer == nil {
		return nil, fmt.Errorf("%w: nil service or store, or no Config.Mailer", ErrConfig)
	}
	rt := svc.Runtime()
	if !rt.HasLimiter() {
		return nil, fmt.Errorf("%w: the service has no limiter; add one with auth.WithLimiter", ErrConfig)
	}
	if !svc.HasAuditKey() {
		return nil, fmt.Errorf("%w: the service has no audit key; add one with auth.WithAuditKey and at least 32 random bytes, so audit labels and rate-limit keys don't reveal addresses", ErrConfig)
	}
	if _, dev := cfg.Mailer.(*devMailer); dev && !rt.DevTools() {
		return nil, fmt.Errorf("%w: DevMailer needs a service with auth.WithDevTools", ErrConfig)
	}
	if err := applyDefaults(&cfg); err != nil {
		return nil, err
	}
	p := &Passwords{
		svc: svc, rt: rt, store: store, cfg: cfg, params: cfg.Params, log: rt.Logger(),
		hashes: make(chan struct{}, cfg.MaxHashes),
		policy: policy{min: cfg.MinLength, max: cfg.MaxLength},
	}
	for _, w := range cfg.ContextWords {
		p.policy.words = append(p.policy.words, contextWord(w))
	}
	if err := p.makeDummy(); err != nil {
		return nil, err
	}
	return p, nil
}

func applyDefaults(cfg *Config) error {
	if cfg.MinLength == 0 {
		cfg.MinLength = DefaultMinLength
	}
	if cfg.MaxLength == 0 {
		cfg.MaxLength = DefaultMaxLength
	}
	if cfg.Params == (Params{}) {
		cfg.Params = DefaultParams()
	}
	if cfg.MaxHashes == 0 {
		cfg.MaxHashes = max(runtime.GOMAXPROCS(0), 2)
	}
	if cfg.ConfirmTTL == 0 {
		cfg.ConfirmTTL = DefaultConfirmTTL
	}
	if cfg.ResetTTL == 0 {
		cfg.ResetTTL = DefaultResetTTL
	}
	switch {
	case cfg.MinLength < minMinLength:
		return fmt.Errorf("%w: MinLength %d is below %d", ErrConfig, cfg.MinLength, minMinLength)
	case cfg.MaxLength < minMaxLength || cfg.MaxLength > maxMaxLength:
		return fmt.Errorf("%w: MaxLength %d must be from %d to %d", ErrConfig, cfg.MaxLength, minMaxLength, maxMaxLength)
	case cfg.MinLength > cfg.MaxLength:
		return fmt.Errorf("%w: MinLength is above MaxLength", ErrConfig)
	case cfg.MaxHashes < 1:
		return fmt.Errorf("%w: MaxHashes must be positive", ErrConfig)
	case cfg.Verification > VerifyLater || cfg.BreachOutage > RefuseOnOutage:
		return fmt.Errorf("%w: unknown Verification or BreachOutage", ErrConfig)
	}
	if err := cfg.validateCodes(); err != nil {
		return err
	}
	return cfg.Params.validate()
}

// validateCodes checks the code lifetimes and the links.
func (cfg *Config) validateCodes() error {
	switch {
	case cfg.ConfirmTTL < time.Minute || cfg.ConfirmTTL > MaxConfirmTTL:
		return fmt.Errorf("%w: ConfirmTTL must be from 1 minute to 72 hours", ErrConfig)
	case cfg.ResetTTL < time.Minute || cfg.ResetTTL > MaxResetTTL:
		return fmt.Errorf("%w: ResetTTL must be from 1 to 10 minutes", ErrConfig)
	}
	return cfg.Links.validate()
}

func (l Links) validate() error {
	for _, raw := range []string{l.Confirm, l.Reset} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" || strings.Contains(raw, "#") {
			return fmt.Errorf("%w: Links must be absolute http or https URLs without a fragment", ErrConfig)
		}
	}
	return nil
}

// ConfirmTTL returns how long a code that confirms an address works.
func (p *Passwords) ConfirmTTL() time.Duration { return p.cfg.ConfirmTTL }

// ResetTTL returns how long a password reset code works.
func (p *Passwords) ResetTTL() time.Duration { return p.cfg.ResetTTL }

// makeDummy hashes 32 random bytes with the current parameters, so an
// attempt without a usable password costs the same computation.
func (p *Passwords) makeDummy() error {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return fmt.Errorf("password: reading randomness: %w", err)
	}
	s, err := hashPassword(p.params, hex.EncodeToString(random))
	if err != nil {
		return err
	}
	p.dummy, err = parsePHC(s)
	return err
}

// hash hashes a policy-checked password within the bound on concurrent
// hashing.
func (p *Passwords) hash(ctx context.Context, password string) (string, error) {
	if err := p.acquire(ctx); err != nil {
		return "", err
	}
	defer p.release()
	p.computed.Add(1)
	return hashPassword(p.params, password)
}

// matches checks password against h within the bound on concurrent
// hashing.
func (p *Passwords) matches(ctx context.Context, h phc, password string) (bool, error) {
	return p.verify(ctx, h, password, "")
}

// verify checks a typed password against v within the bound on
// concurrent hashing, given its NFC form and the bytes as typed.
func (p *Passwords) verify(ctx context.Context, v verifier, normalized, typed string) (bool, error) {
	if err := p.acquire(ctx); err != nil {
		return false, err
	}
	defer p.release()
	ok, n := v.verify(normalized, typed)
	p.computed.Add(n)
	return ok, nil
}

func (p *Passwords) acquire(ctx context.Context) error {
	select {
	case p.hashes <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("password: waiting to hash: %w", context.Cause(ctx))
	}
}

func (p *Passwords) release() { <-p.hashes }

// stored returns the hash to verify against for a stored password, and
// whether it is the account's own. A missing or invalidated password
// returns the dummy hash. A stored string that doesn't parse, or a bcrypt
// hash while Config.AcceptBcrypt is off, is a server error, logged and
// never computed.
func (p *Passwords) stored(ctx context.Context, pw auth.PasswordRecord) (verifier, bool, error) {
	if pw.Hash == "" || pw.Hash == auth.PasswordInvalid {
		return p.dummy, false, nil
	}
	v, err := parseStored(pw.Hash, p.cfg.AcceptBcrypt)
	switch {
	case errors.Is(err, errBcryptOff):
		p.log.LogAttrs(ctx, slog.LevelError, "a stored password hash is bcrypt, and Config.AcceptBcrypt is off", slog.String("user", string(pw.User)))
		return nil, false, fmt.Errorf("password: the stored hash of user %s: %w", pw.User, err)
	case err != nil:
		p.log.LogAttrs(ctx, slog.LevelError, "a stored password hash doesn't parse", slog.String("user", string(pw.User)))
		return nil, false, fmt.Errorf("password: the stored hash of user %s: %w", pw.User, err)
	}
	return v, true, nil
}

// rehash hashes password, in NFC, again when v isn't current: an Argon2id
// hash with parameters other than Params, or a bcrypt hash. It compares
// and swaps on old, and keeps the password's version. A failure is
// logged and doesn't fail the caller.
func (p *Passwords) rehash(ctx context.Context, u auth.UserID, old string, v verifier, password string) {
	if v.current(p.params) {
		return
	}
	next, err := p.hash(ctx, password)
	if err == nil {
		err = p.store.RehashPassword(ctx, u, old, next)
	}
	if err != nil {
		p.log.LogAttrs(ctx, slog.LevelWarn, "rehashing a password failed", slog.String("user", string(u)), slog.String("error", err.Error()))
	}
}

// checkNew applies the policy to a new password for the address key and
// user u, which may be empty, and returns the NFC form to hash. The local
// rules run before the breached-password check.
func (p *Passwords) checkNew(ctx context.Context, password, key, address string, u auth.UserID) (string, error) {
	n, err := p.checkLocal(ctx, password, key, address, u)
	if err != nil {
		return "", err
	}
	return n, p.checkBreached(ctx, n)
}

// checkLocal applies the local rules of the policy to a new password for
// the address key and user u, which may be empty, and returns the NFC form
// to hash.
func (p *Passwords) checkLocal(ctx context.Context, password, key, address string, u auth.UserID) (string, error) {
	var words []string
	if key != "" {
		words = addressWords(key)
	}
	if p.cfg.Context != nil {
		more, err := p.cfg.Context(ctx, address, u)
		if err != nil {
			return "", fmt.Errorf("password: the context words hook: %w", err)
		}
		words = append(words, more...)
	}
	return p.policy.check(password, words...)
}

func (p *Passwords) checkBreached(ctx context.Context, password string) error {
	if p.cfg.Breached == nil {
		return nil
	}
	breached, err := p.cfg.Breached.Breached(ctx, password)
	switch {
	case err != nil && p.cfg.BreachOutage == RefuseOnOutage:
		return fmt.Errorf("password: the breached-password check failed: %w", err)
	case err != nil:
		p.log.LogAttrs(ctx, slog.LevelWarn, "the breached-password check failed; accepting the password", slog.String("error", err.Error()))
		return nil
	case breached:
		return &PolicyError{Rule: RuleBreached, MinLength: p.policy.min, MaxLength: p.policy.max}
	}
	return nil
}

// targetKey is the key of the per-target limit for address key, and for
// device, the device token's hash, when it isn't nil. It is a pseudonym
// under the Service's audit key, so it doesn't reveal whether the address
// has an account, and a limiter backend such as Redis never holds a value
// that names an address.
func (p *Passwords) targetKey(key string, device []byte) string {
	if device == nil {
		return p.svc.Pseudonym("password-target", []byte(key))
	}
	return p.svc.Pseudonym("password-target-device", []byte(key), device)
}

// codeData is the JSON a code carries.
type codeData struct {
	Key         string `json:"key,omitempty"`
	Address     string `json:"address,omitempty"`
	Hash        string `json:"hash,omitempty"`
	State       []byte `json:"state,omitempty"`
	Version     int64  `json:"version,omitempty"`
	Old         string `json:"old,omitempty"`
	OldAddress  string `json:"old_address,omitempty"`
	OldVerified bool   `json:"old_verified,omitempty"`
}

// codes is what issue stored: the link code, the typed code, and the link.
type codes struct {
	token, code, link Secret
	expires           time.Time
	ttl               time.Duration
}

// message returns a message of kind that carries c.
func (c codes) message(kind MessageKind, to string, u auth.UserID) Message {
	return Message{Kind: kind, To: to, User: u, Token: c.token, Code: c.code, Link: c.link, ExpiresAt: c.expires, ttl: c.ttl}
}

// issue stores a code of kind for u and returns it. With device set, it
// adds a typed code that works only on that device, which costs one
// Argon2id computation within the bound on concurrent hashing.
func (p *Passwords) issue(ctx context.Context, kind string, u auth.UserID, binding, device string, data *codeData) (codes, error) {
	var raw []byte
	if data != nil {
		var err error
		if raw, err = json.Marshal(data); err != nil {
			return codes{}, fmt.Errorf("password: encoding a code: %w", err)
		}
	}
	ttl, link := p.cfg.ConfirmTTL, p.cfg.Links.Confirm
	if kind == kindReset {
		ttl, link = p.cfg.ResetTTL, p.cfg.Links.Reset
	}
	return p.issueTTL(ctx, emailcode.Spec{
		Kind: kind, User: u, Binding: binding, Data: raw, TTL: ttl, Proves: kind == kindReset,
		Device: device, Params: p.codeParams,
	}, link)
}

func (p *Passwords) issueTTL(ctx context.Context, s emailcode.Spec, link string) (codes, error) {
	if s.Device != "" {
		if err := p.acquire(ctx); err != nil {
			return codes{}, err
		}
		defer p.release()
		p.computed.Add(1)
	}
	out, err := emailcode.Issue(ctx, p.rt, p.store, s)
	if err != nil {
		return codes{}, err
	}
	c := codes{token: Secret{s: out.Token}, code: Secret{s: out.Code}, expires: out.ExpiresAt, ttl: s.TTL}
	if link != "" {
		c.link = Secret{s: link + "#code=" + out.Token}
	}
	return c, nil
}

// decoy stores a ceremony that nothing redeems, so every path writes the
// same: with device set, a typed code too. flow is the kind of the code
// the path would have issued, which sets the decoy's lifetime.
func (p *Passwords) decoy(ctx context.Context, flow, device string) error {
	ttl := p.cfg.ConfirmTTL
	if flow == kindReset {
		ttl = p.cfg.ResetTTL
	}
	_, err := p.issueTTL(ctx, emailcode.Spec{Kind: kindDecoy, TTL: min(ttl, emailcode.MaxProofTTL), Device: device, Params: p.codeParams}, "")
	return err
}

// peekTyped finds the code that a typed code on device came with, within
// the limit for the device and the bound on concurrent hashing.
func (p *Passwords) peekTyped(ctx context.Context, action, typed, device string, kinds ...string) (emailcode.Code, error) {
	if err := p.rt.AllowTarget(ctx, action, deviceTarget(device)); err != nil {
		return emailcode.Code{}, err
	}
	if err := p.acquire(ctx); err != nil {
		return emailcode.Code{}, err
	}
	defer p.release()
	p.computed.Add(1)
	return emailcode.PeekTyped(ctx, p.rt, p.store, typed, device, kinds...)
}

// bindingDevice is the typed-code device of a browser binding, such as
// the sign-up or reset cookie, or empty without one.
func bindingDevice(binding string) string {
	if binding == "" {
		return ""
	}
	return "binding\x00" + binding
}

// sessionDevice is the typed-code device of a signed-in session.
func sessionDevice(who auth.Principal) string {
	if who.Session == "" {
		return ""
	}
	return "session\x00" + string(who.Session)
}

// deviceTarget is the key of the per-target limit on typed guesses from
// a device.
func deviceTarget(device string) string {
	h := sha256.Sum256([]byte("password device\x00" + device))
	return hex.EncodeToString(h[:16])
}

func decode(c *emailcode.Code) (codeData, error) {
	var d codeData
	if len(c.Data) == 0 {
		return d, nil
	}
	if err := json.Unmarshal(c.Data, &d); err != nil {
		return d, fmt.Errorf("password: decoding a code: %w", err)
	}
	return d, nil
}

// send calls the mailer. An error never changes the caller's answer: it
// is logged, so a mail outage can't reveal which addresses get mail.
func (p *Passwords) send(ctx context.Context, m Message) {
	if err := p.cfg.Mailer.Send(ctx, m); err != nil {
		p.log.LogAttrs(ctx, slog.LevelError, "the mailer failed", slog.String("kind", string(m.Kind)),
			slog.String("user", string(m.User)), slog.String("error", err.Error()))
	}
}

// event returns an event of kind for u in this request.
func (p *Passwords) event(ctx context.Context, kind auth.EventKind, u auth.UserID, factor string) auth.Event {
	return auth.Event{
		Kind: kind, At: p.rt.Now(), User: u, Factor: factor,
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
	}
}

// observe passes events the store recorded to the observer.
func (p *Passwords) observe(ctx context.Context, evs ...auth.Event) {
	for i := range evs {
		p.rt.Observe(ctx, evs[i])
	}
}

// humanOf reports whether who is a signed-in human session of u.
func humanOf(who auth.Principal, u auth.UserID) bool {
	return u != "" && who.User == u && who.Session != "" && !who.IsAgent() &&
		(who.Kind == 0 || who.Kind == auth.SessionHuman)
}

// requireHuman returns auth.ErrInvalidInput unless who is a signed-in
// human session.
func requireHuman(who auth.Principal) error {
	if !humanOf(who, who.User) {
		return fmt.Errorf("%w: a signed-in human session is required", auth.ErrInvalidInput)
	}
	return nil
}

// Status describes a user's address and password, for a settings page.
type Status struct {
	// Address is the address as the person entered it, or empty.
	Address  string `json:"address"`
	Verified bool   `json:"verified"`
	// Password is true when the account has a usable password.
	Password  bool      `json:"password"`
	ChangedAt time.Time `json:"changed_at"`
}

// Status returns u's address and whether u has a usable password.
func (p *Passwords) Status(ctx context.Context, u auth.UserID) (Status, error) {
	var st Status
	r, err := p.store.EmailByUser(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
	case err != nil:
		return Status{}, fmt.Errorf("password: reading the address: %w", err)
	default:
		st.Address, st.Verified = r.Address, r.Verified()
	}
	pw, err := p.store.Password(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
	case err != nil:
		return Status{}, fmt.Errorf("password: reading the password: %w", err)
	default:
		st.Password, st.ChangedAt = pw.Hash != auth.PasswordInvalid, pw.ChangedAt
	}
	return st, nil
}
