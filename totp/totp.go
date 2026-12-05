// Package totp adds time-based one-time passwords (RFC 6238) as a second
// factor.
//
// TOTP is a second factor only: [TOTP.Verify] needs a fresh proof from
// another factor, and [TOTP.VerifySession] needs an existing session, so
// there is no way to sign in with a code alone. That also means attempts
// to guess codes come after a first factor, which is why only TOTP, and no
// factor before sign-in, locks after too many failures.
//
// Codes use SHA-1, 6 digits, and 30-second steps, which every authenticator
// app supports, with a 160-bit secret. Each code works once: the store
// accepts a step only if it is newer than the last one used. Codes for the
// current step and the previous one are accepted, so a code works for at
// most 60 seconds; this is a deliberate deviation from OWASP ASVS 5.0
// requirement 6.5.5 (30 seconds), for clock drift. Set Options.Strict to
// accept only the current step.
//
// Secrets are sealed with AES-256-GCM under the application's key ring and
// bound to their user, so a sealed secret can't be moved to another
// account. After a key rotation, each secret is resealed under the new
// primary key the next time a code verifies.
package totp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 uses HMAC-SHA-1, which remains secure as a MAC
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/seal"
)

// Keyring holds the keys that seal TOTP secrets. Every key must be 32
// random bytes. To rotate, add a new key and make it primary; keep the old
// key until every secret has been resealed.
type Keyring = seal.Keyring

// Parameters every code uses.
const (
	Digits     = 6
	Period     = 30 * time.Second
	SecretSize = 20 // 160 bits
)

// MaxFailures is how many consecutive wrong codes lock the factor. A locked
// factor is cleared by enrolling again from a session that used another
// factor.
const MaxFailures = 100

// FreshFor is how recently a session must have authenticated to enroll or
// remove TOTP.
const FreshFor = 10 * time.Minute

// Needs that [TOTP.Enroll] and [TOTP.Remove] check. auth.WithNeeds
// tightens them by Action.
var (
	NeedEnroll = auth.Need{Action: "totp.enroll", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
	NeedRemove = auth.Need{Action: "totp.remove", Assurance: auth.AssuranceSingle, Within: FreshFor, Human: true}
)

// ActionVerify is the limiter action for code checks.
const ActionVerify = "totp.verify"

const factorName = "totp"

// Options configures [TOTP].
type Options struct {
	// Strict accepts only the current step, so a code works for at most 30
	// seconds.
	Strict bool
}

// TOTP enrolls and verifies TOTP factors. It is safe for concurrent use.
type TOTP struct {
	rt    auth.Runtime
	store auth.FactorStore
	keys  Keyring
	opts  Options
}

// New returns a TOTP that stores factors in store, seals secrets with keys,
// and uses svc's clock, limiter, and logger.
func New(svc *auth.Service, store auth.FactorStore, keys Keyring, opts Options) (*TOTP, error) {
	if svc == nil || store == nil {
		return nil, errors.New("totp: nil service or store")
	}
	if err := keys.Validate(); err != nil {
		return nil, fmt.Errorf("totp: %w", err)
	}
	return &TOTP{rt: svc.Runtime(), store: store, keys: keys, opts: opts}, nil
}

// Enroll starts enrolling TOTP for the human behind who, whose session must
// have authenticated within [FreshFor]. It returns an otpauth:// URI to show
// as a QR code. The factor stays unconfirmed until [TOTP.Confirm] sees a
// correct code. Enrolling again replaces an unconfirmed or locked factor,
// but not a working one: remove it first.
func (t *TOTP) Enroll(ctx context.Context, who auth.Principal, issuer, account string) (string, error) {
	now := t.rt.Now()
	if err := t.rt.Require(ctx, who, NeedEnroll); err != nil {
		return "", err
	}
	if issuer == "" || account == "" {
		return "", fmt.Errorf("%w: issuer and account are required", auth.ErrInvalidInput)
	}
	secret := make([]byte, SecretSize)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("totp: generating secret: %w", err)
	}
	sealed, err := t.keys.Seal(secret, aad(who.User))
	if err != nil {
		return "", fmt.Errorf("totp: sealing secret: %w", err)
	}
	if err := t.store.PutTOTP(ctx, auth.TOTPRecord{User: who.User, Sealed: sealed, CreatedAt: now}); err != nil {
		if errors.Is(err, auth.ErrFactorExists) {
			return "", auth.ErrFactorExists
		}
		return "", fmt.Errorf("totp: storing factor: %w", err)
	}
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(Digits))
	q.Set("period", strconv.Itoa(int(Period.Seconds())))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: q.Encode()}
	return u.String(), nil
}

// Confirm finishes enrolment with the first code from the user's app,
// records totp_enrolled, and returns a TOTP proof: pass it to
// auth.Service.StepUp, so finishing enrolment also counts as a step-up.
func (t *TOTP) Confirm(ctx context.Context, who auth.Principal, code string) (auth.Proof, error) {
	if who.IsAgent() || who.User == "" {
		return auth.Proof{}, fmt.Errorf("%w: TOTP needs a human session", auth.ErrInvalidInput)
	}
	rec, err := t.store.TOTP(ctx, who.User)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	case err != nil:
		return auth.Proof{}, fmt.Errorf("totp: reading factor: %w", err)
	case !rec.ConfirmedAt.IsZero():
		return auth.Proof{}, auth.ErrFactorExists
	}
	ev := &auth.Event{
		Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx),
		Kind: auth.EventTOTPEnrolled, At: t.rt.Now(), User: who.User, Session: who.Session, Factor: factorName,
	}
	return t.check(ctx, who.User, code, &rec, ev)
}

// Verify checks a code as the second factor after first, a proof from
// another factor that is at most auth.MaxProofAge old, and returns a TOTP
// proof. Pass both proofs to auth.Service.StartSession. Any failure returns
// [auth.ErrFactorRejected].
func (t *TOTP) Verify(ctx context.Context, first auth.Proof, code string) (auth.Proof, error) {
	now := t.rt.Now()
	if first.User == "" || first.Method == "" || first.Method == auth.MethodTOTP ||
		first.At.After(now) || now.Sub(first.At) > auth.MaxProofAge {
		return auth.Proof{}, fmt.Errorf("%w: TOTP needs a fresh proof from another factor", auth.ErrInvalidInput)
	}
	return t.verify(ctx, first.User, code)
}

// VerifySession checks a code for the human behind who, for example to step
// up a session, and returns a TOTP proof for auth.Service.StepUp.
func (t *TOTP) VerifySession(ctx context.Context, who auth.Principal, code string) (auth.Proof, error) {
	if who.IsAgent() || who.User == "" {
		return auth.Proof{}, fmt.Errorf("%w: TOTP needs a human session", auth.ErrInvalidInput)
	}
	return t.verify(ctx, who.User, code)
}

func (t *TOTP) verify(ctx context.Context, user auth.UserID, code string) (auth.Proof, error) {
	rec, err := t.store.TOTP(ctx, user)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	case err != nil:
		return auth.Proof{}, fmt.Errorf("totp: reading factor: %w", err)
	case rec.ConfirmedAt.IsZero():
		return auth.Proof{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	return t.check(ctx, user, code, &rec, nil)
}

// check verifies code against rec and records the result.
func (t *TOTP) check(ctx context.Context, user auth.UserID, code string, rec *auth.TOTPRecord, ev *auth.Event) (auth.Proof, error) {
	if err := t.rt.Allow(ctx, ActionVerify, user); err != nil {
		return auth.Proof{}, err
	}
	proof, err := t.match(ctx, user, code, rec, ev)
	t.rt.Report(ctx, ActionVerify, user, err)
	return proof, err
}

func (t *TOTP) match(ctx context.Context, user auth.UserID, code string, rec *auth.TOTPRecord, ev *auth.Event) (auth.Proof, error) {
	if !rec.DisabledAt.IsZero() {
		return auth.Proof{}, lockedErr()
	}
	secret, keyID, err := t.keys.Open(rec.Sealed, aad(user))
	if err != nil {
		// A secret that doesn't open was moved, tampered with, or sealed
		// under a key that's gone: a server-side problem, not a bad code.
		return auth.Proof{}, fmt.Errorf("totp: opening secret: %w", err)
	}
	now := t.rt.Now()
	step, ok := t.find(secret, code, rec.LastStep, now)
	if !ok {
		if t.reused(secret, code, rec.LastStep, now) {
			// The person typed the code they just used: tell them to wait
			// for the next one, and don't count it toward the lockout.
			return auth.Proof{}, reusedCode(now)
		}
		return auth.Proof{}, t.fail(ctx, user, now)
	}
	var reseal []byte
	if keyID != t.keys.Primary {
		if reseal, err = t.keys.Seal(secret, aad(user)); err != nil {
			return auth.Proof{}, fmt.Errorf("totp: resealing secret: %w", err)
		}
	}
	switch err := t.store.AdvanceTOTP(ctx, user, step, now, reseal, ev); {
	case errors.Is(err, auth.ErrConflict):
		// Another request used this step first.
		return auth.Proof{}, reusedCode(now)
	case err != nil:
		return auth.Proof{}, fmt.Errorf("totp: recording code: %w", err)
	}
	if ev != nil {
		t.rt.Observe(ctx, *ev)
	}
	return auth.Proof{User: user, Method: auth.MethodTOTP, Factor: factorName, At: now}, nil
}

// find returns the newest acceptable step that code matches and that is
// newer than lastStep.
func (t *TOTP) find(secret []byte, code string, lastStep int64, now time.Time) (int64, bool) {
	if len(code) != Digits {
		return 0, false
	}
	current := now.Unix() / int64(Period.Seconds())
	steps := []int64{current, current - 1}
	if t.opts.Strict {
		steps = steps[:1]
	}
	for _, s := range steps {
		if s > lastStep && subtle.ConstantTimeCompare([]byte(hotp(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

func (t *TOTP) fail(ctx context.Context, user auth.UserID, now time.Time) error {
	lock := auth.Event{Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), Kind: auth.EventTOTPLocked, At: now, User: user, Factor: factorName}
	_, locked, err := t.store.FailTOTP(ctx, user, MaxFailures, now, lock)
	if err != nil {
		return fmt.Errorf("totp: counting failure: %w", err)
	}
	if locked {
		t.rt.Observe(ctx, lock)
		return lockedErr()
	}
	return auth.RejectFactor(auth.ReasonFactorInvalid)
}

// reused reports whether code matches a step at or before lastStep that
// is still inside the acceptance window: a code already used.
func (t *TOTP) reused(secret []byte, code string, lastStep int64, now time.Time) bool {
	if len(code) != Digits {
		return false
	}
	current := now.Unix() / int64(Period.Seconds())
	for s := current; s >= current-1 && s <= lastStep; s-- {
		if subtle.ConstantTimeCompare([]byte(hotp(secret, s)), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// reusedCode is the hint for a code that was already used.
func reusedCode(now time.Time) error {
	period := int64(Period.Seconds())
	wait := int(period - now.Unix()%period)
	return auth.HintFactor(auth.ReasonCodeReused, auth.Problem{
		Status: 401, Code: auth.CodeCodeReused, Title: "That code was already used", RetryAfter: wait,
		Fix: fmt.Sprintf("Wait for the next code in your authenticator app (%d seconds), then enter it.", wait),
	})
}

// lockedErr is the hint for a TOTP factor locked after too many failures.
func lockedErr() error {
	return auth.HintFactor(auth.ReasonFactorLocked, auth.Problem{
		Status: 403, Code: auth.CodeFactorLocked, Title: "Authenticator app locked",
		Detail: fmt.Sprintf("Too many wrong codes, %d in a row, locked the authenticator app.", MaxFailures),
		Fix:    "Use a passkey or a recovery code instead, then set up the authenticator app again.",
	})
}

// Status describes a user's TOTP factor.
type Status struct {
	// Enrolled is true when the user has a TOTP factor, confirmed or not.
	Enrolled bool
	// Confirmed is true once the first code was accepted.
	Confirmed bool
	// Locked is true after too many failures; enrolling again clears it.
	Locked bool
	// Since is when the factor was enrolled.
	Since time.Time
}

// Status reports u's TOTP factor, for an account's security page.
func (t *TOTP) Status(ctx context.Context, u auth.UserID) (Status, error) {
	rec, err := t.store.TOTP(ctx, u)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return Status{}, nil
	case err != nil:
		return Status{}, fmt.Errorf("totp: reading factor: %w", err)
	}
	return Status{Enrolled: true, Confirmed: !rec.ConfirmedAt.IsZero(), Locked: !rec.DisabledAt.IsZero(), Since: rec.CreatedAt}, nil
}

// Remove deletes the TOTP factor of the human behind who, whose session
// must have authenticated within [FreshFor].
func (t *TOTP) Remove(ctx context.Context, who auth.Principal) error {
	now := t.rt.Now()
	if err := t.rt.Require(ctx, who, NeedRemove); err != nil {
		return err
	}
	ev := auth.Event{Client: auth.ClientFrom(ctx), Actor: auth.ActorFrom(ctx), Kind: auth.EventTOTPRemoved, At: now, User: who.User, Session: who.Session, Factor: factorName}
	if err := t.store.DeleteTOTP(ctx, who.User, ev); err != nil {
		return fmt.Errorf("totp: removing factor: %w", err)
	}
	t.rt.Observe(ctx, ev)
	return nil
}

// hotp returns the RFC 4226 code for counter.
func hotp(secret []byte, counter int64) string {
	mac := hmac.New(sha1.New, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter)) //nolint:gosec // G115: steps are positive Unix times
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, bin%1_000_000)
}

// OpenSecret opens a sealed secret of user u, for an export. It returns
// the raw secret, which an export writes only into an encrypted file.
func OpenSecret(keys Keyring, u auth.UserID, sealed []byte) ([]byte, error) {
	secret, _, err := keys.Open(sealed, aad(u))
	if err != nil {
		return nil, fmt.Errorf("totp: opening secret: %w", err)
	}
	return secret, nil
}

// SealSecret seals secret under the primary key of keys, bound to user u,
// as [TOTP.Enroll] does, for an import. The secret must be [SecretSize]
// bytes.
func SealSecret(keys Keyring, u auth.UserID, secret []byte) ([]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("%w: a TOTP secret is %d bytes", auth.ErrInvalidInput, SecretSize)
	}
	if err := keys.Validate(); err != nil {
		return nil, fmt.Errorf("totp: %w", err)
	}
	sealed, err := keys.Seal(secret, aad(u))
	if err != nil {
		return nil, fmt.Errorf("totp: sealing secret: %w", err)
	}
	return sealed, nil
}

// aad binds a sealed secret to its user.
func aad(u auth.UserID) []byte { return []byte("tensile-auth/totp/" + string(u)) }
