package authexport

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/go-webauthn/webauthn/webauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/totp"
)

// Store is what [Export] and [Import] need from a store.
type Store interface {
	auth.TransferStore
	// RecordEvent appends an event, as auth.Store does.
	RecordEvent(ctx context.Context, ev auth.Event) error
}

// Options configures [Export].
type Options struct {
	// Recipients encrypt the file. At least one is required. Use a hybrid
	// post-quantum recipient (age.HybridRecipient, age1pq1…) for
	// automation, or one age.ScryptRecipient for a passphrase from
	// [NewPassphrase]. A recipient that age doesn't label "postquantum",
	// such as a classic X25519, SSH, or plugin key, is refused with
	// [ErrClassicRecipient].
	Recipients []age.Recipient
	// TOTPKeys opens the stored TOTP secrets. It is required unless
	// SkipTOTP is set.
	TOTPKeys totp.Keyring
	// SkipTOTP leaves TOTP factors out; those people enroll again.
	SkipTOTP bool
	// RPID and Origins are the passkey relying party of the install, for
	// the header. An import refuses a file whose RPID differs from its
	// own, unless it drops passkeys.
	RPID    string
	Origins []string
	// Store names the store kind in the header, for example "postgres" or
	// "sqlite".
	Store string
	// Source is the audit events' Source, for example "cli". It is
	// "authexport" when empty.
	Source string
	// LibraryVersion is the header's library_version. It is the module
	// version from the build information when empty.
	LibraryVersion string
	// Now returns the current time. It is time.Now when nil.
	Now func() time.Time
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func source(s string) string {
	if s == "" {
		return "authexport"
	}
	return s
}

// Export writes every sign-in record in st to out as one age-encrypted
// JSON Lines file, and returns the counts of its last line.
//
// It records auth.EventExportStarted before it writes the first byte, and
// stops when that fails; it records auth.EventUsersExported after the
// last. Both events carry the recipients' fingerprints in Detail. On any
// error, out holds an incomplete file that no import accepts: delete it.
//
// Export leaves out sessions, tokens, the audit log, unconfirmed TOTP
// factors, and unclaimed agents.
func Export(ctx context.Context, st Store, out io.Writer, o Options) (Counts, error) {
	if len(o.Recipients) == 0 {
		return Counts{}, ErrNoRecipient
	}
	for _, r := range o.Recipients {
		if err := checkPostQuantum(r); err != nil {
			return Counts{}, err
		}
	}
	if !o.SkipTOTP {
		if err := o.TOTPKeys.Validate(); err != nil {
			return Counts{}, fmt.Errorf("%w: %w; set SkipTOTP to leave TOTP factors out", ErrTOTPKeys, err)
		}
	}
	detail := fingerprints(o.Recipients)
	ev := auth.Event{Kind: auth.EventExportStarted, At: o.now(), Source: source(o.Source), Detail: detail}
	if err := st.RecordEvent(ctx, ev); err != nil {
		return Counts{}, fmt.Errorf("authexport: recording export_started: %w", err)
	}
	enc, err := age.Encrypt(out, o.Recipients...)
	if err != nil {
		return Counts{}, fmt.Errorf("authexport: encrypting: %w", err)
	}
	w := &lineWriter{w: bufio.NewWriter(enc)}
	counts, err := writeAll(ctx, st, w, &o)
	if err != nil {
		return counts, err
	}
	if err := errors.Join(w.w.Flush(), enc.Close()); err != nil {
		return counts, fmt.Errorf("authexport: writing: %w", err)
	}
	ev = auth.Event{Kind: auth.EventUsersExported, At: o.now(), Count: counts.Users, Source: source(o.Source), Detail: detail}
	if err := st.RecordEvent(ctx, ev); err != nil {
		return counts, fmt.Errorf("authexport: recording users_exported: %w", err)
	}
	return counts, nil
}

// writeAll writes the header, every user and agent, and the end line.
func writeAll(ctx context.Context, st Store, w *lineWriter, o *Options) (Counts, error) {
	var c Counts
	w.line(Header{
		Type: typeHeader, Format: Format, Version: Version, CreatedAt: stamp(o.now()),
		LibraryVersion: libraryVersion(o.LibraryVersion), Store: o.Store, RPID: o.RPID, Origins: nonNil(o.Origins),
	})
	sealed := 0
	err := st.ExportUsers(ctx, func(u auth.UserExport) error {
		line, err := encodeUser(&u, o, &c)
		switch {
		case errors.Is(err, errSealed):
			// Count every secret that doesn't open, and write nothing more.
			sealed++
			return nil
		case err != nil:
			return err
		case sealed == 0 && line != nil:
			c.Users++
			w.line(line)
		}
		return w.err
	})
	if err != nil {
		return c, fmt.Errorf("authexport: exporting users: %w", err)
	}
	if sealed > 0 {
		return c, fmt.Errorf("%w: %d TOTP secrets don't open; check the master key, or set SkipTOTP", ErrTOTPKeys, sealed)
	}
	err = st.ExportAgents(ctx, func(a auth.Agent) error {
		c.Agents++
		w.line(encodeAgent(&a))
		return w.err
	})
	if err != nil {
		return c, fmt.Errorf("authexport: exporting agents: %w", err)
	}
	w.line(endLine{Type: typeEnd, Counts: c})
	return c, w.err
}

var errSealed = errors.New("authexport: a TOTP secret doesn't open")

// encodeUser returns u's line, or nil when nothing of u is exported, and
// adds its records to c.
func encodeUser(u *auth.UserExport, o *Options, c *Counts) (*userLine, error) {
	line := &userLine{Type: typeUser, ID: string(u.User)}
	if e := u.Email; e != nil {
		line.Email = &emailJSON{Key: e.Key, Address: e.Address, CreatedAt: stamp(e.CreatedAt), VerifiedAt: stamp(e.VerifiedAt)}
		c.Emails++
	}
	if p := u.Password; p != nil {
		line.Password = &passwordJSON{Hash: p.Hash, Version: p.Version, ChangedAt: stamp(p.ChangedAt)}
		if p.Hash == auth.PasswordInvalid {
			line.Password.Hash, line.Password.Invalidated = "", true
		}
		c.Passwords++
	}
	if err := encodePasskeys(u, line, c); err != nil {
		return nil, err
	}
	if err := encodeTOTP(u, o, line, c); err != nil {
		return nil, err
	}
	for _, h := range u.RecoveryCodes {
		line.RecoveryCodes = append(line.RecoveryCodes, hex.EncodeToString(h[:]))
	}
	c.RecoveryCodes += len(u.RecoveryCodes)
	for _, r := range u.Identities {
		line.Identities = append(line.Identities, identityJSON{
			Issuer: r.Issuer, Subject: r.Subject, CreatedAt: stamp(r.CreatedAt), LastUsedAt: stamp(r.LastUsedAt),
		})
	}
	c.Identities += len(u.Identities)
	if line.Email == nil && line.Password == nil && line.Passkeys == nil && line.TOTP == nil &&
		len(line.RecoveryCodes) == 0 && len(line.Identities) == 0 {
		return nil, nil //nolint:nilnil // nil means nothing of u is exported, which isn't an error
	}
	return line, nil
}

// encodeTOTP adds u's confirmed TOTP factor, with its secret opened.
func encodeTOTP(u *auth.UserExport, o *Options, line *userLine, c *Counts) error {
	f := u.TOTP
	if f == nil || f.ConfirmedAt.IsZero() || o.SkipTOTP {
		return nil
	}
	secret, err := totp.OpenSecret(o.TOTPKeys, u.User, f.Sealed)
	if err != nil {
		return errSealed
	}
	line.TOTP = &totpJSON{
		Secret: secret32.EncodeToString(secret), Algorithm: totpAlgorithm, Digits: totpDigits, Period: totpPeriod,
		LastStep: f.LastStep, CreatedAt: stamp(f.CreatedAt), ConfirmedAt: stamp(f.ConfirmedAt), DisabledAt: stamp(f.DisabledAt),
	}
	c.TOTP++
	return nil
}

func encodePasskeys(u *auth.UserExport, line *userLine, c *Counts) error {
	if u.Handle == nil && len(u.Credentials) == 0 {
		return nil
	}
	pk := &passkeysJSON{UserHandle: b64.EncodeToString(u.Handle)}
	for i := range u.Credentials {
		cr := &u.Credentials[i]
		var wc webauthn.Credential
		if err := json.Unmarshal(cr.Data, &wc); err != nil {
			return fmt.Errorf("authexport: credential data of user %s doesn't parse: %w", u.User, err)
		}
		transports := make([]string, len(wc.Transport))
		for j, t := range wc.Transport {
			transports[j] = string(t)
		}
		pk.Credentials = append(pk.Credentials, credentialJSON{
			ID: b64.EncodeToString(cr.ID), Name: cr.Name, PublicKey: b64.EncodeToString(wc.PublicKey),
			AAGUID: b64.EncodeToString(wc.Authenticator.AAGUID), Transports: transports, SignCount: cr.SignCount,
			BackupEligible: cr.BackupEligible, BackupState: cr.BackupState, PRF: cr.PRF,
			CreatedAt: stamp(cr.CreatedAt), LastUsedAt: stamp(cr.LastUsedAt), CloneWarnedAt: stamp(cr.CloneWarnedAt),
			Data: b64.EncodeToString(cr.Data),
		})
	}
	c.Passkeys += len(u.Credentials)
	line.Passkeys = pk
	return nil
}

func encodeAgent(a *auth.Agent) agentLine {
	return agentLine{
		Type: typeAgent, ID: string(a.ID), Owner: string(a.Owner), Name: a.Name, Scopes: nonNil(a.Scopes),
		CreatedAt: stamp(a.CreatedAt), DisabledAt: stamp(a.DisabledAt), ClaimedType: a.ClaimedType,
		TypeVerified: a.TypeVerified, ClaimedAt: stamp(a.ClaimedAt),
	}
}

// lineWriter writes JSON lines and keeps the first error.
type lineWriter struct {
	w   *bufio.Writer
	err error
}

func (l *lineWriter) line(v any) {
	if l.err != nil {
		return
	}
	b, err := marshalLine(v)
	if err == nil {
		_, err = l.w.Write(b)
	}
	l.err = err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// fingerprints names the recipients for the audit log: the first 16
// hexadecimal digits of the SHA-256 of each public key, or "passphrase".
func fingerprints(rs []age.Recipient) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		s, ok := r.(fmt.Stringer)
		if !ok {
			out[i] = "passphrase"
			continue
		}
		sum := sha256.Sum256([]byte(s.String()))
		out[i] = hex.EncodeToString(sum[:8])
	}
	return strings.Join(out, ",")
}

// libraryVersion returns v, or this module's version from the build
// information.
func libraryVersion(v string) string {
	if v != "" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		const module = "tensile.tools/auth"
		if info.Main.Path == module {
			return info.Main.Version
		}
		for _, d := range info.Deps {
			if d.Path == module {
				return d.Version
			}
		}
	}
	return "(devel)"
}

// CreateFile creates path for an export with mode 0600, and returns
// [ErrFileExists] when it exists: an export never overwrites a file.
func CreateFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the output file
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w: %s", ErrFileExists, path)
	}
	if err != nil {
		return nil, fmt.Errorf("authexport: creating %s: %w", path, err)
	}
	return f, nil
}

// checkPostQuantum refuses a recipient that age doesn't label
// "postquantum". age labels hybrid ML-KEM-768 + X25519 recipients and
// scrypt passphrases so; classic X25519, SSH, and most plugin
// recipients carry no label, and a type that wraps another recipient
// hides its labels. A scrypt recipient passes without a trial wrap,
// which would cost a full scrypt run; any other recipient wraps a
// throwaway file key, and only its labels are read.
func checkPostQuantum(r age.Recipient) error {
	if _, ok := r.(*age.ScryptRecipient); ok {
		return nil
	}
	lr, ok := r.(age.RecipientWithLabels)
	if !ok {
		return ErrClassicRecipient
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("authexport: checking a recipient: %w", err)
	}
	_, labels, err := lr.WrapWithLabels(key)
	if err != nil {
		return fmt.Errorf("authexport: checking a recipient: %w", err)
	}
	if !slices.Contains(labels, "postquantum") {
		return ErrClassicRecipient
	}
	return nil
}
