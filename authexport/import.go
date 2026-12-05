package authexport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/go-webauthn/webauthn/webauthn"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
	"tensile.tools/auth/totp"
)

// ImportOptions configures [Import].
type ImportOptions struct {
	// Identities decrypt the file: an X25519 or hybrid identity, or an
	// age.ScryptIdentity for a passphrase.
	Identities []age.Identity
	// TOTPKeys seals the imported TOTP secrets under its primary key. It
	// is required when the file has TOTP factors.
	TOTPKeys totp.Keyring
	// RPID is the target's passkey relying party ID. A file with another
	// RPID is refused unless DropPasskeys is set.
	RPID string
	// DropPasskeys imports without passkeys and user handles; those
	// people register a passkey again.
	DropPasskeys bool
	// AcceptBcrypt accepts bcrypt password hashes, as
	// password.Config.AcceptBcrypt verifies them. Set it to the target's
	// setting.
	AcceptBcrypt bool
	// Merge imports into a store that has sign-in records, skipping each
	// user with a record that exists and each agent whose ID exists.
	Merge bool
	// DryRun runs every check and stores nothing.
	DryRun bool
	// Source is the audit event's Source, for example "cli". It is
	// "authexport" when empty.
	Source string
	// Now returns the current time. It is time.Now when nil.
	Now func() time.Time
}

// ImportReport says what [Import] read and stored.
type ImportReport struct {
	// Header is the file's first line.
	Header Header
	// File counts the records in the file, as its last line states.
	File Counts
	// DroppedPasskeys counts the credentials left out with DropPasskeys.
	DroppedPasskeys int
	// Stored says what was stored and skipped. It is zero for a dry run.
	Stored auth.ImportResult
}

// Import reads an export from in, checks every line, and stores every
// user and agent in st in one transaction, recording
// auth.EventUsersImported in it. It refuses the whole file, storing
// nothing, when any check fails; see the errors of this package and
// auth.ErrTargetNotEmpty and auth.ErrImportConflict.
func Import(ctx context.Context, st Store, in io.Reader, o ImportOptions) (ImportReport, error) {
	plain, err := age.Decrypt(in, o.Identities...)
	if err != nil {
		return ImportReport{}, fmt.Errorf("authexport: decrypting: %w", err)
	}
	return importPlain(ctx, st, plain, &o)
}

func importPlain(ctx context.Context, st Store, r io.Reader, o *ImportOptions) (ImportReport, error) {
	p, err := parse(r, o)
	if err != nil {
		return ImportReport{}, err
	}
	rep := ImportReport{Header: p.header, File: p.counts, DroppedPasskeys: p.dropped}
	if o.DryRun {
		if o.Merge {
			return rep, nil
		}
		return rep, checkEmpty(ctx, st)
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	ev := auth.Event{Kind: auth.EventUsersImported, At: now(), Source: source(o.Source)}
	rep.Stored, err = st.ImportUsers(ctx, p.in, ev)
	if err != nil {
		return rep, fmt.Errorf("authexport: importing: %w", err)
	}
	return rep, nil
}

var errHasUsers = errors.New("authexport: the store has users")

// checkEmpty returns auth.ErrTargetNotEmpty when st exports any user.
func checkEmpty(ctx context.Context, st Store) error {
	err := st.ExportUsers(ctx, func(auth.UserExport) error { return errHasUsers })
	switch {
	case errors.Is(err, errHasUsers):
		return auth.ErrTargetNotEmpty
	case err != nil:
		return fmt.Errorf("authexport: checking the store is empty: %w", err)
	}
	return nil
}

// parsed is a whole file, checked.
type parsed struct {
	header  Header
	counts  Counts
	in      auth.Import
	dropped int
	// The state of the read: the lines seen, the records counted, and the
	// user of each address.
	seenHeader, seenEnd bool
	counted             Counts
	addresses           map[string]auth.UserID
}

// parse reads and checks every line of a decrypted export.
func parse(r io.Reader, o *ImportOptions) (*parsed, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine+1)
	p := &parsed{in: auth.Import{Merge: o.Merge}, addresses: map[string]auth.UserID{}}
	for sc.Scan() {
		if err := p.readLine(sc.Bytes(), o); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, formatErr("a line is longer than 1 MiB")
		}
		return nil, fmt.Errorf("authexport: reading: %w", err)
	}
	if !p.seenEnd {
		return nil, formatErr("the end line is missing, so the file is incomplete")
	}
	if err := p.checkOwners(); err != nil {
		return nil, err
	}
	return p, nil
}

// checkOwners refuses an agent whose owner isn't a user in the file, so a
// file can't attach an agent to a user of the target.
func (p *parsed) checkOwners() error {
	users := make(map[auth.UserID]bool, len(p.in.Users))
	for i := range p.in.Users {
		users[p.in.Users[i].User] = true
	}
	for i := range p.in.Agents {
		if a := &p.in.Agents[i]; !users[a.Owner] {
			return fmt.Errorf("%w: agent %s names owner %q", ErrAgentOwner, a.ID, a.Owner)
		}
	}
	return nil
}

// readLine checks one line in its place in the file.
func (p *parsed) readLine(line []byte, o *ImportOptions) error {
	var kind struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &kind); err != nil {
		return formatErr("a line isn't a JSON object")
	}
	switch {
	case p.seenEnd:
		return formatErr("a line follows the end line")
	case !p.seenHeader && kind.Type != typeHeader:
		return formatErr("the first line isn't the header")
	}
	switch kind.Type {
	case typeHeader:
		if p.seenHeader {
			return formatErr("the file has two headers")
		}
		p.seenHeader = true
		return p.readHeader(line, o)
	case typeUser:
		return p.readUser(line, o, p.addresses, &p.counted)
	case typeAgent:
		return p.readAgent(line, &p.counted)
	case typeEnd:
		p.seenEnd = true
		return p.readEnd(line, &p.counted)
	default:
		// An unknown record may hold credentials that would be dropped
		// without notice.
		return formatErr("the line type %q is unknown", kind.Type)
	}
}

func strictUnmarshal(line []byte, v any) error {
	if len(line) > MaxLine {
		return formatErr("a line is longer than 1 MiB")
	}
	if err := json.Unmarshal(line, v); err != nil {
		return formatErr("a line doesn't parse: %v", err)
	}
	return nil
}

func (p *parsed) readHeader(line []byte, o *ImportOptions) error {
	if err := strictUnmarshal(line, &p.header); err != nil {
		return err
	}
	h := &p.header
	switch {
	case h.Format != Format:
		return formatErr("the format is %q, not %q", h.Format, Format)
	case h.Version != Version:
		return formatErr("the major version is %d; this library reads version %d", h.Version, Version)
	case h.RPID != o.RPID && !o.DropPasskeys:
		return fmt.Errorf("%w: the export's is %q and the target's is %q; drop passkeys to import without them", ErrRPID, h.RPID, o.RPID)
	}
	return nil
}

func (p *parsed) readEnd(line []byte, counted *Counts) error {
	var end endLine
	if err := strictUnmarshal(line, &end); err != nil {
		return err
	}
	if end.Counts != *counted {
		return formatErr("the end line counts %+v, but the file holds %+v", end.Counts, *counted)
	}
	p.counts = end.Counts
	return nil
}

func (p *parsed) readAgent(line []byte, counted *Counts) error {
	var l agentLine
	if err := strictUnmarshal(line, &l); err != nil {
		return err
	}
	if !validID(l.ID) {
		return formatErr("an agent needs an ID")
	}
	a := auth.Agent{
		ID: auth.AgentID(l.ID), Owner: auth.UserID(l.Owner), Name: l.Name, Scopes: l.Scopes,
		ClaimedType: l.ClaimedType, TypeVerified: l.TypeVerified,
	}
	var err error
	if a.CreatedAt, err = parseStamp("an agent's created_at", l.CreatedAt, true); err != nil {
		return err
	}
	if a.DisabledAt, err = parseStamp("an agent's disabled_at", l.DisabledAt, false); err != nil {
		return err
	}
	if a.ClaimedAt, err = parseStamp("an agent's claimed_at", l.ClaimedAt, false); err != nil {
		return err
	}
	if err := auth.CheckImportedAgent(&a); err != nil {
		return formatErr("agent %s: %v", l.ID, err)
	}
	p.in.Agents = append(p.in.Agents, a)
	counted.Agents++
	return nil
}

// validID reports whether s is a usable user or agent ID.
func validID(s string) bool { return s != "" && len(s) <= 255 && utf8.ValidString(s) }

func (p *parsed) readUser(line []byte, o *ImportOptions, addresses map[string]auth.UserID, counted *Counts) error {
	var l userLine
	if err := strictUnmarshal(line, &l); err != nil {
		return err
	}
	if !validID(l.ID) {
		return formatErr("a user needs an ID of 1 to 255 bytes of UTF-8")
	}
	u := auth.UserExport{User: auth.UserID(l.ID)}
	steps := []func() error{
		func() error { return readEmail(&l, &u, addresses, counted) },
		func() error { return readPassword(&l, &u, o, counted) },
		func() error { return p.readPasskeys(&l, &u, o, counted) },
		func() error { return readTOTP(&l, &u, o, counted) },
		func() error { return readRecovery(&l, &u, counted) },
		func() error { return readIdentities(&l, &u, counted) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return fmt.Errorf("user %s: %w", l.ID, err)
		}
	}
	p.in.Users = append(p.in.Users, u)
	counted.Users++
	return nil
}

func readEmail(l *userLine, u *auth.UserExport, addresses map[string]auth.UserID, counted *Counts) error {
	e := l.Email
	if e == nil {
		return nil
	}
	key, err := password.NormalizeEmail(e.Address)
	if err != nil || key != e.Key {
		return formatErr("the address doesn't normalize to its key")
	}
	if other, dup := addresses[key]; dup {
		return fmt.Errorf("%w: %s and %s", ErrSharedAddress, other, u.User)
	}
	addresses[key] = u.User
	r := auth.EmailRecord{Key: key, Address: e.Address, User: u.User}
	if r.CreatedAt, err = parseStamp("the address's created_at", e.CreatedAt, true); err != nil {
		return err
	}
	if r.VerifiedAt, err = parseStamp("the address's verified_at", e.VerifiedAt, false); err != nil {
		return err
	}
	u.Email = &r
	counted.Emails++
	return nil
}

func readPassword(l *userLine, u *auth.UserExport, o *ImportOptions, counted *Counts) error {
	pw := l.Password
	if pw == nil {
		return nil
	}
	r := auth.PasswordRecord{User: u.User, Hash: pw.Hash, Version: pw.Version}
	switch {
	case pw.Invalidated && pw.Hash != "":
		return formatErr("a password is both invalidated and has a hash")
	case pw.Invalidated:
		r.Hash = auth.PasswordInvalid
	default:
		if err := password.CheckHash(pw.Hash, o.AcceptBcrypt); err != nil {
			return fmt.Errorf("%w: %w", ErrPasswordHash, err)
		}
	}
	if pw.Version < 1 {
		return formatErr("a password version is below 1")
	}
	var err error
	if r.ChangedAt, err = parseStamp("the password's changed_at", pw.ChangedAt, true); err != nil {
		return err
	}
	u.Password = &r
	counted.Passwords++
	return nil
}

// maxHandle is the most bytes a WebAuthn user handle holds.
const maxHandle = 64

func (p *parsed) readPasskeys(l *userLine, u *auth.UserExport, o *ImportOptions, counted *Counts) error {
	pk := l.Passkeys
	if pk == nil {
		return nil
	}
	counted.Passkeys += len(pk.Credentials)
	if o.DropPasskeys {
		p.dropped += len(pk.Credentials)
		return nil
	}
	if pk.UserHandle != "" {
		h, err := decode64("user_handle", pk.UserHandle)
		if err != nil || len(h) > maxHandle {
			return formatErr("a user handle isn't 1 to 64 bytes of base64url")
		}
		u.Handle = h
	}
	for i := range pk.Credentials {
		c, err := readCredential(&pk.Credentials[i], u.User)
		if err != nil {
			return err
		}
		u.Credentials = append(u.Credentials, c)
	}
	return nil
}

// readCredential checks a credential and returns its record. Its data
// must hold the same credential ID and public key as the documented
// fields.
func readCredential(c *credentialJSON, user auth.UserID) (auth.CredentialRecord, error) {
	id, err := decode64("a credential's id", c.ID)
	if err != nil || len(id) == 0 || len(id) > 1023 {
		return auth.CredentialRecord{}, formatErr("a credential ID isn't 1 to 1,023 bytes of base64url")
	}
	pub, err := decode64("a credential's public_key", c.PublicKey)
	if err != nil {
		return auth.CredentialRecord{}, err
	}
	data, err := decode64("a credential's data", c.Data)
	if err != nil {
		return auth.CredentialRecord{}, err
	}
	var wc webauthn.Credential
	if json.Unmarshal(data, &wc) != nil || !bytes.Equal(wc.ID, id) || !bytes.Equal(wc.PublicKey, pub) || len(pub) == 0 {
		return auth.CredentialRecord{}, formatErr("a credential's data doesn't match its id and public_key")
	}
	r := auth.CredentialRecord{
		ID: id, User: user, Name: c.Name, SignCount: c.SignCount, BackupEligible: c.BackupEligible,
		BackupState: c.BackupState, PRF: c.PRF, Data: data,
	}
	if r.CreatedAt, err = parseStamp("a credential's created_at", c.CreatedAt, true); err != nil {
		return auth.CredentialRecord{}, err
	}
	if r.LastUsedAt, err = parseStamp("a credential's last_used_at", c.LastUsedAt, true); err != nil {
		return auth.CredentialRecord{}, err
	}
	if r.CloneWarnedAt, err = parseStamp("a credential's clone_warned_at", c.CloneWarnedAt, false); err != nil {
		return auth.CredentialRecord{}, err
	}
	return r, nil
}

// readTOTP checks a TOTP factor and seals its secret under the target's
// primary key, bound to the user.
func readTOTP(l *userLine, u *auth.UserExport, o *ImportOptions, counted *Counts) error {
	f := l.TOTP
	if f == nil {
		return nil
	}
	if f.Algorithm != totpAlgorithm || f.Digits != totpDigits || f.Period != totpPeriod {
		return formatErr("a TOTP factor isn't SHA1, 6 digits, and 30 seconds")
	}
	secret, err := secret32.DecodeString(f.Secret)
	if err != nil || len(secret) != totp.SecretSize {
		return formatErr("a TOTP secret isn't %d bytes of base32", totp.SecretSize)
	}
	if f.LastStep < 0 {
		return formatErr("a TOTP last_step is negative")
	}
	if kerr := o.TOTPKeys.Validate(); kerr != nil {
		return fmt.Errorf("%w: %w; the file has TOTP factors", ErrTOTPKeys, kerr)
	}
	sealed, err := totp.SealSecret(o.TOTPKeys, u.User, secret)
	if err != nil {
		return err
	}
	r := auth.TOTPRecord{User: u.User, Sealed: sealed, LastStep: f.LastStep}
	if r.CreatedAt, err = parseStamp("the TOTP created_at", f.CreatedAt, true); err != nil {
		return err
	}
	if r.ConfirmedAt, err = parseStamp("the TOTP confirmed_at", f.ConfirmedAt, true); err != nil {
		return err
	}
	if r.DisabledAt, err = parseStamp("the TOTP disabled_at", f.DisabledAt, false); err != nil {
		return err
	}
	u.TOTP = &r
	counted.TOTP++
	return nil
}

func readRecovery(l *userLine, u *auth.UserExport, counted *Counts) error {
	for _, s := range l.RecoveryCodes {
		h, err := decodeHash(s)
		if err != nil {
			return err
		}
		u.RecoveryCodes = append(u.RecoveryCodes, h)
	}
	counted.RecoveryCodes += len(l.RecoveryCodes)
	return nil
}

func readIdentities(l *userLine, u *auth.UserExport, counted *Counts) error {
	for _, i := range l.Identities {
		if i.Issuer == "" || i.Subject == "" {
			return formatErr("an identity needs an issuer and a subject")
		}
		r := auth.IdentityRecord{Issuer: i.Issuer, Subject: i.Subject, User: u.User}
		var err error
		if r.CreatedAt, err = parseStamp("an identity's created_at", i.CreatedAt, true); err != nil {
			return err
		}
		if r.LastUsedAt, err = parseStamp("an identity's last_used_at", i.LastUsedAt, true); err != nil {
			return err
		}
		u.Identities = append(u.Identities, r)
	}
	counted.Identities += len(l.Identities)
	return nil
}
