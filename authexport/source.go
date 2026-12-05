package authexport

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/password"
)

// Sources that [ReadAuth0], [ReadClerk], and [ReadSupabase] read. Each is
// also the Detail of the auth.EventUsersImported event that
// [Plan.Import] records.
const (
	SourceAuth0    = "auth0"
	SourceClerk    = "clerk"
	SourceSupabase = "supabase"
)

// The issuers that the federation package stores for Google and
// github.com accounts. federation.GoogleIssuer is the first; the
// constants are repeated here so this package doesn't import federation.
const (
	googleIssuer = "https://accounts.google.com"
	githubIssuer = "https://github.com"
)

// Reasons that a source record is skipped, in [Skip].
const (
	// SkipBlocked means the source product blocks or bans the user.
	SkipBlocked = "blocked"
	// SkipDeleted means the source product deleted the user.
	SkipDeleted = "deleted"
	// SkipSharedAddress means another source record has the same
	// normalized address. Both are skipped: an import never picks one.
	SkipSharedAddress = "shared_address"
	// SkipSharedIdentity means another source record has the same
	// external identity. Both are skipped.
	SkipSharedIdentity = "shared_identity"
	// SkipInvalidAddress means the address doesn't normalize.
	SkipInvalidAddress = "invalid_address"
	// SkipNothingToSignInWith means the record has no address and no
	// identity that the library reads, for example a user with only a
	// phone number.
	SkipNothingToSignInWith = "nothing_to_sign_in_with"
	// SkipExportsDisagree means Auth0's password hash export and bulk user
	// export give the user different addresses.
	SkipExportsDisagree = "exports_disagree"
)

// SourceOptions configures [ReadAuth0], [ReadClerk], [ReadSupabase], and
// the [Plan] they return.
type SourceOptions struct {
	// AcceptBcrypt accepts bcrypt password hashes, as
	// password.Config.AcceptBcrypt verifies them. Set it to the target's
	// setting. Without it, a source file that holds a bcrypt hash is
	// refused with [ErrPasswordHash].
	AcceptBcrypt bool
	// MintIDs gives each user a new ID, "usr_" and 192 random bits,
	// instead of the source's user ID. [Plan.IDs] maps one to the other.
	MintIDs bool
	// Merge imports into a store that has sign-in records, skipping each
	// user with a record that exists.
	Merge bool
	// Source is the audit event's Source, for example "cli". It is
	// "authexport" when empty.
	Source string
	// Now returns the current time. It is time.Now when nil. A record
	// that the source gives no time for gets this one.
	Now func() time.Time
}

// Skip is a source record that a [Plan] leaves out.
type Skip struct {
	// SourceID is the user's ID in the source product.
	SourceID string
	// Reason is one of the Skip constants.
	Reason string
}

func (s Skip) String() string { return s.SourceID + ": " + s.Reason }

// IDMapping maps a source user ID to the ID that [SourceOptions.MintIDs]
// gave the user.
type IDMapping struct {
	SourceID string
	User     auth.UserID
}

// Plan is a source file read and checked, ready to store. Every field
// is set before [Plan.Import] runs, so a caller can write the ID mapping
// first, or print what a dry run would store.
type Plan struct {
	// Source is one of the Source constants.
	Source string
	// Read counts the user records read from the source files.
	Read int
	// Counts says what the import stores: users, addresses, passwords,
	// and identities.
	Counts Counts
	// Skipped lists the users left out, in the order read.
	Skipped []Skip
	// WithoutPassword counts the users with an address stored without a
	// password: the source had none, or one that isn't bcrypt. Those
	// people reset their password by email.
	WithoutPassword int
	// DroppedIdentities counts the external identities left out because
	// their provider isn't Google or GitHub.
	DroppedIdentities int
	// DroppedTOTP counts the users whose TOTP secret the source exported
	// and the import leaves out. Those people enroll again.
	DroppedTOTP int
	// IDs maps each source user ID to the minted ID, in the order read.
	// It is empty unless SourceOptions.MintIDs is set.
	IDs []IDMapping

	in auth.Import
	o  SourceOptions
}

// sourceUser is one user as a source reader found it, before the checks
// that every source shares.
type sourceUser struct {
	id        string
	address   string
	verified  bool
	createdAt time.Time
	// hash is a password hash, or empty for none.
	hash          string
	hashChangedAt time.Time
	identities    []sourceIdentity
	blocked       bool
	deleted       bool
	// disagree is set when two source files give different addresses.
	disagree bool
	// totp is set when the source exported a TOTP secret, which the
	// import leaves out.
	totp bool
}

type sourceIdentity struct{ issuer, subject string }

// buildPlan applies the rules that every source shares: blocked and
// deleted users are skipped, two users with one normalized address or
// one identity are both skipped, every hash must be one the password
// package verifies, and IDs are kept or minted.
func buildPlan(source string, users []sourceUser, o *SourceOptions) (*Plan, error) {
	p := &Plan{Source: source, Read: len(users), o: *o, in: auth.Import{Merge: o.Merge}}
	now := p.now()
	keys, byAddress, byIdentity, err := indexUsers(users, o.AcceptBcrypt)
	if err != nil {
		return nil, err
	}
	for i := range users {
		u := &users[i]
		if reason := skipReason(u, keys[i], byAddress, byIdentity); reason != "" {
			p.Skipped = append(p.Skipped, Skip{SourceID: u.id, Reason: reason})
			continue
		}
		if aerr := p.add(u, keys[i], now); aerr != nil {
			return nil, aerr
		}
	}
	return p, nil
}

// indexUsers checks every user's ID and password hash, and counts the
// users of each normalized address and identity. keys holds each user's
// normalized address, or empty.
func indexUsers(users []sourceUser, acceptBcrypt bool) (keys []string, byAddress map[string]int, byIdentity map[sourceIdentity]int, err error) {
	ids := make(map[string]bool, len(users))
	keys = make([]string, len(users))
	byAddress, byIdentity = map[string]int{}, map[sourceIdentity]int{}
	for i := range users {
		u := &users[i]
		if !validID(u.id) {
			return nil, nil, nil, sourceErr("user %d has no ID of 1 to 255 bytes of UTF-8", i+1)
		}
		if ids[u.id] {
			return nil, nil, nil, sourceErr("the user ID %q appears twice", u.id)
		}
		ids[u.id] = true
		if u.address != "" {
			if key, nerr := password.NormalizeEmail(u.address); nerr == nil {
				keys[i] = key
				byAddress[key]++
			}
		}
		for _, id := range u.identities {
			byIdentity[id]++
		}
		if u.hash != "" {
			if herr := password.CheckHash(u.hash, acceptBcrypt); herr != nil {
				return nil, nil, nil, fmt.Errorf("%w: user %s: %w", ErrPasswordHash, u.id, herr)
			}
		}
	}
	return keys, byAddress, byIdentity, nil
}

// skipReason returns why u is left out, or empty.
func skipReason(u *sourceUser, key string, byAddress map[string]int, byIdentity map[sourceIdentity]int) string {
	switch {
	case u.deleted:
		return SkipDeleted
	case u.blocked:
		return SkipBlocked
	case u.disagree:
		return SkipExportsDisagree
	case u.address != "" && key == "":
		return SkipInvalidAddress
	case key != "" && byAddress[key] > 1:
		return SkipSharedAddress
	case key == "" && len(u.identities) == 0:
		return SkipNothingToSignInWith
	}
	for _, id := range u.identities {
		if byIdentity[id] > 1 {
			return SkipSharedIdentity
		}
	}
	return ""
}

// add turns u into the records that the import stores.
func (p *Plan) add(u *sourceUser, key string, now time.Time) error {
	user := auth.UserID(u.id)
	if p.o.MintIDs {
		var err error
		if user, err = mintID(); err != nil {
			return err
		}
		p.IDs = append(p.IDs, IDMapping{SourceID: u.id, User: user})
	}
	created := orNow(u.createdAt, now)
	r := auth.UserExport{User: user}
	if key != "" {
		r.Email = &auth.EmailRecord{Key: key, Address: strings.TrimSpace(u.address), User: user, CreatedAt: created}
		if u.verified {
			// No source says when an address was verified.
			r.Email.VerifiedAt = now
		}
		p.Counts.Emails++
	}
	switch {
	case u.hash != "" && key != "":
		r.Password = &auth.PasswordRecord{User: user, Hash: u.hash, Version: 1, ChangedAt: orNow(u.hashChangedAt, created)}
		p.Counts.Passwords++
	case key != "" || u.hash != "":
		// A password without an address can't be used: the password
		// package signs in by address.
		p.WithoutPassword++
	}
	for _, id := range u.identities {
		r.Identities = append(r.Identities, auth.IdentityRecord{
			Issuer: id.issuer, Subject: id.subject, User: user, CreatedAt: created, LastUsedAt: created,
		})
	}
	slices.SortFunc(r.Identities, func(a, b auth.IdentityRecord) int {
		if c := strings.Compare(a.Issuer, b.Issuer); c != 0 {
			return c
		}
		return strings.Compare(a.Subject, b.Subject)
	})
	if u.totp {
		p.DroppedTOTP++
	}
	p.Counts.Identities += len(r.Identities)
	p.Counts.Users++
	p.in.Users = append(p.in.Users, r)
	return nil
}

func (p *Plan) now() time.Time {
	if p.o.Now != nil {
		return p.o.Now().UTC()
	}
	return time.Now().UTC()
}

func orNow(t, now time.Time) time.Time {
	if t.IsZero() {
		return now
	}
	return t.UTC()
}

// mintID returns "usr_" and 192 bits from crypto/rand in base64url, the
// form the server gives a passkey sign-up.
func mintID() (auth.UserID, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("authexport: reading randomness: %w", err)
	}
	return auth.UserID("usr_" + base64.RawURLEncoding.EncodeToString(b[:])), nil
}

// DryRun runs the check that [Plan.Import] runs before it writes, and
// stores nothing: without Merge, it returns auth.ErrTargetNotEmpty when
// st has a sign-in record.
func (p *Plan) DryRun(ctx context.Context, st Store) error {
	if p.o.Merge {
		return nil
	}
	return checkEmpty(ctx, st)
}

// Import stores every user of the plan in st in one transaction, and
// records auth.EventUsersImported in it with Detail set to the source.
// It stores nothing when the store refuses; see
// auth.TransferStore.ImportUsers.
func (p *Plan) Import(ctx context.Context, st Store) (auth.ImportResult, error) {
	ev := auth.Event{Kind: auth.EventUsersImported, At: p.now(), Source: source(p.o.Source), Detail: p.Source}
	res, err := st.ImportUsers(ctx, p.in, ev)
	if err != nil {
		return res, fmt.Errorf("authexport: importing: %w", err)
	}
	return res, nil
}

// WriteIDs writes the ID mapping as CSV with the header
// "source_id,user_id".
func (p *Plan) WriteIDs(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"source_id", "user_id"}); err != nil {
		return err
	}
	for _, m := range p.IDs {
		if err := cw.Write([]string{m.SourceID, string(m.User)}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// googleOrGitHub maps a provider's name, as the source spells it, to the
// issuer that federation stores for it, or reports false for any other
// provider.
func googleOrGitHub(provider, subject, google, github string) (sourceIdentity, bool) {
	if subject == "" {
		return sourceIdentity{}, false
	}
	switch provider {
	case google:
		return sourceIdentity{issuer: googleIssuer, subject: subject}, true
	case github:
		return sourceIdentity{issuer: githubIssuer, subject: subject}, true
	}
	return sourceIdentity{}, false
}

// csvTable reads a CSV file with a header row. Every column must be one
// that known lists, and every column in required must be there: an
// unknown column stops the read instead of being guessed.
type csvTable struct {
	r     *csv.Reader
	index map[string]int
	row   []string
	line  int
}

func newCSVTable(r io.Reader, known, required []string) (*csvTable, error) {
	cr := csv.NewReader(r)
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, sourceErr("the CSV file is empty; it needs a header row")
	}
	if err != nil {
		return nil, sourceErr("the CSV header doesn't parse: %v", err)
	}
	t := &csvTable{r: cr, index: map[string]int{}, line: 1}
	for i, name := range header {
		if i == 0 {
			name = strings.TrimPrefix(name, "\uFEFF")
		}
		name = strings.TrimSpace(name)
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("%w: the column %q", ErrUnknownField, name)
		}
		if _, dup := t.index[name]; dup {
			return nil, sourceErr("the column %q appears twice", name)
		}
		t.index[name] = i
	}
	for _, name := range required {
		if _, ok := t.index[name]; !ok {
			return nil, sourceErr("the column %q is missing", name)
		}
	}
	return t, nil
}

// next reads the next row, and reports false at the end.
func (t *csvTable) next() (bool, error) {
	row, err := t.r.Read()
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	t.line++
	if err != nil {
		return false, sourceErr("row %d doesn't parse: %v", t.line, err)
	}
	t.row = row
	return true, nil
}

// get returns the column's value in the row, trimmed, or empty when the
// file has no such column.
func (t *csvTable) get(name string) string {
	i, ok := t.index[name]
	if !ok {
		return ""
	}
	return strings.TrimSpace(t.row[i])
}

// parseTime parses a time in RFC 3339, or in the text form Postgres
// writes, for example "2024-05-01 10:00:00.123456+00". Empty is the zero
// time.
func parseTime(field, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999-07:00",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, sourceErr("%s %q isn't a time with a time zone", field, s)
}
