package authexport

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"tensile.tools/auth/password"
)

// auth0HashLine is one line of the password hash export that Auth0's
// support sends: a database user, in MongoDB extended JSON.
type auth0HashLine struct {
	ID struct {
		OID string `json:"$oid"`
	} `json:"_id"`
	Email           string     `json:"email"`
	EmailVerified   bool       `json:"email_verified"`
	PasswordHash    string     `json:"passwordHash"`
	PasswordSetDate *mongoDate `json:"password_set_date"`
	Tenant          string     `json:"tenant"`
	Connection      string     `json:"connection"`
	TmpIsUnique     bool       `json:"_tmp_is_unique"`
}

type mongoDate struct {
	Date string `json:"$date"`
}

// auth0UserLine is one line of a bulk user export job in the json
// format, with the fields that the leaving guide asks for.
type auth0UserLine struct {
	UserID        string          `json:"user_id"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	Blocked       bool            `json:"blocked"`
	CreatedAt     string          `json:"created_at"`
	Identities    []auth0Identity `json:"identities"`
}

type auth0Identity struct {
	Provider   string          `json:"provider"`
	UserID     json.RawMessage `json:"user_id"`
	Connection string          `json:"connection"`
	IsSocial   bool            `json:"isSocial"`
}

// Auth0's provider names for Google and GitHub, and for its own
// database connections.
const (
	auth0Google   = "google-oauth2"
	auth0GitHub   = "github"
	auth0Database = "auth0"
)

// ReadAuth0 reads Auth0's password hash export from hashes, and its bulk
// user export from users, and checks them. Either may be nil, not both.
//
// The password hash export is the JSON Lines file that Auth0's support
// sends on request, with each database user's "_id", "email",
// "email_verified", and bcrypt "passwordHash". The bulk user export is
// the file of a users-exports job in the json format, gzipped or not,
// with the fields "user_id", "email", "email_verified", "blocked",
// "created_at", and "identities". A column or field that isn't one of
// these stops the read with [ErrUnknownField].
//
// A database user's ID is "auth0|" and the "_id" of the hash export,
// which is the bulk export's "user_id". Blocked users, and users whose
// two exports give different addresses, are skipped. Google and GitHub
// identities come across; other providers' are counted in
// Plan.DroppedIdentities. Without the hash export, users come across
// without passwords and reset them by email.
func ReadAuth0(hashes, users io.Reader, o SourceOptions) (*Plan, error) {
	if hashes == nil && users == nil {
		return nil, sourceErr("Auth0 needs the password hash export, the bulk user export, or both")
	}
	a := &auth0Reader{index: map[string]int{}}
	if users != nil {
		if err := a.readUsers(users); err != nil {
			return nil, err
		}
	}
	if hashes != nil {
		if err := a.readHashes(hashes); err != nil {
			return nil, err
		}
	}
	p, err := buildPlan(SourceAuth0, a.list, &o)
	if err != nil {
		return nil, err
	}
	p.DroppedIdentities = a.dropped
	return p, nil
}

// auth0Reader joins Auth0's two exports by user ID.
type auth0Reader struct {
	list    []sourceUser
	index   map[string]int
	dropped int
}

func (a *auth0Reader) readUsers(users io.Reader) error {
	r, err := maybeGunzip(users)
	if err != nil {
		return err
	}
	return eachJSONLine(r, func(n int, line []byte) error {
		var l auth0UserLine
		if err := strictJSON(line, &l); err != nil {
			return fmt.Errorf("the bulk user export, line %d: %w", n, err)
		}
		u, d, err := auth0User(&l)
		if err != nil {
			return fmt.Errorf("the bulk user export, line %d: %w", n, err)
		}
		if _, dup := a.index[u.id]; dup {
			return sourceErr("the bulk user export has the user ID %q twice", u.id)
		}
		a.index[u.id] = len(a.list)
		a.list = append(a.list, u)
		a.dropped += d
		return nil
	})
}

func (a *auth0Reader) readHashes(hashes io.Reader) error {
	seen := map[string]bool{}
	return eachJSONLine(hashes, func(n int, line []byte) error {
		var l auth0HashLine
		if err := strictJSON(line, &l); err != nil {
			return fmt.Errorf("the password hash export, line %d: %w", n, err)
		}
		if l.ID.OID == "" {
			return sourceErr("the password hash export, line %d, has no _id.$oid", n)
		}
		id := "auth0|" + l.ID.OID
		if seen[id] {
			return sourceErr("the password hash export has the user %q twice", id)
		}
		seen[id] = true
		var set string
		if l.PasswordSetDate != nil {
			set = l.PasswordSetDate.Date
		}
		changed, err := parseTime("password_set_date", set)
		if err != nil {
			return fmt.Errorf("the password hash export, line %d: %w", n, err)
		}
		i, ok := a.index[id]
		switch {
		case !ok:
			i = len(a.list)
			a.index[id] = i
			a.list = append(a.list, sourceUser{id: id, address: l.Email, verified: l.EmailVerified})
		case !sameAddress(a.list[i].address, l.Email):
			a.list[i].disagree = true
		}
		a.list[i].hash, a.list[i].hashChangedAt = l.PasswordHash, changed
		return nil
	})
}

// auth0User turns a bulk export line into a user, and returns how many of
// its identities the library doesn't read.
func auth0User(l *auth0UserLine) (sourceUser, int, error) {
	if l.UserID == "" {
		return sourceUser{}, 0, sourceErr("a user has no user_id")
	}
	created, err := parseTime("created_at", l.CreatedAt)
	if err != nil {
		return sourceUser{}, 0, err
	}
	u := sourceUser{id: l.UserID, address: l.Email, verified: l.EmailVerified, createdAt: created, blocked: l.Blocked}
	dropped := 0
	for _, i := range l.Identities {
		subject, err := auth0Subject(i.UserID)
		if err != nil {
			return sourceUser{}, 0, err
		}
		if i.Provider == auth0Database {
			continue
		}
		if id, ok := googleOrGitHub(i.Provider, subject, auth0Google, auth0GitHub); ok {
			u.identities = append(u.identities, id)
		} else {
			dropped++
		}
	}
	return u, dropped, nil
}

// auth0Subject reads an identity's user_id, which Auth0 writes as a
// string for most providers and as a number for some, such as GitHub.
func auth0Subject(raw json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	var n json.Number
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&n) == nil && !strings.ContainsAny(n.String(), ".eE-") {
		return n.String(), nil
	}
	return "", sourceErr("an identity's user_id isn't a string or a whole number")
}

// sameAddress reports whether a and b normalize to one key, or are both
// empty.
func sameAddress(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	ka, errA := password.NormalizeEmail(a)
	kb, errB := password.NormalizeEmail(b)
	if errA != nil || errB != nil {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return ka == kb
}

// maybeGunzip returns r, decompressed when it starts with gzip's magic
// bytes: Auth0 serves its bulk export gzipped.
func maybeGunzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
		return br, nil //nolint:nilerr // a short file isn't gzip; the JSON reader reports it
	}
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, sourceErr("the gzip stream doesn't open: %v", err)
	}
	return zr, nil
}

// eachJSONLine calls fn for each line of r that isn't blank, with its
// line number. A line over [MaxLine] bytes is refused.
func eachJSONLine(r io.Reader, fn func(n int, line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine+1)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return sourceErr("line %d is longer than 1 MiB", n+1)
		}
		return fmt.Errorf("authexport: reading: %w", err)
	}
	return nil
}

// strictJSON decodes one JSON object into v, and returns ErrUnknownField
// for a field that v doesn't name.
func strictJSON(line []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	err := d.Decode(v)
	if err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return fmt.Errorf("%w: %s", ErrUnknownField, strings.TrimPrefix(err.Error(), "json: "))
		}
		return sourceErr("the line doesn't parse: %v", err)
	}
	if d.More() {
		return sourceErr("the line holds more than one JSON value")
	}
	return nil
}
