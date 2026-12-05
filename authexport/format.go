package authexport

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Format names the file format in the header line.
const Format = "tensile-auth-export"

// Version is the major version of the format that this package writes and
// reads. A reader refuses any other major version.
const Version = 1

// MaxLine is the most bytes one line holds, without its newline.
const MaxLine = 1 << 20

// Line types.
const (
	typeHeader = "header"
	typeUser   = "user"
	typeAgent  = "agent"
	typeEnd    = "end"
)

// TOTP parameters that every exported factor has.
const (
	totpAlgorithm = "SHA1"
	totpDigits    = 6
	totpPeriod    = 30
)

// Header is the first line of an export.
type Header struct {
	Type           string   `json:"type"`
	Format         string   `json:"format"`
	Version        int      `json:"version"`
	CreatedAt      string   `json:"created_at"`
	LibraryVersion string   `json:"library_version"`
	Store          string   `json:"store"`
	RPID           string   `json:"rp_id"`
	Origins        []string `json:"origins"`
}

// Counts are the totals in the last line of an export.
type Counts struct {
	Users         int `json:"users"`
	Agents        int `json:"agents"`
	Emails        int `json:"emails"`
	Passwords     int `json:"passwords"`
	Passkeys      int `json:"passkeys"`
	TOTP          int `json:"totp"`
	RecoveryCodes int `json:"recovery_codes"`
	Identities    int `json:"identities"`
}

// endLine is the last line of an export.
type endLine struct {
	Type string `json:"type"`
	Counts
}

// userLine is one user and every sign-in record of theirs.
type userLine struct {
	Type          string         `json:"type"`
	ID            string         `json:"id"`
	Email         *emailJSON     `json:"email,omitempty"`
	Password      *passwordJSON  `json:"password,omitempty"`
	Passkeys      *passkeysJSON  `json:"passkeys,omitempty"`
	TOTP          *totpJSON      `json:"totp,omitempty"`
	RecoveryCodes []string       `json:"recovery_codes,omitempty"`
	Identities    []identityJSON `json:"identities,omitempty"`
}

type emailJSON struct {
	Key        string `json:"key"`
	Address    string `json:"address"`
	CreatedAt  string `json:"created_at"`
	VerifiedAt string `json:"verified_at,omitempty"`
}

// passwordJSON holds a PHC string, a bcrypt string that isn't upgraded
// yet, or Invalidated for a password an administrator invalidated.
type passwordJSON struct {
	Hash        string `json:"hash,omitempty"`
	Invalidated bool   `json:"invalidated,omitempty"`
	Version     int64  `json:"version"`
	ChangedAt   string `json:"changed_at"`
}

type passkeysJSON struct {
	UserHandle  string           `json:"user_handle,omitempty"`
	Credentials []credentialJSON `json:"credentials,omitempty"`
}

// credentialJSON documents a passkey for other products, and carries the
// credential as the passkey package stores it in Data.
type credentialJSON struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	PublicKey      string   `json:"public_key"`
	AAGUID         string   `json:"aaguid"`
	Transports     []string `json:"transports"`
	SignCount      uint32   `json:"sign_count"`
	BackupEligible bool     `json:"backup_eligible"`
	BackupState    bool     `json:"backup_state"`
	PRF            bool     `json:"prf"`
	CreatedAt      string   `json:"created_at"`
	LastUsedAt     string   `json:"last_used_at"`
	CloneWarnedAt  string   `json:"clone_warned_at,omitempty"`
	Data           string   `json:"data"`
}

type totpJSON struct {
	Secret      string `json:"secret"`
	Algorithm   string `json:"algorithm"`
	Digits      int    `json:"digits"`
	Period      int    `json:"period"`
	LastStep    int64  `json:"last_step"`
	CreatedAt   string `json:"created_at"`
	ConfirmedAt string `json:"confirmed_at"`
	DisabledAt  string `json:"disabled_at,omitempty"`
}

type identityJSON struct {
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at"`
}

type agentLine struct {
	Type         string   `json:"type"`
	ID           string   `json:"id"`
	Owner        string   `json:"owner"`
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	CreatedAt    string   `json:"created_at"`
	DisabledAt   string   `json:"disabled_at,omitempty"`
	ClaimedType  string   `json:"claimed_type,omitempty"`
	TypeVerified bool     `json:"type_verified"`
	ClaimedAt    string   `json:"claimed_at,omitempty"`
}

// b64 encodes binary values: base64url without padding.
var b64 = base64.RawURLEncoding.Strict()

// secret32 encodes TOTP secrets as authenticator apps read them: base32
// without padding.
var secret32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// timeLayout is RFC 3339 in UTC with at most microseconds, which every
// store keeps, so an export of an import equals the export.
const timeLayout = "2006-01-02T15:04:05.999999Z07:00"

// stamp formats t, or returns empty for the zero time.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Truncate(time.Microsecond).Format(timeLayout)
}

// parseStamp parses a time that stamp wrote. Empty is the zero time
// unless required.
func parseStamp(field, s string, required bool) (time.Time, error) {
	if s == "" {
		if required {
			return time.Time{}, formatErr("%s is required", field)
		}
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, formatErr("%s isn't an RFC 3339 time", field)
	}
	return t.UTC(), nil
}

func decode64(field, s string) ([]byte, error) {
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, formatErr("%s isn't base64url without padding", field)
	}
	return b, nil
}

func decodeHash(s string) ([32]byte, error) {
	var h [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) || hex.EncodeToString(b) != s {
		return h, formatErr("a recovery code hash isn't 64 lowercase hexadecimal digits")
	}
	copy(h[:], b)
	return h, nil
}

// marshalLine encodes v as one line with its newline.
func marshalLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("authexport: encoding a line: %w", err)
	}
	return append(b, '\n'), nil
}
