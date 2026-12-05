package authexport

import (
	"fmt"
	"io"
	"time"

	"tensile.tools/auth/password"
)

// SupabaseCopy is the statement that writes the CSV file that
// [ReadSupabase] reads, from auth.users and auth.identities. Run it with
// psql against the project's database:
//
//	psql "$DATABASE_URL" -c "$(cat supabase-copy.sql)" > supabase-users.csv
const SupabaseCopy = `COPY (
  SELECT
    u.id,
    u.email,
    u.encrypted_password,
    u.email_confirmed_at,
    u.created_at,
    u.banned_until,
    u.deleted_at,
    coalesce(
      (SELECT json_agg(json_build_object('provider', i.provider, 'provider_id', i.provider_id)
                       ORDER BY i.provider, i.provider_id)
         FROM auth.identities i
        WHERE i.user_id = u.id AND i.provider <> 'email'),
      '[]') AS identities
  FROM auth.users u
  ORDER BY u.id
) TO STDOUT WITH (FORMAT csv, HEADER)`

// The columns of the CSV file that [SupabaseCopy] writes.
var (
	supabaseColumns = []string{
		"id", "email", "encrypted_password", "email_confirmed_at",
		"created_at", "banned_until", "deleted_at", "identities",
	}
	supabaseRequired = []string{"id", "email", "encrypted_password", "email_confirmed_at", "identities"}
)

// supabaseIdentity is one element of the identities column.
type supabaseIdentity struct {
	Provider   string `json:"provider"`
	ProviderID string `json:"provider_id"`
}

// Supabase's provider names for Google and GitHub.
const (
	supabaseGoogle = "google"
	supabaseGitHub = "github"
)

// ReadSupabase reads the CSV file that [SupabaseCopy] writes, and checks
// it. A column that isn't one of the statement's stops the read with
// [ErrUnknownField], and so does a field of an identity other than
// "provider" and "provider_id".
//
// Each user keeps Supabase's UUID. The address is verified when
// "email_confirmed_at" is set. A bcrypt "encrypted_password" comes
// across; a user with another hash, or none, comes across without a
// password. Google and GitHub identities come across; other providers'
// are counted in Plan.DroppedIdentities. A user banned past the import's
// time, or deleted, is skipped.
func ReadSupabase(r io.Reader, o SourceOptions) (*Plan, error) {
	t, err := newCSVTable(r, supabaseColumns, supabaseRequired)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	var list []sourceUser
	dropped := 0
	for {
		ok, nerr := t.next()
		if nerr != nil {
			return nil, nerr
		}
		if !ok {
			break
		}
		u, d, rerr := supabaseUser(t, now())
		if rerr != nil {
			return nil, fmt.Errorf("row %d: %w", t.line, rerr)
		}
		list = append(list, u)
		dropped += d
	}
	p, err := buildPlan(SourceSupabase, list, &o)
	if err != nil {
		return nil, err
	}
	p.DroppedIdentities = dropped
	return p, nil
}

// supabaseUser reads the row at t, and returns how many of its
// identities the library doesn't read.
func supabaseUser(t *csvTable, now time.Time) (sourceUser, int, error) {
	confirmed, err := parseTime("email_confirmed_at", t.get("email_confirmed_at"))
	if err != nil {
		return sourceUser{}, 0, err
	}
	created, err := parseTime("created_at", t.get("created_at"))
	if err != nil {
		return sourceUser{}, 0, err
	}
	banned, err := parseTime("banned_until", t.get("banned_until"))
	if err != nil {
		return sourceUser{}, 0, err
	}
	u := sourceUser{
		id: t.get("id"), address: t.get("email"), verified: !confirmed.IsZero(), createdAt: created,
		blocked: banned.After(now), deleted: t.get("deleted_at") != "",
	}
	if h := t.get("encrypted_password"); password.IsBcrypt(h) {
		u.hash = h
	}
	var ids []supabaseIdentity
	if err := strictJSON([]byte(t.get("identities")), &ids); err != nil {
		return sourceUser{}, 0, fmt.Errorf("identities: %w", err)
	}
	dropped := 0
	for _, i := range ids {
		if id, ok := googleOrGitHub(i.Provider, i.ProviderID, supabaseGoogle, supabaseGitHub); ok {
			u.identities = append(u.identities, id)
		} else {
			dropped++
		}
	}
	return u, dropped, nil
}
