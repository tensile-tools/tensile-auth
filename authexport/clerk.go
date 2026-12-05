package authexport

import (
	"io"
	"slices"
	"strings"

	"tensile.tools/auth/password"
)

// The columns of the CSV file that Clerk's dashboard exports.
var (
	clerkColumns = []string{
		"id", "first_name", "last_name", "username",
		"primary_email_address", "primary_phone_number",
		"verified_email_addresses", "unverified_email_addresses",
		"verified_phone_numbers", "unverified_phone_numbers",
		"totp_secret", "password_digest", "password_hasher",
	}
	clerkRequired = []string{"id", "primary_email_address", "verified_email_addresses", "password_digest", "password_hasher"}
)

// ReadClerk reads the CSV file that Clerk's dashboard exports, and
// checks it. A column that isn't one of Clerk's documented columns stops
// the read with [ErrUnknownField].
//
// Each user keeps Clerk's ID, for example "user_2abc". The address is
// "primary_email_address", verified when "verified_email_addresses"
// lists it. A "password_digest" whose "password_hasher" is "bcrypt"
// comes across; a user with another hasher comes across without a
// password and resets it by email. Names, usernames, and phone numbers
// stay behind: the library owns no profiles. A "totp_secret" stays
// behind too, counted in Plan.DroppedTOTP; those people enroll again.
// The file has no column for banned users, so remove them before the
// import.
func ReadClerk(r io.Reader, o SourceOptions) (*Plan, error) {
	t, err := newCSVTable(r, clerkColumns, clerkRequired)
	if err != nil {
		return nil, err
	}
	var list []sourceUser
	for {
		ok, nerr := t.next()
		if nerr != nil {
			return nil, nerr
		}
		if !ok {
			break
		}
		address := t.get("primary_email_address")
		u := sourceUser{
			id: t.get("id"), address: address,
			verified: listed(t.get("verified_email_addresses"), address),
			totp:     t.get("totp_secret") != "",
		}
		digest := t.get("password_digest")
		if t.get("password_hasher") == "bcrypt" && digest != "" {
			if !password.IsBcrypt(digest) {
				return nil, sourceErr("row %d has the bcrypt hasher and a digest that isn't bcrypt", t.line)
			}
			u.hash = digest
		}
		list = append(list, u)
	}
	return buildPlan(SourceClerk, list, &o)
}

// listed reports whether list, addresses separated by commas, vertical
// bars, semicolons, or spaces, holds address, compared by normalized
// key.
func listed(list, address string) bool {
	if address == "" {
		return false
	}
	items := strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == '|' || r == ';' || r == ' '
	})
	return slices.ContainsFunc(items, func(s string) bool { return sameAddress(s, address) })
}
