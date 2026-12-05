package authexport_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authexport"
)

// The passwords of the fixture users in testdata. The fixtures hold only
// made-up users and bcrypt hashes of these passwords at cost 10.
const (
	auth0Alice    = "auth0 alice passphrase"
	auth0Bob      = "auth0 bob passphrase"
	auth0Carol    = "auth0 carol passphrase"
	auth0Dave     = "auth0 dave passphrase"
	clerkAlice    = "clerk alice passphrase"
	clerkBob      = "clerk bob passphrase"
	clerkErin     = "clerk erin passphrase"
	supabaseAlice = "supabase alice passphrase"
	supabaseBob   = "supabase bob passphrase"
	supabaseHana  = "supabase hana passphrase"
	supabaseCarol = "supabase carol passphrase"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sourceWorld is an empty target store of kind k with the password
// package over it, accepting bcrypt.
func sourceWorld(t *testing.T, open func(*testing.T) Store) (*world, authexport.SourceOptions) {
	t.Helper()
	c := &clock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	w := newWorld(t, open(t), c, keyring(t, "k"))
	return w, authexport.SourceOptions{AcceptBcrypt: true, Source: "cli", Now: c.Now}
}

// signsIn signs address in with pw, checks the user and the verified
// state, and checks that the bcrypt hash was replaced with Argon2id.
func signsIn(t *testing.T, w *world, address, pw string, want auth.UserID, verified bool) {
	t.Helper()
	in, err := w.signIn(t, address, pw)
	if err != nil || in.Proof.User != want {
		t.Fatalf("%s signs in as %q, %v; want %s", address, in.Proof.User, err, want)
	}
	if in.Verified != verified {
		t.Errorf("%s verified = %v, want %v", address, in.Verified, verified)
	}
	rec, err := w.st.Password(t.Context(), want)
	if err != nil || !strings.HasPrefix(rec.Hash, "$argon2id$") {
		t.Fatalf("%s: the stored hash isn't Argon2id after the sign-in: %q, %v", address, rec.Hash, err)
	}
	if _, err := w.signIn(t, address, wrongPassword); err == nil {
		t.Fatalf("%s signs in with a wrong password", address)
	}
}

func refusedSignIn(t *testing.T, w *world, address, pw string) {
	t.Helper()
	if in, err := w.signIn(t, address, pw); err == nil {
		t.Fatalf("%s signed in as %s; the import should have skipped it", address, in.Proof.User)
	}
}

func hasIdentity(t *testing.T, w *world, issuer, subject string, want auth.UserID) {
	t.Helper()
	r, err := w.st.IdentityByKey(t.Context(), issuer, subject)
	if err != nil || r.User != want {
		t.Fatalf("identity %s %s belongs to %q, %v; want %s", issuer, subject, r.User, err, want)
	}
}

func skipped(t *testing.T, p *authexport.Plan, want ...string) {
	t.Helper()
	var got []string
	for _, s := range p.Skipped {
		got = append(got, s.String())
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("skipped:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func importPlan(t *testing.T, w *world, p *authexport.Plan) {
	t.Helper()
	res, err := p.Import(t.Context(), w.st)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Users != p.Counts.Users || len(res.Skipped) != 0 {
		t.Fatalf("Import stored %+v; the plan counts %+v", res, p.Counts)
	}
}

func TestAuth0FixtureUsersSignIn(t *testing.T) {
	t.Parallel()
	for _, k := range storeKinds {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			w, o := sourceWorld(t, k.open)
			p, err := authexport.ReadAuth0(bytes.NewReader(fixture(t, "auth0_password_hashes.jsonl")),
				bytes.NewReader(fixture(t, "auth0_users.json")), o)
			if err != nil {
				t.Fatal(err)
			}
			want := authexport.Counts{Users: 6, Emails: 6, Passwords: 2, Identities: 2}
			if p.Read != 9 || p.Counts != want || p.WithoutPassword != 4 || p.DroppedIdentities != 1 {
				t.Fatalf("plan: read %d, counts %+v, %d without a password, %d identities dropped", p.Read, p.Counts, p.WithoutPassword, p.DroppedIdentities)
			}
			skipped(t, p,
				"auth0|5f8a1c2b3d4e5f6a7b8c9d03: blocked",
				"auth0|5f8a1c2b3d4e5f6a7b8c9d04: shared_address",
				"auth0|5f8a1c2b3d4e5f6a7b8c9d05: shared_address")
			importPlan(t, w, p)

			signsIn(t, w, "alice@example.com", auth0Alice, "auth0|5f8a1c2b3d4e5f6a7b8c9d01", true)
			signsIn(t, w, "bob@example.com", auth0Bob, "auth0|5f8a1c2b3d4e5f6a7b8c9d02", false)
			refusedSignIn(t, w, "carol@example.com", auth0Carol)
			refusedSignIn(t, w, "dave@example.com", auth0Dave)
			hasIdentity(t, w, "https://accounts.google.com", "109876543210987654321", "google-oauth2|109876543210987654321")
			hasIdentity(t, w, "https://github.com", "583231", "github|583231")
		})
	}
}

func TestAuth0WithoutTheHashExportImportsAddresses(t *testing.T) {
	t.Parallel()
	w, o := sourceWorld(t, storeKinds[0].open)
	p, err := authexport.ReadAuth0(nil, bytes.NewReader(fixture(t, "auth0_users.json")), o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Counts.Passwords != 0 || p.Counts.Users != 6 {
		t.Fatalf("counts %+v; want 6 users and no passwords", p.Counts)
	}
	importPlan(t, w, p)
	refusedSignIn(t, w, "alice@example.com", auth0Alice)
}

func TestSourceDryRunStoresNothing(t *testing.T) {
	t.Parallel()
	w, o := sourceWorld(t, storeKinds[0].open)
	p, err := authexport.ReadSupabase(bytes.NewReader(fixture(t, "supabase_users.csv")), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.DryRun(t.Context(), w.st); err != nil {
		t.Fatalf("DryRun on an empty store: %v", err)
	}
	n := 0
	if err := w.st.ExportUsers(t.Context(), func(auth.UserExport) error { n++; return nil }); err != nil || n != 0 {
		t.Fatalf("the dry run stored %d users, %v", n, err)
	}
	w.signUp(t, "usr_existing", "existing@example.com")
	if err := p.DryRun(t.Context(), w.st); !errors.Is(err, auth.ErrTargetNotEmpty) {
		t.Fatalf("DryRun on a store with users: %v, want ErrTargetNotEmpty", err)
	}
}

func TestSourceMintIDsWritesTheMapping(t *testing.T) {
	t.Parallel()
	w, o := sourceWorld(t, storeKinds[0].open)
	o.MintIDs = true
	p, err := authexport.ReadAuth0(bytes.NewReader(fixture(t, "auth0_password_hashes.jsonl")),
		bytes.NewReader(fixture(t, "auth0_users.json")), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.IDs) != p.Counts.Users {
		t.Fatalf("%d mappings for %d users", len(p.IDs), p.Counts.Users)
	}
	var alice auth.UserID
	for _, m := range p.IDs {
		if !strings.HasPrefix(string(m.User), "usr_") || len(m.User) != 36 {
			t.Fatalf("minted ID %q isn't usr_ and 192 bits", m.User)
		}
		if m.SourceID == "auth0|5f8a1c2b3d4e5f6a7b8c9d01" {
			alice = m.User
		}
	}
	var csv bytes.Buffer
	if err := p.WriteIDs(&csv); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(csv.String(), "source_id,user_id\n") || !strings.Contains(csv.String(), "auth0|5f8a1c2b3d4e5f6a7b8c9d01,"+string(alice)+"\n") {
		t.Fatalf("mapping file:\n%s", csv.String())
	}
	importPlan(t, w, p)
	signsIn(t, w, "alice@example.com", auth0Alice, alice, true)
	if _, err := w.st.Password(t.Context(), "auth0|5f8a1c2b3d4e5f6a7b8c9d01"); err == nil {
		t.Fatal("the source ID was stored as well as the minted one")
	}
}

func TestClerkFixtureUsersSignIn(t *testing.T) {
	t.Parallel()
	for _, k := range storeKinds {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			w, o := sourceWorld(t, k.open)
			p, err := authexport.ReadClerk(bytes.NewReader(fixture(t, "clerk_users.csv")), o)
			if err != nil {
				t.Fatal(err)
			}
			want := authexport.Counts{Users: 4, Emails: 4, Passwords: 3}
			if p.Read != 5 || p.Counts != want || p.WithoutPassword != 1 || p.DroppedTOTP != 1 {
				t.Fatalf("plan: read %d, counts %+v, %d without a password, %d TOTP dropped", p.Read, p.Counts, p.WithoutPassword, p.DroppedTOTP)
			}
			skipped(t, p, "user_2daVe00000000000000000000d: nothing_to_sign_in_with")
			importPlan(t, w, p)

			signsIn(t, w, "alice@example.com", clerkAlice, "user_2aLiCe0000000000000000000a", true)
			signsIn(t, w, "bob@example.com", clerkBob, "user_2b0b00000000000000000000bb", false)
			signsIn(t, w, "erin@example.com", clerkErin, "user_2eR1n00000000000000000000e", true)
			if _, err := w.st.Password(t.Context(), "user_2caR0L0000000000000000000c"); !errors.Is(err, auth.ErrNotFound) {
				t.Fatalf("the PBKDF2 user has a password: %v", err)
			}
		})
	}
}

func TestSupabaseFixtureUsersSignIn(t *testing.T) {
	t.Parallel()
	for _, k := range storeKinds {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			w, o := sourceWorld(t, k.open)
			p, err := authexport.ReadSupabase(bytes.NewReader(fixture(t, "supabase_users.csv")), o)
			if err != nil {
				t.Fatal(err)
			}
			want := authexport.Counts{Users: 5, Emails: 5, Passwords: 3, Identities: 2}
			if p.Read != 7 || p.Counts != want || p.WithoutPassword != 2 || p.DroppedIdentities != 1 {
				t.Fatalf("plan: read %d, counts %+v, %d without a password, %d identities dropped", p.Read, p.Counts, p.WithoutPassword, p.DroppedIdentities)
			}
			skipped(t, p,
				"0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e05: blocked",
				"0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e06: deleted")
			importPlan(t, w, p)

			signsIn(t, w, "alice@example.com", supabaseAlice, "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e01", true)
			signsIn(t, w, "bob@example.com", supabaseBob, "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e02", false)
			signsIn(t, w, "hana@example.com", supabaseHana, "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e04", true)
			refusedSignIn(t, w, "carol@example.com", supabaseCarol)
			hasIdentity(t, w, "https://accounts.google.com", "109876543210987654321", "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e03")
			hasIdentity(t, w, "https://github.com", "583231", "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e04")
		})
	}
}

// readSource reads one fixture, changed by edit, with the reader of src.
func readSource(t *testing.T, src, name string, edit func(string) string, o authexport.SourceOptions) (*authexport.Plan, error) {
	t.Helper()
	in := strings.NewReader(edit(string(fixture(t, name))))
	switch src {
	case "auth0-hashes":
		return authexport.ReadAuth0(in, nil, o)
	case "auth0-users":
		return authexport.ReadAuth0(nil, in, o)
	case "clerk":
		return authexport.ReadClerk(in, o)
	default:
		return authexport.ReadSupabase(in, o)
	}
}

func TestSourcesStopAtUnknownFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, file string
		edit            func(string) string
	}{
		{"an Auth0 hash export field", "auth0-hashes", "auth0_password_hashes.jsonl", func(s string) string {
			return strings.Replace(s, `"tenant"`, `"mfa_secret":"x","tenant"`, 1)
		}},
		{"an Auth0 nested field", "auth0-hashes", "auth0_password_hashes.jsonl", func(s string) string {
			return strings.Replace(s, `{"$date"`, `{"$numberLong":"1","$date"`, 1)
		}},
		{"an Auth0 bulk export field", "auth0-users", "auth0_users.json", func(s string) string {
			return strings.Replace(s, `"blocked"`, `"app_metadata":{},"blocked"`, 1)
		}},
		{"an Auth0 identity field", "auth0-users", "auth0_users.json", func(s string) string {
			return strings.Replace(s, `"isSocial":true`, `"isSocial":true,"access_token":"x"`, 1)
		}},
		{"a Clerk column", "clerk", "clerk_users.csv", func(s string) string {
			return strings.Replace(s, "password_hasher\n", "password_hasher,banned\n", 1)
		}},
		{"a Supabase column", "supabase", "supabase_users.csv", func(s string) string {
			return strings.Replace(s, ",identities\n", ",identities,raw_user_meta_data\n", 1)
		}},
		{"a Supabase identity field", "supabase", "supabase_users.csv", func(s string) string {
			return strings.Replace(s, `""provider"" : ""google""`, `""provider"" : ""google"", ""identity_data"" : {}`, 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, o := sourceWorld(t, storeKinds[0].open)
			if _, err := readSource(t, tc.src, tc.file, tc.edit, o); !errors.Is(err, authexport.ErrUnknownField) {
				t.Fatalf("err = %v, want ErrUnknownField", err)
			}
		})
	}
}

func TestSourcesRefuseBcryptWhenItIsOff(t *testing.T) {
	t.Parallel()
	same := func(s string) string { return s }
	for _, tc := range []struct{ src, file string }{
		{"auth0-hashes", "auth0_password_hashes.jsonl"},
		{"clerk", "clerk_users.csv"},
		{"supabase", "supabase_users.csv"},
	} {
		_, o := sourceWorld(t, storeKinds[0].open)
		o.AcceptBcrypt = false
		if _, err := readSource(t, tc.src, tc.file, same, o); !errors.Is(err, authexport.ErrPasswordHash) {
			t.Errorf("%s with AcceptBcrypt off: %v, want ErrPasswordHash", tc.src, err)
		}
		o.AcceptBcrypt = true
		cheap := func(s string) string { return strings.Replace(s, "$10$", "$04$", 1) }
		if _, err := readSource(t, tc.src, tc.file, cheap, o); !errors.Is(err, authexport.ErrPasswordHash) {
			t.Errorf("%s with a cost 4 hash: %v, want ErrPasswordHash", tc.src, err)
		}
	}
}

func TestSourcesNeverMatchByAddress(t *testing.T) {
	t.Parallel()
	w, o := sourceWorld(t, storeKinds[0].open)
	// Someone holds alice@example.com on the target already.
	w.signUp(t, "usr_existing", "alice@example.com")
	p, err := authexport.ReadSupabase(bytes.NewReader(fixture(t, "supabase_users.csv")), o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Import(t.Context(), w.st); !errors.Is(err, auth.ErrTargetNotEmpty) {
		t.Fatalf("Import into a store with users: %v, want ErrTargetNotEmpty", err)
	}
	o.Merge = true
	if p, err = authexport.ReadSupabase(bytes.NewReader(fixture(t, "supabase_users.csv")), o); err != nil {
		t.Fatal(err)
	}
	res, err := p.Import(t.Context(), w.st)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].User != "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e01" || res.Skipped[0].Record != auth.ConflictEmail {
		t.Fatalf("merge skipped %+v; want alice's address", res.Skipped)
	}
	// The address still signs in to the existing user, with that user's
	// password, and the source's password doesn't work for it.
	if in, err := w.signIn(t, "alice@example.com", goodPassword); err != nil || in.Proof.User != "usr_existing" {
		t.Fatalf("the existing user: %q, %v", in.Proof.User, err)
	}
	refusedSignIn(t, w, "alice@example.com", supabaseAlice)
	signsIn(t, w, "bob@example.com", supabaseBob, "0b6f2a62-1c1e-4d8a-9b31-1a2b3c4d5e02", false)
}

func TestSourcesRefuseMalformedFiles(t *testing.T) {
	t.Parallel()
	_, o := sourceWorld(t, storeKinds[0].open)
	cases := map[string]func() (*authexport.Plan, error){
		"no Auth0 file": func() (*authexport.Plan, error) { return authexport.ReadAuth0(nil, nil, o) },
		"an Auth0 line that isn't JSON": func() (*authexport.Plan, error) {
			return authexport.ReadAuth0(strings.NewReader("{\n"), nil, o)
		},
		"a missing Clerk column": func() (*authexport.Plan, error) {
			return authexport.ReadClerk(strings.NewReader("id,primary_email_address\n"), o)
		},
		"an empty CSV file": func() (*authexport.Plan, error) { return authexport.ReadSupabase(strings.NewReader(""), o) },
		"a user ID twice": func() (*authexport.Plan, error) {
			s := string(fixture(t, "supabase_users.csv"))
			lines := strings.Split(s, "\n")
			return authexport.ReadSupabase(strings.NewReader(s+lines[1]+"\n"), o)
		},
		"a time without a zone": func() (*authexport.Plan, error) {
			s := strings.Replace(string(fixture(t, "supabase_users.csv")), "2024-04-01 09:00:00+00", "2024-04-01 09:00:00", 1)
			return authexport.ReadSupabase(strings.NewReader(s), o)
		},
	}
	for name, read := range cases {
		if _, err := read(); !errors.Is(err, authexport.ErrSourceFormat) {
			t.Errorf("%s: %v, want ErrSourceFormat", name, err)
		}
	}
}
