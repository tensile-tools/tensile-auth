package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

const acceptBcrypt = "TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true"

// sourceFixture copies a fixture of authexport's tests into a temporary
// directory, changed by edit when it isn't nil, and returns its path.
func sourceFixture(t *testing.T, name string, edit func(string) string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "authexport", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if edit != nil {
		s = edit(s)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// signInStatus signs address in with pw through the server's own route.
func signInStatus(t *testing.T, url, address, pw string) int {
	t.Helper()
	a := buildOn(t, url, acceptBcrypt)
	srv := httptest.NewServer(a.mux)
	t.Cleanup(srv.Close)
	body := strings.NewReader(`{"email":"` + address + `","password":"` + pw + `"}`)
	res, err := http.Post(srv.URL+"/auth/password/sign-in", "application/json", body) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestImportFromOtherProducts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		from     string
		args     func(t *testing.T) []string
		password string
		want     string
		bcrypt   int
	}{
		{"auth0", func(t *testing.T) []string {
			return []string{sourceFixture(t, "auth0_password_hashes.jsonl", nil), "--users", sourceFixture(t, "auth0_users.json", nil)}
		}, "auth0 alice passphrase", "Read 9 users from auth0. Imported 6 users: 6 addresses, 2 passwords, and 2 identities.", 2},
		{"clerk", func(t *testing.T) []string {
			return []string{sourceFixture(t, "clerk_users.csv", nil)}
		}, "clerk alice passphrase", "Read 5 users from clerk. Imported 4 users: 4 addresses, 3 passwords, and 0 identities.", 3},
		{"supabase", func(t *testing.T) []string {
			return []string{sourceFixture(t, "supabase_users.csv", nil)}
		}, "supabase alice passphrase", "Read 7 users from supabase. Imported 5 users: 5 addresses, 3 passwords, and 2 identities.", 3},
	}
	for _, tc := range cases {
		t.Run(tc.from, func(t *testing.T) {
			t.Parallel()
			dst := newInstall(t)
			e, _, stderr := transferEnv(dst.url, append([]string{"import", "--from", tc.from}, tc.args(t)...), files{}, acceptBcrypt)
			if code := run(t, e); code != exitOK {
				t.Fatalf("import: %d %s", code, stderr)
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("import output:\n%s\nwant %q", stderr, tc.want)
			}
			evs := eventsOf(t, dst.url, auth.EventUsersImported)
			if len(evs) != 1 || evs[0].Detail != tc.from || evs[0].Source != "cli" {
				t.Errorf("import events: %+v", evs)
			}
			if n, err := dst.db.countBcrypt(t.Context()); err != nil || n != tc.bcrypt {
				t.Fatalf("bcrypt hashes after the import: %d %v; want %d", n, err, tc.bcrypt)
			}
			if code := signInStatus(t, dst.url, "alice@example.com", tc.password); code != http.StatusOK {
				t.Fatalf("alice's sign-in: %d", code)
			}
			if n, err := dst.db.countBcrypt(t.Context()); err != nil || n != tc.bcrypt-1 {
				t.Errorf("bcrypt hashes after alice's sign-in: %d %v; want %d", n, err, tc.bcrypt-1)
			}
		})
	}
}

func TestImportFromAuth0DryRunAndMintIDs(t *testing.T) {
	t.Parallel()
	dst := newInstall(t)
	hashes := sourceFixture(t, "auth0_password_hashes.jsonl", nil)
	mapping := filepath.Join(t.TempDir(), "ids.csv")

	// A dry run stores nothing and writes no mapping.
	e, _, stderr := transferEnv(dst.url, []string{"import", "--from", "auth0", hashes, "--mint-ids", mapping, "--dry-run"}, files{}, acceptBcrypt)
	if code := run(t, e); code != exitOK || !strings.Contains(stderr.String(), "The dry run would import 3 users") {
		t.Fatalf("dry run: %d %s", code, stderr)
	}
	if _, err := os.Stat(mapping); !os.IsNotExist(err) {
		t.Fatalf("the dry run wrote the mapping file: %v", err)
	}
	if n := len(eventsOf(t, dst.url, auth.EventUsersImported)); n != 0 {
		t.Fatalf("the dry run recorded %d imports", n)
	}

	// --mint-ids writes the mapping, mode 0600, and stores the minted IDs.
	e, _, stderr = transferEnv(dst.url, []string{"import", "--from", "auth0", hashes, "--mint-ids", mapping}, files{}, acceptBcrypt)
	if code := run(t, e); code != exitOK {
		t.Fatalf("import: %d %s", code, stderr)
	}
	info, err := os.Stat(mapping)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mapping file: %v %v", info, err)
	}
	b, err := os.ReadFile(mapping)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || lines[0] != "source_id,user_id" || !strings.HasPrefix(lines[1], "auth0|5f8a1c2b3d4e5f6a7b8c9d01,usr_") {
		t.Fatalf("mapping file:\n%s", b)
	}
	if code := signInStatus(t, dst.url, "alice@example.com", "auth0 alice passphrase"); code != http.StatusOK {
		t.Fatalf("alice's sign-in: %d", code)
	}

	// A mapping file that exists is never overwritten, and nothing more is
	// stored.
	other := newInstall(t)
	e, _, stderr = transferEnv(other.url, []string{"import", "--from", "auth0", hashes, "--mint-ids", mapping}, files{}, acceptBcrypt)
	if code := run(t, e); code != exitRefused || !strings.Contains(stderr.String(), "never overwrites") {
		t.Fatalf("an existing mapping file: %d %s", code, stderr)
	}
	if n := len(eventsOf(t, other.url, auth.EventUsersImported)); n != 0 {
		t.Fatalf("the refused import recorded %d imports", n)
	}
}

func TestSourceImportRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		args    func(t *testing.T) []string
		more    []string
		nonEmpt bool
		want    string
	}{
		{"bcrypt while accept_bcrypt is off", func(t *testing.T) []string {
			return []string{"--from", "clerk", sourceFixture(t, "clerk_users.csv", nil)}
		}, nil, false, "accept_bcrypt"},
		{"an unknown column", func(t *testing.T) []string {
			return []string{"--from", "supabase", sourceFixture(t, "supabase_users.csv", func(s string) string {
				return strings.Replace(s, ",identities\n", ",identities,phone\n", 1)
			})}
		}, []string{acceptBcrypt}, false, `doesn't know: the column "phone"`},
		{"a target that isn't empty", func(t *testing.T) []string {
			return []string{"--from", "supabase", sourceFixture(t, "supabase_users.csv", nil)}
		}, []string{acceptBcrypt}, true, "--merge"},
		{"no file", func(*testing.T) []string { return []string{"--from", "auth0"} }, nil, false, "--users"},
		{"an identity", func(t *testing.T) []string {
			return []string{"--from", "auth0", sourceFixture(t, "auth0_password_hashes.jsonl", nil), "--identity", "/k"}
		}, nil, false, "applies only to --from tensile"},
		{"--users for Clerk", func(t *testing.T) []string {
			return []string{"--from", "clerk", sourceFixture(t, "clerk_users.csv", nil), "--users", "/u"}
		}, nil, false, "--users applies only"},
		{"--mint-ids for a tensile export", func(*testing.T) []string {
			return []string{"/export.jsonl.age", "--mint-ids", "/ids.csv"}
		}, nil, false, "--mint-ids applies only"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dst := newInstall(t)
			if tc.nonEmpt {
				dst.seed(t, dst.ks.totpKeyring(time.Now()))
			}
			e, _, stderr := transferEnv(dst.url, append([]string{"import"}, tc.args(t)...), files{}, tc.more...)
			if code := run(t, e); code != exitRefused || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("code %d, want %d with %q: %s", code, exitRefused, tc.want, stderr)
			}
			if n := len(eventsOf(t, dst.url, auth.EventUsersImported)); n != map[bool]int{false: 0, true: 1}[tc.nonEmpt] {
				t.Errorf("the refused import recorded %d imports", n)
			}
		})
	}
}
