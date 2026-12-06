package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/bcrypt"

	auth "tensile.tools/auth"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/totp"
)

var exportAt = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// install is a migrated SQLite install whose keys exist, as after its
// first start.
type install struct {
	url string
	db  *database
	ks  *keySet
}

func newInstall(t *testing.T) *install {
	t.Helper()
	url := sqliteURL(t)
	db := migrated(t, url)
	master, err := parseMasterKey(testMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.prepareKeys(t.Context(), master, time.Now()); err != nil {
		t.Fatal(err)
	}
	ks, err := db.loadKeys(t.Context(), master)
	if err != nil {
		t.Fatal(err)
	}
	return &install{url: url, db: db, ks: ks}
}

// seed stores ada, with an address, a bcrypt password, and TOTP sealed
// under keys, and an agent.
func (in *install) seed(t *testing.T, keys totp.Keyring) {
	t.Helper()
	st, err := sqlitestore.New(t.Context(), in.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	h, err := bcrypt.GenerateFromPassword([]byte("correct horse battery"), 10)
	if err != nil {
		t.Fatal(err)
	}
	const u = auth.UserID("usr_ada")
	sealed, err := totp.SealSecret(keys, u, bytes.Repeat([]byte{3}, 20))
	if err != nil {
		t.Fatal(err)
	}
	imp := auth.Import{
		Users: []auth.UserExport{{
			User:     u,
			Email:    &auth.EmailRecord{Key: "ada@example.com", Address: "ada@example.com", User: u, CreatedAt: exportAt, VerifiedAt: exportAt},
			Password: &auth.PasswordRecord{User: u, Hash: string(h), Version: 1, ChangedAt: exportAt},
			TOTP:     &auth.TOTPRecord{User: u, Sealed: sealed, LastStep: 7, CreatedAt: exportAt, ConfirmedAt: exportAt},
		}},
		Agents: []auth.Agent{{ID: "agt_1", Owner: u, Name: "Claude Code", Scopes: []string{"repo"}, CreatedAt: exportAt, ClaimedAt: exportAt}},
	}
	if _, err := st.ImportUsers(t.Context(), imp, auth.Event{Kind: auth.EventUsersImported, At: exportAt}); err != nil {
		t.Fatal(err)
	}
}

// transferEnv is an Env for export and import on url, with files and
// terminals as a test sets them.
func transferEnv(url string, args []string, fs files, more ...string) (e Env, stdout, stderr *syncBuffer) {
	e, stdout, stderr = testEnv(args, serveEnv(url, more...)...)
	e.ReadFile = fs.read
	return e, stdout, stderr
}

func ageKey(t *testing.T) (id *age.HybridIdentity, recipient string) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id, id.Recipient().String()
}

func run(t *testing.T, e Env) int {
	t.Helper()
	return Main(t.Context(), e)
}

func TestExportAndImportRoundTrip(t *testing.T) {
	t.Parallel()
	src := newInstall(t)
	src.seed(t, src.ks.totpKeyring(time.Now()))
	id, recipient := ageKey(t)
	out := filepath.Join(t.TempDir(), "export.jsonl.age")
	e, _, stderr := transferEnv(src.url, []string{"export", "--out", out, "--recipient", recipient}, files{})
	if code := run(t, e); code != exitOK {
		t.Fatalf("export: %d %s", code, stderr)
	}
	if !strings.Contains(stderr.String(), "Exported 1 users and 1 agents") {
		t.Errorf("export output: %s", stderr)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", info, err)
	}
	evs := eventsOf(t, src.url, auth.EventExportStarted, auth.EventUsersExported)
	if len(evs) != 2 || evs[0].Source != "cli" || evs[1].Count != 1 || evs[0].Detail == "" {
		t.Errorf("export events: %+v", evs)
	}

	// Import into an empty install with other keys, passing accept_bcrypt.
	dst := newInstall(t)
	idFile := files{"/run/age-key": id.String()}
	e, _, stderr = transferEnv(dst.url, []string{"import", out, "--identity", "/run/age-key"}, idFile, "TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true")
	if code := run(t, e); code != exitOK {
		t.Fatalf("import: %d %s", code, stderr)
	}
	// ada signs in with her password through the server's own route, and
	// the bcrypt hash is replaced with Argon2id.
	a := buildOn(t, dst.url, "TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true")
	srv := httptest.NewServer(a.mux)
	t.Cleanup(srv.Close)
	body := strings.NewReader(`{"email":"ada@example.com","password":"correct horse battery"}`)
	res, err := http.Post(srv.URL+"/auth/password/sign-in", "application/json", body) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sign-in after import: %d", res.StatusCode)
	}
	if n, cerr := dst.db.countBcrypt(t.Context()); cerr != nil || n != 0 {
		t.Errorf("bcrypt hashes after sign-in: %d %v", n, cerr)
	}
	// The TOTP secret opens under the target's keys, as the same user.
	st, err := sqlitestore.New(t.Context(), dst.db.sql)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.TOTP(t.Context(), "usr_ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := totp.OpenSecret(dst.ks.totpKeyring(time.Now()), "usr_ada", rec.Sealed); err != nil || rec.LastStep != 7 {
		t.Errorf("imported TOTP: last step %d, %v", rec.LastStep, err)
	}
}

// buildOn builds a server on url, as serve does, without listening.
func buildOn(t *testing.T, url string, more ...string) *app {
	t.Helper()
	cfg, err := loadConfig(Env{Environ: serveEnv(url, more...), ReadFile: files{}.read, Getuid: func() int { return 1 }}, nil, modeServe)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	d, closeDeps, err := openDeps(t.Context(), cfg, modeServe, Env{}, log, openOptions{migrate: "auto", wait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeDeps)
	a, err := build(cfg, modeServe, d, log)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func eventsOf(t *testing.T, url string, kinds ...auth.EventKind) []auth.Event {
	t.Helper()
	db := openTestDB(t, url)
	st, err := sqlitestore.New(t.Context(), db.sql)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := st.ListEvents(t.Context(), auth.EventFilter{Kinds: kinds, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestExportRefusals(t *testing.T) {
	t.Parallel()
	_, recipient := ageKey(t)
	cases := []struct {
		name string
		// prepare returns the arguments after export, and may change the
		// install and the Env.
		prepare func(t *testing.T, in *install, e *Env) []string
		more    []string
		want    string
	}{
		{"no recipient without a terminal", func(t *testing.T, _ *install, _ *Env) []string {
			return []string{"--out", filepath.Join(t.TempDir(), "x.age")}
		}, nil, "standard input isn't a terminal"},
		{"a classic X25519 recipient", func(t *testing.T, _ *install, _ *Env) []string {
			return []string{"--out", filepath.Join(t.TempDir(), "x.age"), "--recipient", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"}
		}, nil, "post-quantum"},
		{"standard output is a terminal", func(_ *testing.T, _ *install, e *Env) []string {
			e.StdoutTerminal = func() bool { return true }
			return []string{"--out", "-", "--recipient", recipient}
		}, nil, "terminal"},
		{"the output file exists", func(t *testing.T, _ *install, _ *Env) []string {
			path := filepath.Join(t.TempDir(), "x.age")
			if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if b, err := os.ReadFile(path); err != nil || string(b) != "keep me" {
					t.Errorf("the existing file changed: %q %v", b, err)
				}
			})
			return []string{"--out", path, "--recipient", recipient}
		}, nil, "never overwrites"},
		{"a wrong master key", func(t *testing.T, _ *install, _ *Env) []string {
			return []string{"--out", filepath.Join(t.TempDir(), "x.age"), "--recipient", recipient}
		}, []string{"TENSILE_AUTH_MASTER_KEY=" + otherMasterKey}, "master"},
		{"a TOTP secret that doesn't open", func(t *testing.T, in *install, _ *Env) []string {
			other := totp.Keyring{Primary: "gone", Keys: map[string][]byte{"gone": bytes.Repeat([]byte{5}, 32)}}
			in.seed(t, other)
			return []string{"--out", filepath.Join(t.TempDir(), "x.age"), "--recipient", recipient}
		}, nil, "TOTP"},
		{"a pending migration", func(t *testing.T, in *install, _ *Env) []string {
			sch, err := in.db.schemas(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			deleteVersion(t, in.db, serverVersionTable, sch.serverWant)
			return []string{"--out", filepath.Join(t.TempDir(), "x.age"), "--recipient", recipient}
		}, nil, "migrate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t)
			e, _, stderr := transferEnv(in.url, nil, files{}, tc.more...)
			args := tc.prepare(t, in, &e)
			e.Args = append([]string{"export"}, args...)
			if code := run(t, e); code != exitRefused || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("code %d, want %d with %q: %s", code, exitRefused, tc.want, stderr)
			}
			// A refused export leaves no file behind, except one that
			// existed before.
			for i, a := range args {
				if a == "--out" && tc.name != "the output file exists" && args[i+1] != "-" {
					if _, err := os.Stat(args[i+1]); !os.IsNotExist(err) {
						t.Errorf("the refused export left %s: %v", args[i+1], err)
					}
				}
			}
		})
	}
}

func TestExportPrintsAPassphraseOnATerminal(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.seed(t, in.ks.totpKeyring(time.Now()))
	out := filepath.Join(t.TempDir(), "x.age")
	e, _, stderr := transferEnv(in.url, []string{"export", "--out", out}, files{})
	e.StdinTerminal = func() bool { return true }
	if code := run(t, e); code != exitOK {
		t.Fatalf("export: %d %s", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	phrase := lines[len(lines)-1]
	if len(strings.ReplaceAll(phrase, "-", "")) != 26 {
		t.Fatalf("passphrase line %q", phrase)
	}
	// Stock age opens it with the passphrase, and import does too.
	dst := newInstall(t)
	e, _, stderr = transferEnv(dst.url, []string{"import", out, "--passphrase-file", "/p", "--dry-run"}, files{"/p": phrase + "\n"},
		"TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true")
	if code := run(t, e); code != exitOK || !strings.Contains(stderr.String(), "dry run checked 1 users") {
		t.Fatalf("dry-run import: %d %s", code, stderr)
	}
	if n := len(eventsOf(t, dst.url, auth.EventUsersImported)); n != 0 {
		t.Errorf("a dry run recorded %d imports", n)
	}
}

func TestImportRefusals(t *testing.T) {
	t.Parallel()
	src := newInstall(t)
	src.seed(t, src.ks.totpKeyring(time.Now()))
	id, recipient := ageKey(t)
	file := filepath.Join(t.TempDir(), "export.jsonl.age")
	e, _, stderr := transferEnv(src.url, []string{"export", "--out", file, "--recipient", recipient}, files{})
	if code := run(t, e); code != exitOK {
		t.Fatalf("export: %d %s", code, stderr)
	}
	idFile := files{"/k": id.String()}
	cases := []struct {
		name    string
		args    []string
		fs      files
		more    []string
		nonEmpt bool
		want    string
	}{
		{"bcrypt while accept_bcrypt is off", []string{"--identity", "/k"}, idFile, nil, false, "bcrypt"},
		{"another relying party", []string{"--identity", "/k"}, idFile, []string{"TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true", "TENSILE_AUTH_ORIGINS=https://other.example.com"}, false, "relying party"},
		{"a target that isn't empty", []string{"--identity", "/k"}, idFile, []string{"TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true"}, true, "--merge"},
		{"no identity without a terminal", nil, files{}, nil, false, "--identity or --passphrase-file"},
		{"a wrong identity", []string{"--passphrase-file", "/p"}, files{"/p": "nope"}, nil, false, "decrypt"},
		{"an unknown source", []string{"--from", "okta", "--identity", "/k"}, idFile, nil, false, "isn't supported"},
		{"a wrong master key", []string{"--identity", "/k"}, idFile, []string{"TENSILE_AUTH_MASTER_KEY=" + otherMasterKey}, false, "master"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dst := newInstall(t)
			if tc.nonEmpt {
				dst.seed(t, dst.ks.totpKeyring(time.Now()))
			}
			e, _, stderr := transferEnv(dst.url, append([]string{"import", file}, tc.args...), tc.fs, tc.more...)
			if code := run(t, e); code != exitRefused || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("code %d, want %d with %q: %s", code, exitRefused, tc.want, stderr)
			}
			if n := len(eventsOf(t, dst.url, auth.EventUsersImported)); n != map[bool]int{false: 0, true: 1}[tc.nonEmpt] {
				t.Errorf("the refused import recorded %d imports", n)
			}
		})
	}
}

func TestCheckReportsBcryptHashes(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.seed(t, in.ks.totpKeyring(time.Now()))
	e, stdout, stderr := transferEnv(in.url, []string{"check"}, files{})
	if code := run(t, e); code != exitOK {
		t.Fatalf("check: %d %s", code, stderr)
	}
	if !strings.Contains(stdout.String(), "1 bcrypt password hashes remain") || !strings.Contains(stdout.String(), "accept_bcrypt is off") {
		t.Errorf("check output: %s", stdout)
	}
	e, stdout, _ = transferEnv(in.url, []string{"check"}, files{}, "TENSILE_AUTH_PASSWORDS__ACCEPT_BCRYPT=true")
	if code := run(t, e); code != exitOK || strings.Contains(stdout.String(), "Warning") {
		t.Errorf("check with accept_bcrypt: %d %s", code, stdout)
	}
}
