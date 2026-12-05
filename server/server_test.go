package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for the server's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// testMasterKey is a valid master key, for tests only.
var testMasterKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// testEnv returns an Env with environ, no configuration file, and an
// unprivileged user.
func testEnv(args []string, environ ...string) (e Env, stdout, stderr *syncBuffer) {
	out, errOut := &syncBuffer{}, &syncBuffer{}
	return Env{
		Args: args, Environ: environ, Stdout: out, Stderr: errOut,
		ReadFile: files{}.read, Getuid: func() int { return 65532 },
	}, out, errOut
}

// running is a server started by startServer.
type running struct {
	api, ops string
	stderr   *syncBuffer
	stop     func() int
}

// startServer runs Main in the background until stop is called, and
// waits until it listens.
func startServer(t *testing.T, e Env, stderr *syncBuffer) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan [2]string, 1)
	e.Listening = func(api, ops string) { addrs <- [2]string{api, ops} }
	code := make(chan int, 1)
	go func() { code <- Main(ctx, e) }()
	select {
	case a := <-addrs:
		r := &running{api: "http://" + a[0], ops: "http://" + a[1], stderr: stderr}
		var once sync.Once
		var c int
		r.stop = func() int { once.Do(func() { cancel(); c = <-code }); return c }
		t.Cleanup(func() { r.stop() })
		return r
	case c := <-code:
		cancel()
		t.Fatalf("server exited with %d: %s", c, stderr)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("server didn't listen: %s", stderr)
	}
	return nil
}

func get(t *testing.T, url string) (status int, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return do(t, req)
}

func do(t *testing.T, req *http.Request) (status int, body string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

var devArgs = []string{"dev", "--listen=127.0.0.1:0", "--ops-listen=127.0.0.1:0", "--log.format=text"}

func TestDevServesHealthAndTheAuthRoutes(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv(devArgs)
	srv := startServer(t, e, stderr)
	if code, body := get(t, srv.ops+"/livez"); code != http.StatusOK {
		t.Errorf("livez: %d %s", code, body)
	}
	if code, body := get(t, srv.ops+"/readyz"); code != http.StatusOK {
		t.Errorf("readyz: %d %s", code, body)
	}
	if code, body := get(t, srv.api+"/auth/client/index.js"); code != http.StatusOK || !strings.Contains(body, "createAuthClient") {
		t.Errorf("client: %d", code)
	}
	if code, _ := get(t, srv.api+"/auth/me"); code != http.StatusUnauthorized {
		t.Errorf("me without a session: %d", code)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.api+"/auth/passkey/sign-in/begin", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if code, body := do(t, req); code != http.StatusOK || !strings.Contains(body, `"rpId":"localhost"`) {
		t.Errorf("sign-in begin: %d %s", code, body)
	}
	// The ops port serves no auth routes, and the API port no health.
	if code, _ := get(t, srv.ops+"/auth/me"); code != http.StatusNotFound {
		t.Errorf("ops serves /auth: %d", code)
	}
	if code, _ := get(t, srv.api+"/livez"); code != http.StatusNotFound {
		t.Errorf("API serves /livez: %d", code)
	}
	if code := srv.stop(); code != exitOK {
		t.Errorf("exit %d: %s", code, stderr)
	}
}

// validServe is a configuration that passes every check that doesn't
// need the database.
func validServe() []string {
	return []string{
		"TENSILE_AUTH_ORIGINS=https://app.example.com",
		"TENSILE_AUTH_MASTER_KEY=" + testMasterKey,
		"TENSILE_AUTH_PASSWORDS__MAILER_URL=smtps://mail:secret@smtp.example.com",
	}
}

// with returns environ with the variables in set replaced or added, and
// those named in unset removed.
func with(environ, set []string, unset ...string) []string {
	out := []string{}
	drop := map[string]bool{}
	for _, u := range unset {
		drop[u] = true
	}
	for _, kv := range set {
		name, _, _ := strings.Cut(kv, "=")
		drop[name] = true
	}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !drop[name] {
			out = append(out, kv)
		}
	}
	return append(out, set...)
}

func TestStartupRefusals(t *testing.T) {
	t.Parallel()
	base := with(validServe(), []string{"TENSILE_AUTH_DATABASE_URL=postgres://u:hunter2@db.internal/auth"})
	cases := []struct {
		name    string
		args    []string
		environ []string
		uid     int
		want    string
	}{
		{"no database_url", nil, with(base, nil, "TENSILE_AUTH_DATABASE_URL"), 0, "database_url is missing"},
		{"database_url of another kind", nil, with(base, []string{"TENSILE_AUTH_DATABASE_URL=mysql://u:hunter2@db/auth"}), 0, "isn't a postgres:// URL"},
		{"relative SQLite path", nil, with(base, []string{"TENSILE_AUTH_DATABASE_URL=sqlite://auth.db"}), 0, "absolute path"},
		{"no origins", nil, with(base, nil, "TENSILE_AUTH_ORIGINS"), 0, "origins is missing"},
		{"http origin outside localhost", nil, with(base, []string{"TENSILE_AUTH_ORIGINS=http://app.example.com"}), 0, "uses http://"},
		{"origin with a path", nil, with(base, []string{"TENSILE_AUTH_ORIGINS=https://app.example.com/app"}), 0, "isn't a scheme and host"},
		{"rp_id not a suffix", nil, with(base, []string{"TENSILE_AUTH_RP_ID=other.example"}), 0, `rp_id "other.example" isn't the host`},
		{"rp_id not a suffix of every origin", nil, with(base, []string{"TENSILE_AUTH_ORIGINS=https://app.example.com,https://app.other.example", "TENSILE_AUTH_RP_ID=example.com"}), 0, "https://app.other.example"},
		{"rp_id a bare top-level domain", nil, with(base, []string{"TENSILE_AUTH_RP_ID=com"}), 0, "isn't a registrable domain"},
		{"no master key", nil, with(base, nil, "TENSILE_AUTH_MASTER_KEY"), 0, "master_key is missing"},
		{"short master key", nil, with(base, []string{"TENSILE_AUTH_MASTER_KEY=c2hvcnQ="}), 0, "master_key isn't 32 bytes"},
		{"passwords without a mailer", nil, with(base, nil, "TENSILE_AUTH_PASSWORDS__MAILER_URL"), 0, "without passwords.mailer_url"},
		{"http mailer outside loopback", nil, with(base, []string{"TENSILE_AUTH_PASSWORDS__MAILER_URL=http://mail.example.com/hook"}), 0, "http:// outside loopback"},
		{"mailer of another kind", nil, with(base, []string{"TENSILE_AUTH_PASSWORDS__MAILER_URL=ftp://mail.example.com"}), 0, "isn't smtp, smtps, or https"},
		{"passkey-only preset with passwords", nil, with(base, []string{"TENSILE_AUTH_PRESET=passkey-only@1"}), 0, "has no passwords"},
		{"password preset with passwords off", nil, with(base, []string{"TENSILE_AUTH_PASSWORDS__ENABLED=false"}), 0, "set preset to passkey-only@1"},
		{"unknown preset", nil, with(base, []string{"TENSILE_AUTH_PRESET=lax@1"}), 0, "unknown preset"},
		{"bad migrate mode", nil, with(base, []string{"TENSILE_AUTH_MIGRATE=sometimes"}), 0, "isn't auto, check, or off"},
		{"bad trusted proxy", nil, with(base, []string{"TENSILE_AUTH_TRUSTED_PROXIES=10.0.0.1"}), 0, "isn't a CIDR"},
		{"same listener twice", nil, with(base, []string{"TENSILE_AUTH_OPS_LISTEN=:8080"}), 0, "the same address"},
		{"memory rate limits on Postgres", nil, with(base, []string{"TENSILE_AUTH_RATE_LIMITS__BACKEND=memory"}), 0, "replicas wouldn't share"},
		{"postgres rate limits on SQLite", nil, with(base, []string{"TENSILE_AUTH_DATABASE_URL=sqlite:///tmp/x.db", "TENSILE_AUTH_RATE_LIMITS__BACKEND=postgres"}), 0, "isn't: set rate_limits.backend to memory"},
		{"unknown variable", nil, with(base, []string{"TENSILE_AUTH_ORIGIN=https://app.example.com"}), 0, "TENSILE_AUTH_ORIGIN matches no setting"},
		{"bad value", nil, with(base, []string{"TENSILE_AUTH_PASSWORDS__ENABLED=yes please"}), 0, "isn't true or false"},
		{"http hooks outside loopback", nil, with(base, []string{"TENSILE_AUTH_HOOKS__URL=http://app.example.com/hooks"}), 0, "hooks.url uses http:// outside loopback"},
		{"webhooks of another kind", nil, with(base, []string{"TENSILE_AUTH_WEBHOOKS__URL=ftp://app.example.com/hooks"}), 0, "webhooks.url must use https://"},
		{"root", nil, base, 1, "runs as root"},
		{"dev with another origin", []string{"--origins=https://app.example.com"}, nil, 0, "dev serves localhost only"},
		{"dev with hooks", []string{"--hooks.url=https://localhost/hooks"}, nil, 0, "dev has no signing secret"},
		{"dev with a database", []string{"--log.format=text"}, []string{"TENSILE_AUTH_DATABASE_URL=postgres://db/auth"}, 0, "dev keeps everything in memory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := append([]string{"check"}, tc.args...)
			if strings.HasPrefix(tc.name, "dev") {
				args = append([]string{"dev"}, tc.args...)
			}
			e, _, stderr := testEnv(args, tc.environ...)
			if tc.uid == 1 {
				e.Getuid = func() int { return 0 }
			}
			if code := Main(t.Context(), e); code != exitRefused {
				t.Fatalf("exit %d, want %d: %s", code, exitRefused, stderr)
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr %q lacks %q", stderr, tc.want)
			}
			// A refusal never echoes a secret.
			for _, secret := range []string{"hunter2", testMasterKey, "mail:secret"} {
				if strings.Contains(stderr.String(), secret) {
					t.Errorf("stderr echoes the secret %q", secret)
				}
			}
		})
	}
}

func TestCheckReportsEveryRefusalAtOnce(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv([]string{"check"}, "TENSILE_AUTH_MIGRATE=never")
	if code := Main(t.Context(), e); code != exitRefused {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"origins is missing", "database_url is missing", "master_key is missing", "isn't auto, check, or off"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv([]string{"serv"})
	if code := Main(t.Context(), e); code != exitUsage || !strings.Contains(stderr.String(), `unknown command "serv"`) {
		t.Errorf("exit %d: %s", code, stderr)
	}
}

func TestHelpPrintsTheCommands(t *testing.T) {
	t.Parallel()
	e, stdout, _ := testEnv([]string{"help"})
	if code := Main(t.Context(), e); code != exitOK || !strings.Contains(stdout.String(), "dev ") {
		t.Errorf("exit %d: %s", code, stdout)
	}
}

func TestEveryHelpFormPrintsTheUsage(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"help", "-h", "-help", "--help"} {
		e, stdout, stderr := testEnv([]string{arg})
		code := Main(t.Context(), e)
		if code != exitOK || stdout.String() != usage || stderr.String() != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, stdout, stderr)
		}
	}
}

func TestEachCommandPrintsItsOwnUsage(t *testing.T) {
	t.Parallel()
	for name := range commands {
		for _, args := range [][]string{{name, "-help"}, {name, "-h"}, {name, "--help"}, {"help", name}} {
			e, stdout, stderr := testEnv(args)
			code := Main(t.Context(), e)
			out := stdout.String()
			if code != exitOK || stderr.String() != "" ||
				!strings.HasPrefix(out, "Usage: tensile-auth-server "+name+" ") {
				t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, stderr)
			}
		}
	}
}

func TestCommandUsageListsTheConfigurationFlags(t *testing.T) {
	t.Parallel()
	e, stdout, _ := testEnv([]string{"serve", "-help"})
	Main(t.Context(), e)
	for _, want := range []string{"--config FILE", "--listen VALUE", "--master-key-file FILE"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("serve -help lacks %q:\n%s", want, stdout)
		}
	}
}

func TestHelpAfterArgumentsStillPrintsUsage(t *testing.T) {
	t.Parallel()
	e, stdout, _ := testEnv([]string{"import", "backup.age", "--dry-run", "-h"})
	if code := Main(t.Context(), e); code != exitOK || !strings.HasPrefix(stdout.String(), "Usage: tensile-auth-server import ") {
		t.Errorf("exit %d: %s", code, stdout)
	}
}

func TestHelpAfterTheTerminatorIsAnArgument(t *testing.T) {
	t.Parallel()
	e, stdout, _ := testEnv([]string{"check", "--", "-h"})
	if code := Main(t.Context(), e); code == exitOK || stdout.String() != "" {
		t.Errorf("exit %d: %s", code, stdout)
	}
}

func TestHelpForAnUnknownCommandIsAUsageError(t *testing.T) {
	t.Parallel()
	e, _, stderr := testEnv([]string{"help", "serv"})
	if code := Main(t.Context(), e); code != exitUsage || !strings.Contains(stderr.String(), `unknown command "serv"`) {
		t.Errorf("exit %d: %s", code, stderr)
	}
}
