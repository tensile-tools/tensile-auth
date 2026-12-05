package server

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// files is an in-memory file system for ReadFile.
type files map[string]string

func (f files) read(name string) ([]byte, error) {
	s, ok := f[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

func TestEveryKeyHasOneVariableAndOneFlag(t *testing.T) {
	t.Parallel()
	seenEnv, seenFlag := map[string]bool{}, map[string]bool{}
	var c Config
	for _, k := range keys() {
		if seenEnv[k.env()] || seenFlag[k.flag()] {
			t.Errorf("%s: variable %s or flag --%s is not unique", k.path, k.env(), k.flag())
		}
		seenEnv[k.env()], seenFlag[k.flag()] = true, true
		if !strings.HasPrefix(k.env(), EnvPrefix) {
			t.Errorf("%s: variable %s lacks the prefix", k.path, k.env())
		}
		// Every key is settable from a string.
		if err := k.set(&c, "x"); err != nil && !strings.Contains(err.Error(), `"x"`) {
			t.Errorf("%s isn't settable: %v", k.path, err)
		}
	}
	if got := (key{path: "passwords.mailer_url", secret: true}).env(); got != "TENSILE_AUTH_PASSWORDS__MAILER_URL" {
		t.Errorf("env = %s", got)
	}
}

func TestConfigPrecedence(t *testing.T) {
	t.Parallel()
	file := files{"/c.toml": "listen = \":1\"\npreset = \"consumer@1\"\n[log]\nformat = \"text\"\n"}
	cases := []struct {
		name    string
		args    []string
		environ []string
		want    func(Config) string // "" when right
	}{
		{"defaults", nil, nil, func(c Config) string {
			if c.Listen != ":8080" || c.OpsListen != ":9090" || c.Preset != "standard@1" || c.Migrate != "auto" ||
				c.ShutdownTimeout.Duration != 8*time.Second || !c.Passwords.Enabled || !c.Cache.Enabled || c.Log.Format != "json" {
				return "defaults differ from the design"
			}
			return ""
		}},
		{"file over defaults", []string{"--config", "/c.toml"}, nil, func(c Config) string {
			if c.Listen != ":1" || c.Log.Format != "text" || c.OpsListen != ":9090" {
				return "file didn't apply"
			}
			return ""
		}},
		{"file named by the environment", nil, []string{"TENSILE_AUTH_CONFIG=/c.toml"}, func(c Config) string {
			if c.Listen != ":1" {
				return "TENSILE_AUTH_CONFIG didn't apply"
			}
			return ""
		}},
		{"environment over file", []string{"--config", "/c.toml"}, []string{"TENSILE_AUTH_LISTEN=:2", "TENSILE_AUTH_LOG__FORMAT=json"}, func(c Config) string {
			if c.Listen != ":2" || c.Log.Format != "json" || c.Preset != "consumer@1" {
				return "environment didn't override the file"
			}
			return ""
		}},
		{"flags over environment", []string{"--config", "/c.toml", "--listen", ":3", "--log.format=text"}, []string{"TENSILE_AUTH_LISTEN=:2"}, func(c Config) string {
			if c.Listen != ":3" || c.Log.Format != "text" {
				return "flags didn't override the environment"
			}
			return ""
		}},
		{"lists and booleans", []string{"--passwords.enabled=false"}, []string{"TENSILE_AUTH_ORIGINS=https://a.example, https://b.example", "TENSILE_AUTH_SHUTDOWN_TIMEOUT=3s"}, func(c Config) string {
			if !slices.Equal(c.Origins, []string{"https://a.example", "https://b.example"}) || c.Passwords.Enabled || c.ShutdownTimeout.Duration != 3*time.Second {
				return "lists, booleans, or durations didn't parse"
			}
			return ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _, err := load(defaults(), sources{args: tc.args, environ: tc.environ, readFile: file.read})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if msg := tc.want(c); msg != "" {
				t.Error(msg)
			}
		})
	}
}

func TestSecretsComeFromFiles(t *testing.T) {
	t.Parallel()
	fsys := files{"/run/secrets/key": "c2VjcmV0\n", "/run/secrets/db": "postgres://u:p@db/auth\r\n"}
	cases := []struct {
		name    string
		args    []string
		environ []string
		wantKey string
		wantDB  string
		wantErr string
	}{
		{"variable", nil, []string{"TENSILE_AUTH_MASTER_KEY=abc"}, "abc", "", ""},
		{
			"_FILE variable, line break trimmed", nil,
			[]string{"TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/key", "TENSILE_AUTH_DATABASE_URL_FILE=/run/secrets/db"},
			"c2VjcmV0", "postgres://u:p@db/auth", "",
		},
		{"file flag", []string{"--master-key-file", "/run/secrets/key"}, nil, "c2VjcmV0", "", ""},
		{"both forms", nil, []string{"TENSILE_AUTH_MASTER_KEY=a", "TENSILE_AUTH_MASTER_KEY_FILE=/run/secrets/key"}, "", "", "both set"},
		{"missing file", nil, []string{"TENSILE_AUTH_MASTER_KEY_FILE=/nope"}, "", "", "reading /nope"},
		{"_FILE on a key that isn't secret", nil, []string{"TENSILE_AUTH_LISTEN_FILE=/run/secrets/key"}, "", "", "TENSILE_AUTH_LISTEN_FILE matches no setting"},
		{"no plain flag for a secret", []string{"--master-key", "abc"}, nil, "", "", "flag provided but not defined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _, err := load(defaults(), sources{args: tc.args, environ: tc.environ, readFile: fsys.read})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if c.MasterKey != tc.wantKey || c.DatabaseURL != tc.wantDB {
				t.Errorf("master key %q, database %q", c.MasterKey, c.DatabaseURL)
			}
		})
	}
}

func TestUnknownKeysAndVariablesStopTheServer(t *testing.T) {
	t.Parallel()
	fsys := files{
		"/typo.toml":   "listen = \":1\"\nlisten_addr = \":2\"\n[passwords]\nmailer = \"smtp://x\"\n",
		"/bad.toml":    "listen = [\n",
		"/types.toml":  "listen = 8080\n",
		"/stdin.toml":  "origins = \"https://a.example\"\n",
		"/oauth.toml":  "[[federation.providers]]\nid = \"x\"\n",
		"/default.txt": "",
	}
	cases := []struct {
		name    string
		args    []string
		environ []string
		want    []string
	}{
		{"unknown keys in the file", []string{"--config=/typo.toml"}, nil, []string{`unknown key "listen_addr"`, `unknown key "passwords.mailer"`}},
		{"unknown table", []string{"--config=/oauth.toml"}, nil, []string{`unknown key "federation.providers`}},
		{"bad TOML", []string{"--config=/bad.toml"}, nil, []string{"/bad.toml"}},
		{"wrong type in the file", []string{"--config=/types.toml"}, nil, []string{"/types.toml"}},
		{"a named file that's missing", []string{"--config=/missing.toml"}, nil, []string{"/missing.toml"}},
		{
			"misspelled variable", nil,
			[]string{"TENSILE_AUTH_DATABSE_URL=postgres://x", "TENSILE_AUTH_PASSWORDS_MAILER_URL=smtp://x"},
			[]string{"TENSILE_AUTH_DATABSE_URL matches no setting", "TENSILE_AUTH_PASSWORDS_MAILER_URL matches no setting"},
		},
		{
			"bad value", nil,
			[]string{"TENSILE_AUTH_CACHE__ENABLED=maybe", "TENSILE_AUTH_SHUTDOWN_TIMEOUT=soon"},
			[]string{"TENSILE_AUTH_CACHE__ENABLED", "TENSILE_AUTH_SHUTDOWN_TIMEOUT"},
		},
		{"unknown flag", []string{"--lsiten=:1"}, nil, []string{"lsiten"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := load(defaults(), sources{args: tc.args, environ: tc.environ, readFile: fsys.read})
			if err == nil {
				t.Fatal("load succeeded")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestOtherVariablesAreIgnored(t *testing.T) {
	t.Parallel()
	_, _, err := load(defaults(), sources{environ: []string{"HOME=/root", "TENSILE_OTHER=1", "PATH=/bin"}, readFile: files{}.read})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
}
