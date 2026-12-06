package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const oauthConfig = `
[oauth]
enabled = true

[[oauth.clients]]
id = "cli"
name = "Test CLI"
native = true
grants = ["device_code"]
scopes = ["repo:read"]

[[oauth.resources]]
uri = "https://mcp.example.com/mcp"
name = "Test MCP"
scopes = ["repo:read"]
`

func TestTheOAuthProviderMountsFromTheConfiguration(t *testing.T) {
	t.Parallel()
	s := newV1ServerFiles(t, files{"/etc/tensile-auth/config.toml": oauthConfig}, nil)
	if s.a.provider == nil {
		t.Fatal("no provider")
	}
	get := func(path string, out any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.url+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	var disc struct {
		Issuer        string `json:"issuer"`
		DeviceCodeURL string `json:"device_authorization_endpoint"`
	}
	get("/.well-known/openid-configuration", &disc)
	if disc.Issuer != appOrigin || !strings.HasPrefix(disc.DeviceCodeURL, appOrigin+"/login/device/code") {
		t.Errorf("discovery: %+v", disc)
	}
	// The key set is the server's sealed OpenID Connect keys.
	var set struct {
		Keys []struct {
			KeyID string `json:"kid"`
			D     string `json:"d"`
		} `json:"keys"`
	}
	get("/login/oauth/keys", &set)
	cur, ok := s.a.deps.keys.current(kindOIDC, time.Now())
	if !ok || len(set.Keys) != 1 || set.Keys[0].KeyID != cur.id || set.Keys[0].D != "" {
		t.Errorf("key set: %+v, want the public half of %s", set, cur.id)
	}
	// A configured client starts the device flow.
	form := url.Values{"client_id": {"cli"}, "scope": {"repo:read"}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/login/device/code", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var dev struct {
		UserCode string `json:"user_code"`
	}
	if err := json.NewDecoder(res.Body).Decode(&dev); err != nil || res.StatusCode != http.StatusOK || dev.UserCode == "" {
		t.Errorf("device code: %d %v", res.StatusCode, err)
	}
}

func TestOAuthConfigurationRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ file, want string }{
		"clients while oauth is off": {"[[oauth.clients]]\nid = \"x\"\nname = \"x\"\ngrants = [\"device_code\"]\n", "oauth.enabled is false"},
		"an http issuer":             {"[oauth]\nenabled = true\nissuer = \"http://auth.example.com\"\n", "oauth.issuer must be an https:// URL"},
		"an http resource":           {"[oauth]\nenabled = true\n[[oauth.resources]]\nuri = \"http://mcp.example.com/mcp\"\nname = \"m\"\nscopes = [\"a\"]\n", "must be an absolute https:// URI"},
		"an http resource on a public host with a loopback name": {"[oauth]\nenabled = true\n[[oauth.resources]]\nuri = \"http://localhost.example.com/mcp\"\nname = \"m\"\nscopes = [\"a\"]\n", "must be an absolute https:// URI"},
		"an unknown grant":      {"[oauth]\nenabled = true\n[[oauth.clients]]\nid = \"x\"\nname = \"x\"\ngrants = [\"implicit\"]\n", "grant \"implicit\""},
		"a short secret hash":   {"[oauth]\nenabled = true\n[[oauth.clients]]\nid = \"x\"\nname = \"x\"\ngrants = [\"device_code\"]\nsecret_sha256 = [\"abcd\"]\n", "isn't 64 hex digits"},
		"an unknown client key": {"[oauth]\nenabled = true\n[[oauth.clients]]\nid = \"x\"\nsecret = \"hunter2\"\n", "unknown key"},
	} {
		e := Env{Environ: serveEnv("sqlite:///tmp/x.db", "TENSILE_AUTH_CONFIG=/c.toml"), ReadFile: files{"/c.toml": tc.file}.read, Getuid: func() int { return 1 }}
		_, err := loadConfig(e, nil, modeServe)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// A resource on a loopback host may use http, as the OAuth provider
// allows, so an MCP server can run on a laptop without TLS.
func TestOAuthLoopbackResource(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"http://localhost:3000/mcp", "http://127.0.0.1:3000/mcp", "http://[::1]:3000/mcp"} {
		file := "[oauth]\nenabled = true\n[[oauth.resources]]\nuri = \"" + uri + "\"\nname = \"m\"\nscopes = [\"a\"]\n"
		e := Env{Environ: serveEnv("sqlite:///tmp/x.db", "TENSILE_AUTH_CONFIG=/c.toml"), ReadFile: files{"/c.toml": file}.read, Getuid: func() int { return 1 }}
		if _, err := loadConfig(e, nil, modeServe); err != nil && strings.Contains(err.Error(), "oauth resource") {
			t.Errorf("%s: %v", uri, err)
		}
	}
}
