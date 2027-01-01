package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/oauth"
)

// browser is an HTTP client with a cookie jar that trusts the test
// server's certificate.
func browser(t *testing.T, pool *x509.CertPool) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		Timeout:   10 * time.Second,
	}
}

func form(t *testing.T, c *http.Client, target string, v url.Values) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(v.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s: %d: %s", target, resp.StatusCode, body)
	}
	return string(body)
}

// approveInBrowser signs in as user on the demo page and approves the
// device code on the device page, as a person would.
func approveInBrowser(t *testing.T, c *http.Client, base, user, code string) {
	t.Helper()
	form(t, c, base+"/login", url.Values{"user": {user}, "next": {"/login/device"}})
	confirm := form(t, c, base+oauth.DefaultDevicePage, url.Values{"user_code": {code}})
	if !strings.Contains(confirm, "GitHub CLI") {
		t.Fatalf("the device page doesn't name the client: %s", confirm)
	}
	done := form(t, c, base+oauth.DefaultDevicePage, url.Values{"user_code": {code}, "decision": {"approve"}})
	if !strings.Contains(done, "Device connected") {
		t.Fatalf("approving the device failed: %s", done)
	}
}

func newTLS(t *testing.T) (*App, *httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	a, err := New(Config{Issuer: "https://" + srv.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = a
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return a, srv, pool
}

// postJSON posts a form and decodes the JSON response.
func postJSON(t *testing.T, c *http.Client, target string, v url.Values, bearer string) map[string]any {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(v.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "token "+bearer)
	}
	return decode(t, c, req)
}

func text(m map[string]any, k string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

func decode(t *testing.T, c *http.Client, req *http.Request) map[string]any {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: %d: %v", req.Method, req.URL, resp.StatusCode, err)
	}
	out["_scopes"] = resp.Header.Get("X-Oauth-Scopes")
	return out
}

// TestGitHubEndpoints walks through what gh does, without gh: the device
// flow, the scope check, and the GraphQL viewer query.
func TestGitHubEndpoints(t *testing.T) {
	t.Parallel()
	_, srv, pool := newTLS(t)
	c := browser(t, pool)
	dev := postJSON(t, c, srv.URL+oauth.PathDeviceCode,
		url.Values{"client_id": {oauth.GitHubCLIClientID}, "scope": {"repo read:org gist"}}, "")
	code, device := text(dev, "user_code"), text(dev, "device_code")
	approveInBrowser(t, browser(t, pool), srv.URL, "alice", code)
	tok := postJSON(t, c, srv.URL+oauth.PathToken, url.Values{
		"client_id": {oauth.GitHubCLIClientID}, "grant_type": {string(oauth.GrantDeviceCode)}, "device_code": {device},
	}, "")
	access := text(tok, "access_token")
	if !strings.HasPrefix(access, "tso_") {
		t.Fatalf("token response = %v", tok)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v3/meta", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if meta := decode(t, c, req); meta["installed_version"] != "3.22.0" {
		t.Fatalf("GET /api/v3/meta without a token = %v", meta)
	}
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v3/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token "+access)
	if root := decode(t, c, req); root["_scopes"] != "gist, read:org, repo" {
		t.Fatalf("GET /api/v3/: X-OAuth-Scopes %q", root["_scopes"])
	}
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v3/user", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token "+access)
	if user := decode(t, c, req); user["login"] != "alice" {
		t.Fatalf("GET /api/v3/user = %v", user)
	}
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/graphql",
		strings.NewReader(`{"query":"query UserCurrent{viewer{login}}"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token "+access)
	gql := decode(t, c, req)
	if !strings.Contains(fmt.Sprint(gql["data"]), "login:alice") {
		t.Fatalf("GraphQL viewer = %v", gql)
	}
}

func TestTokensPage(t *testing.T) {
	t.Parallel()
	a, srv, pool := newTLS(t)
	c := browser(t, pool)
	form(t, c, srv.URL+"/login", url.Values{"user": {"alice"}})
	page := form(t, c, srv.URL+"/settings/tokens", url.Values{"name": {"ci"}, "scope": {"repo", "read:org"}})
	pat := regexp.MustCompile(`tsp_[0-9A-Za-z]{49}`).FindString(page)
	if pat == "" {
		t.Fatalf("the tokens page shows no new token: %s", page)
	}
	p, err := a.Service.Authenticate(t.Context(), pat)
	if err != nil || p.Kind != auth.SessionPAT || !p.Has("read:org") || p.Has("gist") {
		t.Fatalf("PAT principal = %+v, %v", p, err)
	}
}

// TestRealGH runs the gh CLI against the server: "gh auth login --web"
// through the device flow, "gh auth status", "gh api user", and
// "gh auth login --with-token" with a personal access token. gh only
// talks HTTPS on port 443, and only honors SSL_CERT_FILE on Linux, so the
// test runs only when TENSILE_AUTH_GH_E2E=1. Set TENSILE_AUTH_GH to choose
// the gh binary.
func TestRealGH(t *testing.T) {
	if os.Getenv("TENSILE_AUTH_GH_E2E") != "1" {
		t.Skip("set TENSILE_AUTH_GH_E2E=1 to run gh against the server on port 443")
	}
	ghBin := os.Getenv("TENSILE_AUTH_GH")
	if ghBin == "" {
		var err error
		if ghBin, err = exec.LookPath("gh"); err != nil {
			t.Fatal("gh isn't installed")
		}
	}
	dir := t.TempDir()
	cert, pemBytes, err := SelfSigned("localhost")
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	if err = os.WriteFile(certFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{Issuer: "https://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", ":443")
	if err != nil {
		t.Fatalf("listening on port 443: %v", err)
	}
	srv := &http.Server{
		Handler: a, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() {
		if serveErr := srv.ServeTLS(lis, "", ""); !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("serving: %v", serveErr)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)

	env := ghEnv(dir, certFile)
	gh := func(stdin string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, ghBin, args...)
		cmd.Env, cmd.Stdin = env, strings.NewReader(stdin)
		out, runErr := cmd.CombinedOutput()
		t.Logf("$ gh %s\n%s", strings.Join(args, " "), out)
		return string(out), runErr
	}
	if out, ghErr := gh("", "--version"); ghErr != nil {
		t.Fatalf("gh --version: %v: %s", ghErr, out)
	}

	// gh auth login --web: gh prints the code, polls, and finishes once a
	// person approves the code on the device page.
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	login := exec.CommandContext(ctx, ghBin, "auth", "login", "--hostname", "localhost", "--web",
		"--git-protocol", "https", "--insecure-storage")
	login.Env = env
	stderr, err := login.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	login.Stdout = io.Discard
	if err = login.Start(); err != nil {
		t.Fatal(err)
	}
	codePattern := regexp.MustCompile(`[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}`)
	lines := bufio.NewScanner(stderr)
	var code string
	for code == "" && lines.Scan() {
		t.Logf("gh auth login: %s", lines.Text())
		code = codePattern.FindString(lines.Text())
	}
	if code == "" {
		t.Fatal("gh auth login printed no one-time code")
	}
	approveInBrowser(t, browser(t, pool), "https://localhost", "alice", code)
	for lines.Scan() {
		t.Logf("gh auth login: %s", lines.Text())
	}
	if err = login.Wait(); err != nil {
		t.Fatalf("gh auth login --web: %v", err)
	}

	if out, ghErr := gh("", "auth", "status", "--hostname", "localhost"); ghErr != nil ||
		!strings.Contains(out, "Logged in to localhost account alice") {
		t.Fatalf("gh auth status: %v: %s", ghErr, out)
	}
	if out, ghErr := gh("", "api", "--hostname", "localhost", "user"); ghErr != nil || !strings.Contains(out, `"login":"alice"`) {
		t.Fatalf("gh api user: %v: %s", ghErr, out)
	}
	out, err := gh("", "auth", "token", "--hostname", "localhost")
	if err != nil {
		t.Fatalf("gh auth token: %v", err)
	}
	p, err := a.Service.Authenticate(t.Context(), strings.TrimSpace(out))
	if err != nil || p.Kind != auth.SessionOAuth || p.Client != oauth.GitHubCLIClientID || p.User != "alice" {
		t.Fatalf("the token gh stored = %+v, %v", p, err)
	}
	if out, ghErr := gh("", "auth", "logout", "--hostname", "localhost", "--user", "alice"); ghErr != nil {
		t.Fatalf("gh auth logout: %v: %s", ghErr, out)
	}

	// gh auth login --with-token: gh checks X-OAuth-Scopes for repo and
	// read:org.
	_, human, err := a.Service.StartSession(t.Context(), "bob", auth.StartOptions{Scopes: Scopes})
	if err != nil {
		t.Fatal(err)
	}
	narrow, _, err := a.Service.CreatePAT(t.Context(), human, auth.PATSpec{Name: "narrow", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if out, ghErr := gh(narrow.Reveal()+"\n", "auth", "login", "--hostname", "localhost", "--with-token", "--insecure-storage"); ghErr == nil ||
		!strings.Contains(out, "read:org") {
		t.Fatalf("gh accepted a token without read:org: %s", out)
	}
	pat, _, err := a.Service.CreatePAT(t.Context(), human, auth.PATSpec{Name: "gh", Scopes: []string{"read:org", "repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if out, ghErr := gh(pat.Reveal()+"\n", "auth", "login", "--hostname", "localhost", "--with-token", "--insecure-storage"); ghErr != nil {
		t.Fatalf("gh auth login --with-token: %v: %s", ghErr, out)
	}
	if out, ghErr := gh("", "api", "--hostname", "localhost", "user"); ghErr != nil || !strings.Contains(out, `"login":"bob"`) {
		t.Fatalf("gh api user with a PAT: %v: %s", ghErr, out)
	}
	if err := a.Service.RevokeUser(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	if out, ghErr := gh("", "api", "--hostname", "localhost", "user"); ghErr == nil {
		t.Fatalf("gh api user with a revoked PAT succeeded: %s", out)
	}
}

// ghEnv returns an environment for gh that uses only dir: a throwaway
// config directory and home, the test certificate, and no tokens from the
// caller's environment.
func ghEnv(dir, certFile string) []string {
	drop := []string{
		"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST",
		"GH_CONFIG_DIR", "HOME", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
	}
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(drop, name) {
			env = append(env, kv)
		}
	}
	return append(env,
		"GH_CONFIG_DIR="+filepath.Join(dir, "gh"), "HOME="+dir, "XDG_CONFIG_HOME="+filepath.Join(dir, "config"),
		"SSL_CERT_FILE="+certFile, "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1", "NO_COLOR=1",
		"GIT_CONFIG_GLOBAL="+filepath.Join(dir, "gitconfig"), "GH_TELEMETRY=false", "DO_NOT_TRACK=1",
	)
}

func TestLocalPathRefusesOtherHosts(t *testing.T) {
	for _, next := range []string{
		"", "x", "//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example",
		"https://evil.example/", "/%09/evil.example\t",
	} {
		if got := localPath(next); got != "/" {
			t.Errorf("localPath(%q) = %q, want /", next, got)
		}
	}
	if got := localPath("/device?user_code=ABCD-EFGH"); got != "/device?user_code=ABCD-EFGH" {
		t.Errorf("localPath kept a local path as %q", got)
	}
}
