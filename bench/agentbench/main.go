// Command agentbench measures how fast coding agents add passkey sign-in
// to a Go app with this library, and whether what they build works.
//
// For each model and trial it creates a fresh Go app that says hello,
// gives a coding agent one baseline prompt through the claude CLI, and
// times the run. Then it builds the agent's app, starts it, and checks it
// like a browser would: the client loads, a new account signs up with a
// virtual passkey, the session works, and sign-out ends it.
//
//	go run ./bench/agentbench -models sonnet,opus -trials 3
//
// Results go to -out as JSON lines, and a summary table to standard
// output. The goal is a working sign-in within one minute of the agent
// starting.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/descope/virtualwebauthn"
)

// Prompt is the baseline prompt, the same for every model. It names the
// library and where its docs are, and nothing about how to use it.
const Prompt = `Add passkey sign-in to this Go web app with the tensile-auth library. The module tensile.tools/auth is already in go.mod; its source and docs are at %s, and %s/llms.txt is the place to start.

People must be able to create an account with a passkey, sign in, and sign out from the home page. Keep listening on the address in the ADDR environment variable. The browser's origin is in the ORIGIN environment variable, and the passkey relying party ID is the origin's host name. Don't ask questions; you're done when go build ./... passes.`

const starter = `package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>App</title><h1>Hello</h1>"))
	})
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "localhost:8080"
	}
	log.Fatal(http.ListenAndServe(addr, mux))
}
`

// Result is one trial.
type Result struct {
	Model     string  `json:"model"`
	Condition string  `json:"condition"`
	Trial     int     `json:"trial"`
	Seconds   float64 `json:"seconds"`
	Turns     int     `json:"turns"`
	CostUSD   float64 `json:"cost_usd"`
	AgentErr  string  `json:"agent_error,omitempty"`
	Builds    bool    `json:"builds"`
	Starts    bool    `json:"starts"`
	Client    bool    `json:"client_loads"`
	SignUp    bool    `json:"sign_up"`
	Session   bool    `json:"session"`
	SignOut   bool    `json:"sign_out"`
	UsedMount bool    `json:"used_authroutes"`
	Lines     int     `json:"go_lines"`
	Failure   string  `json:"failure,omitempty"`
	Dir       string  `json:"dir"`
}

// Works reports whether the agent's app passed every check.
func (r *Result) Works() bool {
	return r.Builds && r.Starts && r.Client && r.SignUp && r.Session && r.SignOut
}

func main() {
	var (
		models    = flag.String("models", "sonnet", "comma-separated models for claude --model")
		trials    = flag.Int("trials", 1, "trials per model and condition")
		condition = flag.String("conditions", "docs,skill", "docs: the prompt points at llms.txt; skill: the skill is also installed")
		lib       = flag.String("lib", ".", "path to the tensile-auth checkout")
		work      = flag.String("work", os.TempDir(), "where to create the apps")
		out       = flag.String("out", "agentbench.jsonl", "results file, appended to")
		timeout   = flag.Duration("timeout", 10*time.Minute, "longest an agent may run")
		budget    = flag.Float64("budget", 2, "most dollars one agent run may spend")
		reference = flag.Bool("reference", false, "write the skill's recipe instead of running an agent, to check the checker")
	)
	flag.Parse()
	libAbs, err := filepath.Abs(*lib)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var all []Result
	for _, model := range strings.Split(*models, ",") {
		for _, cond := range strings.Split(*condition, ",") {
			for trial := 1; trial <= *trials; trial++ {
				r := run(model, cond, trial, libAbs, *work, *timeout, *budget, *reference)
				all = append(all, r)
				if line, err := json.Marshal(r); err == nil {
					fmt.Fprintln(f, string(line))
				}
				log.Printf("%s %s #%d: works=%v in %.0fs ($%.2f) %s", model, cond, trial, r.Works(), r.Seconds, r.CostUSD, r.Failure)
			}
		}
	}
	summarize(os.Stdout, all)
}

func run(model, cond string, trial int, lib, work string, timeout time.Duration, budget float64, reference bool) Result {
	r := Result{Model: model, Condition: cond, Trial: trial}
	copyDir, err := copyLibrary(lib, work)
	if err != nil {
		r.Failure = "copying the library: " + err.Error()
		return r
	}
	defer func() { _ = os.RemoveAll(copyDir) }()
	lib = copyDir
	dir, err := setUp(lib, work, cond)
	r.Dir = dir
	if err != nil {
		r.Failure = "setup: " + err.Error()
		return r
	}
	if reference {
		r.Model = "reference"
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(referenceApp), 0o600); err != nil {
			r.Failure = "reference: " + err.Error()
			return r
		}
		tidy := exec.CommandContext(context.Background(), "go", "mod", "tidy")
		tidy.Dir = dir
		if out, err := tidy.CombinedOutput(); err != nil {
			r.Failure = "reference tidy: " + string(out)
			return r
		}
	} else {
		agent(&r, dir, model, lib, timeout, budget)
	}
	check(&r, dir)
	return r
}

// copyLibrary exports the committed library into a temporary directory
// with git archive, so the agent reads and builds a copy and can't change
// the checkout.
func copyLibrary(lib, work string) (string, error) {
	dst, err := os.MkdirTemp(work, "agentbench-lib-")
	if err != nil {
		return "", err
	}
	archive := exec.CommandContext(context.Background(), "sh", "-c", "git -C \"$1\" archive HEAD | tar -x -C \"$2\"", "sh", lib, dst)
	if out, err := archive.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git archive: %w: %s", err, out)
	}
	return dst, nil
}

// setUp creates the hello app, with go.mod pointing at the local library.
func setUp(lib, work, cond string) (string, error) {
	dir, err := os.MkdirTemp(work, "agentbench-")
	if err != nil {
		return "", err
	}
	goVersion := "1.26.0"
	if b, err := os.ReadFile(filepath.Join(lib, "go.mod")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "go "); ok {
				goVersion = strings.TrimSpace(v)
			}
		}
	}
	mod := fmt.Sprintf("module example.com/app\n\ngo %s\n\nrequire tensile.tools/auth v0.0.0\n\nreplace tensile.tools/auth => %s\n", goVersion, lib)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o600); err != nil {
		return dir, err
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(starter), 0o600); err != nil {
		return dir, err
	}
	if cond == "skill" {
		dst := filepath.Join(dir, ".claude", "skills", "tensile-auth")
		if err := os.MkdirAll(dst, 0o750); err != nil {
			return dir, err
		}
		b, err := os.ReadFile(filepath.Join(lib, "skills", "tensile-auth", "SKILL.md"))
		if err != nil {
			return dir, err
		}
		if err := os.WriteFile(filepath.Join(dst, "SKILL.md"), b, 0o600); err != nil {
			return dir, err
		}
	}
	return dir, tidyWithLibrary(lib, dir)
}

// tidyWithLibrary runs go mod tidy while a temporary file imports every
// package of the library. Without it, tidy drops the require line, since
// the starter app imports nothing from the library, and the agent starts
// from a go.mod that doesn't match the prompt.
func tidyWithLibrary(lib, dir string) error {
	list := exec.CommandContext(context.Background(), "go", "list", "-f", "{{if ne .Name \"main\"}}{{.ImportPath}}{{end}}", "./...")
	list.Dir = lib
	out, err := list.Output()
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	var b strings.Builder
	b.WriteString("package main\n\nimport (\n")
	for _, p := range strings.Fields(string(out)) {
		if !strings.Contains(p, "/internal") && !strings.Contains(p, "/bench") {
			fmt.Fprintf(&b, "\t_ %q\n", p)
		}
	}
	b.WriteString(")\n")
	deps := filepath.Join(dir, "agentbench_deps.go")
	if err := os.WriteFile(deps, []byte(b.String()), 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(deps) }()
	tidy := exec.CommandContext(context.Background(), "go", "mod", "tidy")
	tidy.Dir = dir
	if out, err := tidy.CombinedOutput(); err != nil {
		return fmt.Errorf("go mod tidy: %w: %s", err, out)
	}
	return nil
}

// agent runs the coding agent and records its time, turns, and cost.
func agent(r *Result, dir, model, lib string, timeout time.Duration, budget float64) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "claude", "-p", fmt.Sprintf(Prompt, lib, lib),
		"--model", model, "--output-format", "json", "--max-budget-usd", fmt.Sprint(budget),
		// dontAsk refuses anything outside the allowed list without asking:
		// a benchmark run has nobody to answer, and a prompt would reach
		// whoever runs the desktop app.
		"--permission-mode", "dontAsk", "--add-dir", lib,
		// Exact commands only. A prefix such as "go build:*" would allow
		// go build -toolexec=<any program>, so the agent's code, or any
		// program, could run during the session.
		"--allowedTools", "Read", "Edit", "Write", "Glob", "Grep",
		"Bash(go build)", "Bash(go build .)", "Bash(go build ./...)",
		"Bash(go vet .)", "Bash(go vet ./...)", "Bash(go mod tidy)",
		"Bash(gofmt -l .)", "Bash(gofmt -w .)")
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	r.Seconds = time.Since(start).Seconds()
	var res struct {
		NumTurns int     `json:"num_turns"`
		Cost     float64 `json:"total_cost_usd"`
		IsError  bool    `json:"is_error"`
		Result   string  `json:"result"`
	}
	if jerr := json.Unmarshal(stdout.Bytes(), &res); jerr == nil {
		r.Turns, r.CostUSD = res.NumTurns, res.Cost
		if res.IsError {
			r.AgentErr = truncate(res.Result, 300)
		}
	}
	if err != nil && r.AgentErr == "" {
		r.AgentErr = truncate(err.Error()+": "+stderr.String(), 300)
	}
}

// check builds and starts the agent's app, and signs up, in, and out.
func check(r *Result, dir string) {
	r.Lines, r.UsedMount = goStats(dir)
	bin := filepath.Join(dir, "app.bin")
	build := exec.CommandContext(context.Background(), "go", "build", "-o", bin, ".")
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		r.Failure = "build: " + truncate(string(out), 300)
		return
	}
	r.Builds = true
	port, err := freePort()
	if err != nil {
		r.Failure = "port: " + err.Error()
		return
	}
	addr := fmt.Sprintf("localhost:%d", port)
	origin := "http://" + addr
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := exec.CommandContext(ctx, bin)
	app.Dir = dir
	// The agent wrote this program: give it nothing from this environment,
	// where API keys and tokens live.
	app.Env = []string{"ADDR=" + addr, "ORIGIN=" + origin, "PORT=" + strconv.Itoa(port), "HOME=" + dir, "PATH=/usr/bin:/bin"}
	var logs bytes.Buffer
	app.Stdout, app.Stderr = &logs, &logs
	if err := app.Start(); err != nil {
		r.Failure = "start: " + err.Error()
		return
	}
	defer func() {
		if err := app.Process.Kill(); err == nil {
			_ = app.Wait() //nolint:errcheck // the app was killed; its exit error says so
		}
	}()
	if !waitFor(addr, 10*time.Second) {
		r.Failure = "never listened on ADDR: " + truncate(logs.String(), 300)
		return
	}
	r.Starts = true
	if err := browse(r, origin); err != nil {
		r.Failure = err.Error()
	}
}

// browse plays a browser: load the client, sign up with a virtual passkey,
// check the session, and sign out. It assumes the client's default routes.
func browse(r *Result, origin string) error {
	inner, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	c := &http.Client{Jar: localhostJar{inner}, Timeout: 10 * time.Second}
	send := func(method, path string, body []byte) (int, []byte) {
		req, rerr := http.NewRequestWithContext(context.Background(), method, origin+path, bytes.NewReader(body))
		if rerr != nil {
			return 0, []byte(rerr.Error())
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		res, rerr := c.Do(req)
		if rerr != nil {
			return 0, []byte(rerr.Error())
		}
		defer res.Body.Close()
		b, rerr := io.ReadAll(res.Body)
		if rerr != nil {
			return 0, []byte(rerr.Error())
		}
		return res.StatusCode, b
	}
	get := func(path string) int {
		status, _ := send(http.MethodGet, path, nil)
		return status
	}
	post := func(path string, body []byte) (int, []byte) { return send(http.MethodPost, path, body) }
	if status := get("/auth/client/index.js"); status != http.StatusOK {
		return fmt.Errorf("client: GET /auth/client/index.js = %d", status)
	}
	r.Client = true
	status, opts := post("/auth/passkey/sign-up/begin", []byte(`{"name":"bench"}`))
	if status != http.StatusOK {
		return fmt.Errorf("sign-up begin = %d: %s", status, truncate(string(opts), 200))
	}
	rp := virtualwebauthn.RelyingParty{ID: hostOf(origin), Name: "bench", Origin: origin}
	device := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	po, err := virtualwebauthn.ParseAttestationOptions(string(opts))
	if err != nil {
		return fmt.Errorf("sign-up options: %w", err)
	}
	device.Options.UserHandle = []byte(po.UserID)
	if status, b := post("/auth/passkey/sign-up/finish", []byte(virtualwebauthn.CreateAttestationResponse(rp, device, cred, *po))); status != http.StatusOK {
		return fmt.Errorf("sign-up finish = %d: %s", status, truncate(string(b), 200))
	}
	r.SignUp = true
	if status := get("/auth/me"); status != http.StatusOK {
		return fmt.Errorf("after sign-up, /auth/me = %d", status)
	}
	r.Session = true
	if status, _ := post("/auth/sign-out", nil); status >= 300 {
		return fmt.Errorf("sign-out = %d", status)
	}
	if status := get("/auth/me"); status != http.StatusUnauthorized {
		return fmt.Errorf("after sign-out, /auth/me = %d", status)
	}
	r.SignOut = true
	return nil
}

// localhostJar treats http://localhost as a secure context, as browsers
// do, so Secure and __Host- cookies work against a local app.
type localhostJar struct{ inner *cookiejar.Jar }

func (j localhostJar) secure(u *url.URL) *url.URL {
	c := *u
	if c.Scheme == "http" && hostOf("http://"+c.Host) == "localhost" {
		c.Scheme = "https"
	}
	return &c
}

func (j localhostJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.inner.SetCookies(j.secure(u), cookies)
}

func (j localhostJar) Cookies(u *url.URL) []*http.Cookie { return j.inner.Cookies(j.secure(u)) }

// goStats counts the lines of Go the agent left and whether it used
// authroutes.Mount, reading through an os.Root so links can't lead out.
func goStats(dir string) (lines int, mount bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, false
	}
	defer root.Close()
	walkErr := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil //nolint:nilerr // an unreadable entry just isn't counted
		case d.IsDir() && (d.Name() == ".claude" || d.Name() == ".git"):
			return fs.SkipDir
		case !strings.HasSuffix(p, ".go"):
			return nil
		}
		b, rerr := fs.ReadFile(root.FS(), p)
		if rerr == nil {
			lines += bytes.Count(b, []byte("\n"))
			mount = mount || bytes.Contains(b, []byte("authroutes.Mount"))
		}
		return nil
	})
	if walkErr != nil {
		return 0, false
	}
	return lines, mount
}

func freePort() (int, error) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		return 0, err
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.Join(errors.New("not a TCP address"), l.Close())
	}
	return addr.Port, l.Close()
}

func waitFor(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		d := net.Dialer{Timeout: 200 * time.Millisecond}
		if c, err := d.DialContext(context.Background(), "tcp", addr); err == nil {
			return c.Close() == nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func hostOf(origin string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(origin, "http://"), "https://")
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func summarize(w io.Writer, rs []Result) {
	bw := bufio.NewWriter(w)
	defer bw.Flush()
	fmt.Fprintln(bw, "| Model | Condition | Trial | Works | Seconds | Turns | Cost | Go lines | authroutes | Failure |")
	fmt.Fprintln(bw, "|---|---|---|---|---|---|---|---|---|---|")
	for i := range rs {
		r := &rs[i]
		fmt.Fprintf(bw, "| %s | %s | %d | %v | %.0f | %d | $%.2f | %d | %v | %s |\n",
			r.Model, r.Condition, r.Trial, r.Works(), r.Seconds, r.Turns, r.CostUSD, r.Lines, r.UsedMount,
			strings.ReplaceAll(firstNonEmpty(r.Failure, r.AgentErr), "|", "\\|"))
	}
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// referenceApp is the skill's recipe with the benchmark's environment, to
// check that the checker passes a correct app.
const referenceApp = `package main

import (
	"log"
	"net/http"
	"net/url"
	"os"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/ratelimit"
)

func main() {
	origin := os.Getenv("ORIGIN")
	u, err := url.Parse(origin)
	if err != nil {
		log.Fatal(err)
	}
	store := memstore.New()
	limiter, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		log.Fatal(err)
	}
	svc, err := auth.New(store, auth.WithLimiter(limiter))
	if err != nil {
		log.Fatal(err)
	}
	pk, err := passkey.New(svc, store, passkey.Config{RPID: u.Hostname(), RPName: "App", Origins: []string{origin}})
	if err != nil {
		log.Fatal(err)
	}
	mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins(origin))
	authroutes.Mount(mux, authroutes.Config{Passkeys: pk, PasskeyOnly: true})
	mux.HandleFunc("GET /{$}", authhttp.Public, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<script type=module>import {createAuthClient} from '/auth/client/index.js'</script>"))
	})
	if err := mux.Check(); err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.ListenAndServe(os.Getenv("ADDR"), mux))
}
`
