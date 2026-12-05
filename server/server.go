// Package server is the tensile-auth server: the library packaged as one
// binary, so apps in any language can use it over HTTP. The app proxies
// /auth/ to it, so sessions stay in __Host- cookies on the app's own
// origin.
//
// The binary in cmd/tensile-auth-server calls [Main]. Tests and Go apps
// can call Main too, to start a server in-process. The design is in
// docs/design/server.md.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// Env is what Main reads and writes, so a test can run it without the
// process's own arguments, environment, files, or user.
type Env struct {
	// Args are the arguments after the program name.
	Args []string
	// Environ is the environment, as KEY=value strings.
	Environ []string
	Stdout  io.Writer
	Stderr  io.Writer
	// ReadFile reads the configuration file and _FILE secrets.
	ReadFile func(name string) ([]byte, error)
	// Getuid returns the process's user ID.
	Getuid func() int
	// Stdin is standard input. StdinTerminal and StdoutTerminal report
	// whether standard input and output are terminals; nil means not.
	Stdin          io.Reader
	StdinTerminal  func() bool
	StdoutTerminal func() bool
	// ReadPassword reads a line from the terminal without echoing it.
	ReadPassword func() ([]byte, error)
	// Listening, when set, is called with the API and ops addresses once
	// the server accepts connections.
	Listening func(api, ops string)

	// routes, when set, mounts more routes, for tests.
	routes func(*authhttp.Mux, *auth.Service)
	// connectWait, when set, replaces how long the server retries a
	// Postgres that doesn't answer, for tests.
	connectWait time.Duration
}

func (e Env) wait() time.Duration {
	if e.connectWait > 0 {
		return e.connectWait
	}
	return connectWait
}

func (e Env) stdinTerminal() bool  { return e.StdinTerminal != nil && e.StdinTerminal() }
func (e Env) stdoutTerminal() bool { return e.StdoutTerminal != nil && e.StdoutTerminal() }

// OSEnv returns the process's own Env.
func OSEnv() Env {
	stdin, stdout := int(os.Stdin.Fd()), int(os.Stdout.Fd())
	return Env{
		Args: os.Args[1:], Environ: os.Environ(), Stdout: os.Stdout, Stderr: os.Stderr,
		ReadFile: os.ReadFile, Getuid: os.Getuid, Stdin: os.Stdin,
		StdinTerminal:  func() bool { return term.IsTerminal(stdin) },
		StdoutTerminal: func() bool { return term.IsTerminal(stdout) },
		ReadPassword:   func() ([]byte, error) { return term.ReadPassword(stdin) },
	}
}

// Exit codes.
const (
	exitOK      = 0
	exitRefused = 1 // a startup refusal or a failed command
	exitUsage   = 2 // an unknown command or a bad flag
)

const usage = `Usage: tensile-auth-server [command] [flags]

Commands:
  serve    start the server (the default)
  dev      start a server with an in-memory store on localhost
  check    load the configuration, run every startup check, and exit
  migrate  apply pending migrations and exit
  health   ask the local server's ops port whether it is ready
  app-key  create NAME, revoke ID, or list: manage the keys apps call
           /v1 with
  export   write every sign-in record to one age-encrypted file:
           [--out FILE] [--recipient KEY]... [--recipients-file FILE]
           [--skip-totp]
  import   FILE [--identity FILE] [--passphrase-file FILE] [--dry-run]
           [--merge] [--drop-passkeys]: read an export into this install;
           or --from auth0|clerk|supabase FILE [--users FILE]
           [--mint-ids FILE] [--dry-run] [--merge]: read another
           product's export files (--users is Auth0's bulk user export)
  admin    grant USER, revoke USER, list, or invite: manage who may
           use the admin API under /admin/
  keys     status, rotate KIND, rewrap --new-master-key-file PATH, or
           webhook-secret: show and rotate the keys sealed under the
           master key, and print the secret that signs mail webhooks
`

// commands are the subcommands, by name.
var commands = map[string]func(context.Context, Env, []string) error{
	"serve":   func(ctx context.Context, e Env, args []string) error { return runServe(ctx, e, args, modeServe) },
	"dev":     func(ctx context.Context, e Env, args []string) error { return runServe(ctx, e, args, modeDev) },
	"check":   runCheck,
	"migrate": runMigrate,
	"health":  runHealth,
	"keys":    runKeys,
	"app-key": runAppKey,
	"export":  runExport,
	"import":  runImport,
	"admin":   runAdmin,
}

// Main runs the command in e.Args until ctx ends, and returns the exit
// code. Cancel ctx on SIGTERM to shut the server down in order.
func Main(ctx context.Context, e Env) int {
	cmd, args := "serve", e.Args
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprint(e.Stdout, usage)
		return exitOK
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	help := wantsHelp(args)
	if cmd == "help" {
		if len(args) == 0 {
			fmt.Fprint(e.Stdout, usage)
			return exitOK
		}
		cmd, help = args[0], true
	}
	run, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(e.Stderr, "tensile-auth-server: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
	if help {
		fmt.Fprint(e.Stdout, commandUsage(cmd))
		return exitOK
	}
	err := run(ctx, e, args)
	if err != nil {
		for line := range strings.SplitSeq(err.Error(), "\n") {
			fmt.Fprintf(e.Stderr, "tensile-auth-server: %s\n", line)
		}
		return exitRefused
	}
	return exitOK
}

// loadConfig reads and checks the configuration for m.
func loadConfig(e Env, args []string, m mode) (*Config, error) {
	base := defaults()
	if m == modeDev {
		base.Listen, base.OpsListen = "localhost:8080", "localhost:9090"
		base.Origins = []string{"http://localhost:8080"}
	}
	cfg, rest, err := load(base, sources{args: args, environ: e.Environ, readFile: e.ReadFile})
	if err != nil {
		return nil, fmt.Errorf("%w:\n%w", errRefused, err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("%w: unexpected arguments %q", errRefused, rest)
	}
	resolve(&cfg)
	if err := validate(&cfg, m, e.Getuid()); err != nil {
		return nil, fmt.Errorf("%w:\n%w", errRefused, err)
	}
	return &cfg, nil
}

// runCheck loads the configuration and runs every startup check without
// serving.
func runCheck(ctx context.Context, e Env, args []string) error {
	cfg, err := loadConfig(e, args, modeServe)
	if err != nil {
		return err
	}
	log := newLogger(e.Stderr, cfg.Log.Format)
	d, closeDeps, err := openDeps(ctx, cfg, modeServe, e, log, openOptions{wait: e.wait()})
	if err != nil {
		return fmt.Errorf("%w:\n%w", errRefused, err)
	}
	defer closeDeps()
	if _, err := build(cfg, modeServe, d, log); err != nil { //nolint:contextcheck // auth.New takes no context
		return fmt.Errorf("%w:\n%w", errRefused, err)
	}
	fmt.Fprintln(e.Stdout, "The configuration passes every startup check.")
	if d.db != nil {
		return reportBcrypt(ctx, cfg, d.db, e.Stdout)
	}
	return nil
}

// runServe starts the server and serves until ctx ends.
func runServe(ctx context.Context, e Env, args []string, m mode) error {
	cfg, err := loadConfig(e, args, m)
	if err != nil {
		return err
	}
	log := newLogger(e.Stderr, cfg.Log.Format)
	d, closeDeps, err := openDeps(ctx, cfg, m, e, log, openOptions{migrate: cfg.Migrate, wait: e.wait()})
	if err != nil {
		return fmt.Errorf("%w:\n%w", errRefused, err)
	}
	defer closeDeps()
	d.routes = e.routes
	a, err := build(cfg, m, d, log) //nolint:contextcheck // auth.New takes no context
	if err != nil {
		return fmt.Errorf("%w:\n%w", errRefused, err)
	}
	return a.serve(ctx, e)
}

// serve listens on both ports until ctx ends, then shuts down in order:
// readiness fails, the API stops accepting connections, in-flight
// requests get up to shutdown_timeout, and only then does svc.Run stop,
// which flushes failure counts and seals the audit log once more.
func (a *app) serve(ctx context.Context, e Env) error {
	var lc net.ListenConfig
	apiLn, err := lc.Listen(ctx, "tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("%w: listen %s: %w", errRefused, a.cfg.Listen, err)
	}
	opsLn, err := lc.Listen(ctx, "tcp", a.cfg.OpsListen)
	if err != nil {
		return errors.Join(fmt.Errorf("%w: ops_listen %s: %w", errRefused, a.cfg.OpsListen, err), apiLn.Close())
	}
	runCtx, stopRun := context.WithCancel(context.WithoutCancel(ctx))
	defer stopRun()
	runDone := runService(runCtx, a.svc)
	bgCtx, stopBackground := context.WithCancel(context.WithoutCancel(ctx))
	var bg sync.WaitGroup
	for _, f := range a.deps.background {
		bg.Go(func() { f(bgCtx) })
	}
	defer func() { stopBackground(); bg.Wait() }()
	o := newOps(a.log)
	for _, c := range a.deps.ready {
		o.add(c.name, c.check)
	}
	o.add("service", func(context.Context) error {
		select {
		case <-runDone:
			return errors.New("the audit writer stopped")
		default:
			return nil
		}
	})
	api := &http.Server{Handler: a.mux, ReadHeaderTimeout: readHeaderTimeout, ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn)}
	if a.deps.events != nil {
		// Event streams never end by themselves, so shutdown ends them.
		api.RegisterOnShutdown(a.deps.events.closeAll)
	}
	if a.v1 != nil {
		// An approval wait lasts up to 60 seconds, longer than
		// shutdown_timeout, so shutdown ends it.
		api.RegisterOnShutdown(a.v1.endWaits)
	}
	opsSrv := &http.Server{Handler: o.handler(), ReadHeaderTimeout: readHeaderTimeout}
	failed := make(chan error, 2)
	go func() { failed <- ignoreClosed(api.Serve(apiLn)) }()
	go func() { failed <- ignoreClosed(opsSrv.Serve(opsLn)) }()
	a.log.LogAttrs(ctx, slog.LevelInfo, "serving",
		slog.String("api", apiLn.Addr().String()), slog.String("ops", opsLn.Addr().String()),
		slog.String("preset", a.cfg.Preset), slog.Any("origins", a.cfg.Origins))
	if e.Listening != nil {
		e.Listening(apiLn.Addr().String(), opsLn.Addr().String())
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-failed:
	}
	o.stopping.Store(true)
	a.log.LogAttrs(ctx, slog.LevelInfo, "shutting down", slog.Duration("timeout", a.cfg.ShutdownTimeout.Duration))
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.ShutdownTimeout.Duration)
	defer cancel()
	if err := api.Shutdown(shutdown); err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "in-flight requests outlived shutdown_timeout", slog.String("error", err.Error()))
	}
	stopRun()
	<-runDone
	opsCtx, opsCancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer opsCancel()
	return errors.Join(serveErr, opsSrv.Shutdown(opsCtx))
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// runMigrate applies pending migrations of both sets and exits, for
// operators who migrate in a job before a rollout.
func runMigrate(ctx context.Context, e Env, args []string) error {
	cfg, err := loadConfig(e, args, modeServe)
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, cfg.DatabaseURL, e.wait())
	if err != nil {
		return fmt.Errorf("%w:\n%w", errRefused, err)
	}
	defer db.close()
	if merr := db.migrate(ctx); merr != nil {
		return merr
	}
	s, err := db.schemas(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "The database is at library schema %d and server schema %d.\n", s.libraryHave, s.serverHave)
	return nil
}

// runHealth asks the ops port of the local server for /readyz: the
// image's HEALTHCHECK, which works without a shell. It reads only
// ops_listen, so it needs no secret.
func runHealth(ctx context.Context, e Env, args []string) error {
	cfg, _, err := load(defaults(), sources{args: args, environ: e.Environ, readFile: e.ReadFile})
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.OpsListen)
	if err != nil {
		return fmt.Errorf("ops_listen %q isn't host:port", cfg.OpsListen)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", http.NoBody)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("the server's ops port doesn't answer: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", strings.TrimSpace(string(body)))
	}
	fmt.Fprintln(e.Stdout, "ready")
	return nil
}
