// Command agents runs Errands, a web app where households share chores,
// bills, and errands, and where each person can hand a household to an
// AI agent. It shows tensile-auth in a complete application: passkeys and
// passwords, step-up on risky actions, agents limited to one household,
// approvals, an OAuth provider with device-flow sign-in for the CLI in
// cmd/errands, personal access tokens, a background job with its own
// identity, the audit log, and an MCP server.
//
// To run it, run:
//
//	go run ./examples/agents
//
// Then open http://localhost:8070/signin. The app keeps its data in the
// directory that -data names; see README.md for a tour.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"flag"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/oauth"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/totp"
)

func main() {
	addr := flag.String("addr", "localhost:8070", "address to listen on")
	origin := flag.String("origin", "http://localhost:8070", "origin the browser uses to reach the app")
	data := flag.String("data", defaultDataDir(), "directory for the databases, keys, and uploads")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*addr, *origin, *data, log); err != nil {
		log.Error("errands stopped", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

// defaultDataDir is a directory in the user's cache directory, or in the
// temporary directory when there's no cache directory.
func defaultDataDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "tensile-auth-agents")
}

// run serves the app until it gets SIGINT or SIGTERM.
func run(addr, origin, dataDir string, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, mux, err := newApp(ctx, origin, dataDir, os.Stdout, log)
	if err != nil {
		return err
	}
	defer func() {
		if err := app.Close(); err != nil {
			log.Error("closing the databases failed", slog.String("error", err.Error()))
		}
	}()

	// Run writes failure events and seals the audit log into its hash
	// chain once a minute. The recurring job is the app's own.
	background := make(chan struct{}, 2)
	go func() { app.svc.Run(ctx); background <- struct{}{} }()
	go func() { app.runRecurringJob(ctx, time.Minute); background <- struct{}{} }()

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Error("shutdown failed", slog.String("error", err.Error()))
		}
	}()
	log.Info("errands is listening", slog.String("sign_in", origin+"/signin"), slog.String("data", dataDir))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		stop()
		return err
	}
	<-background
	<-background
	return nil
}

// App holds the server's dependencies. Its methods are the handlers.
type App struct {
	db       *sql.DB
	svc      *auth.Service
	store    *sqlitestore.Store
	pk       *passkey.Passkeys
	provider *oauth.Provider
	uploads  *os.Root
	hooks    *webhookSender
	mail     *consoleMailer
	log      *slog.Logger
	pages    *template.Template
}

// newApp opens the databases in dataDir, creating it if it doesn't exist,
// and returns the app with every route mounted on the mux. The app prints
// its email to mail. opts are added to the service's options; tests use
// them to set the clock.
func newApp(ctx context.Context, origin, dataDir string, mail io.Writer, log *slog.Logger, opts ...auth.Option) (*App, *authhttp.Mux, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads"), 0o700); err != nil {
		return nil, nil, err
	}
	data, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, nil, err
	}
	defer data.Close()
	app := &App{log: log, mail: &consoleMailer{out: mail}, hooks: newWebhookSender(log), pages: parsePages()}
	if app.uploads, err = data.OpenRoot("uploads"); err != nil {
		return nil, nil, err
	}
	mux, err := app.open(ctx, data, origin, opts)
	if err != nil {
		return nil, nil, errors.Join(err, app.Close())
	}
	return app, mux, nil
}

// open opens the databases and mounts every route.
func (a *App) open(ctx context.Context, data *os.Root, origin string, opts []auth.Option) (*authhttp.Mux, error) {
	db, err := openDB(ctx, filepath.Join(data.Name(), "errands.db"))
	if err != nil {
		return nil, err
	}
	a.db = db
	a.hooks.db = db
	totpKey, err := loadOrCreateKey(data, "totp.key", func() ([]byte, error) { return randomBytes(32), nil })
	if err != nil {
		return nil, err
	}
	keys := totp.Keyring{Primary: "k1", Keys: map[string][]byte{"k1": totpKey}}
	// The audit key keys the address labels in the audit log. Keep it for
	// the life of the log: a new key gives every address a new label.
	auditKey, err := loadOrCreateKey(data, "audit.key", func() ([]byte, error) { return randomBytes(32), nil })
	if err != nil {
		return nil, err
	}
	opts = append([]auth.Option{auth.WithAuditKey(auditKey)}, opts...)
	st, err := newAuth(ctx, db, a.mail, origin, filepath.Join(data.Name(), "auth.db"), keys, a.log, opts...)
	if err != nil {
		return nil, err
	}
	a.svc, a.pk, a.store = st.svc, st.pk, st.store
	if a.provider, err = newProvider(st.svc, st.store, origin, data); err != nil {
		return nil, err
	}

	a.mountRoutes(st.mux)
	a.mountProvider(st.mux)
	if err := a.mountMCP(st.mux, origin); err != nil {
		return nil, err
	}
	a.mountPages(st.mux)
	// Check fails if a route has no rule, so no route is open by mistake.
	if err := st.mux.Check(); err != nil {
		return nil, err
	}
	return st.mux, nil
}

// Close closes the databases and the uploads directory.
func (a *App) Close() error {
	var errs []error
	if a.store != nil {
		errs = append(errs, a.store.Close())
	}
	if a.db != nil {
		errs = append(errs, a.db.Close())
	}
	if a.uploads != nil {
		errs = append(errs, a.uploads.Close())
	}
	return errors.Join(errs...)
}

// loadOrCreateKey reads the key file name in data, or writes a new key
// from create when the file doesn't exist. The keys survive restarts, so
// TOTP enrollments and issued ID tokens stay valid. In production, keep
// keys in a secret manager.
func loadOrCreateKey(data *os.Root, name string, create func() ([]byte, error)) ([]byte, error) {
	key, err := data.ReadFile(name)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if key, err = create(); err != nil {
		return nil, err
	}
	return key, data.WriteFile(name, key, 0o600)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return b
}
