package main

// auth.go wires tensile-auth into Errands: the service, passkeys, email
// and password (preset.Standard), TOTP, recovery codes, every sign-in
// route, and the browser client.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/passkey"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/recovery"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/totp"
)

// The app's scopes. The library checks a scope on every route; the app
// checks household roles itself.
const (
	ScopeRead  = "errands:read"
	ScopeWrite = "errands:write"
	ScopePay   = "errands:pay"
	ScopeAdmin = "errands:admin"
	// ScopeJob is the only scope the background job holds.
	ScopeJob = "errands:job"
)

// allHumanScopes is what every signed-in person gets.
var allHumanScopes = []string{ScopeRead, ScopeWrite, ScopePay, ScopeAdmin}

// riskyNeed is the need of a risky action: a human with the named scope
// who reached multi-factor assurance, for example with a passkey, in the
// last 10 minutes.
func riskyNeed(action, scope string) auth.Need {
	return auth.Need{
		Action:    action,
		Assurance: auth.AssuranceMulti,
		Within:    10 * time.Minute,
		Human:     true,
		Scopes:    []string{scope},
	}
}

// plainNeed is the need of an everyday action: only the scopes.
func plainNeed(action string, scopes ...string) auth.Need {
	return auth.Need{Action: action, Scopes: scopes}
}

// riskyNeeds are the five risky actions. auth.WithNeeds registers them
// with the service, so every check of these actions demands a fresh
// proof, even when a caller builds a weaker need by mistake.
var riskyNeeds = []auth.Need{
	riskyNeed("member.remove", ScopeAdmin),
	riskyNeed("task.paid", ScopePay),
	riskyNeed("household.delete", ScopeAdmin),
	riskyNeed("ledger.export", ScopeAdmin),
	riskyNeed("webhook.change", ScopeAdmin),
}

// authStack is the wired sign-in stack.
type authStack struct {
	svc   *auth.Service
	pk    *passkey.Passkeys
	store *sqlitestore.Store
	mux   *authhttp.Mux
}

// newAuth builds the service, the factors, every sign-in route, and the
// browser client, and returns the mux to mount app routes on. keys holds
// the TOTP encryption keys.
func newAuth(ctx context.Context, appDB *sql.DB, mail *consoleMailer, origin, authDBPath string, keys totp.Keyring, log *slog.Logger, opts ...auth.Option) (*authStack, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid origin %q: use a URL such as http://localhost:8070", origin)
	}
	store, err := sqlitestore.Open(ctx, authDBPath)
	if err != nil {
		return nil, fmt.Errorf("open the auth store: %w", err)
	}
	st, err := buildAuth(appDB, mail, store, origin, u.Hostname(), keys, log, opts) //nolint:contextcheck // auth.New takes no context
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return st, nil
}

func buildAuth(appDB *sql.DB, mail *consoleMailer, store *sqlitestore.Store, origin, rpID string, keys totp.Keyring, log *slog.Logger, extra []auth.Option) (*authStack, error) {
	lim, err := ratelimit.New(ratelimit.NewMemory(), ratelimit.DefaultRules())
	if err != nil {
		return nil, err
	}
	p := preset.MustGet(preset.Standard)
	opts := append(p.ServiceOptions(),
		auth.WithLimiter(lim),
		auth.WithLogger(log),
		auth.WithNeeds(riskyNeeds...),
		// The approval link is absolute, from the configured origin, so
		// an agent can show it as is, and the notifier can mail it.
		auth.WithApprovalURL(strings.TrimSuffix(origin, "/")+"/approve/"),
		auth.WithApprovalNotifier(notifyByMail(appDB, mail)),
	)
	svc, err := auth.New(store, append(opts, extra...)...)
	if err != nil {
		return nil, err
	}
	pk, err := passkey.New(svc, store, passkey.Config{RPID: rpID, RPName: "Errands", Origins: []string{origin}})
	if err != nil {
		return nil, err
	}
	pwc, err := p.PasswordConfig(password.Config{
		Mailer:  password.MailerFunc(mail.password),
		NewUser: newUserByPassword(appDB),
	})
	if err != nil {
		return nil, err
	}
	pw, err := password.New(svc, store, pwc)
	if err != nil {
		return nil, err
	}
	tf, err := totp.New(svc, store, keys, totp.Options{})
	if err != nil {
		return nil, err
	}
	codes, err := recovery.New(svc, store)
	if err != nil {
		return nil, err
	}

	// WithResource lets the middleware accept tokens bound to the /mcp
	// resource (RFC 8707), which the MCP server on this mux verifies.
	// Without it, the middleware refuses every MCP token.
	// WithSignInPage sends a signed-out browser that opens the approval
	// link, or the consent page, to /signin and back after sign-in.
	mux := authhttp.NewMux(svc, authhttp.WithClientIP(), authhttp.WithOrigins(origin),
		authhttp.WithResource(origin+"/mcp"), authhttp.WithSignInPage("/signin", consentPage))
	authroutes.Mount(mux, authroutes.Config{
		Passkeys:  pk,
		Passwords: pw,
		TOTP:      tf,
		Recovery:  codes,
		NewUser:   newUserByPasskey(appDB),
		Scopes: func(*http.Request, auth.UserID) []string {
			return allHumanScopes
		},
		Preset: &p,
	})
	return &authStack{svc: svc, pk: pk, store: store, mux: mux}, nil
}

// newUserByPasskey creates the persons row for a passkey sign-up.
func newUserByPasskey(appDB *sql.DB) func(*http.Request, string) (auth.UserID, error) {
	return func(r *http.Request, name string) (auth.UserID, error) {
		return createPerson(r.Context(), appDB, sql.NullString{}, name)
	}
}

// newUserByPassword creates the persons row for an email sign-up.
func newUserByPassword(appDB *sql.DB) func(context.Context, password.NewUser) (auth.UserID, error) {
	return func(ctx context.Context, n password.NewUser) (auth.UserID, error) {
		email := strings.ToLower(n.Address)
		return createPerson(ctx, appDB, sql.NullString{String: email, Valid: true}, displayName(email))
	}
}

// createPerson inserts a person and gives it the tensile-auth user ID
// "per_<row id>", in one transaction.
func createPerson(ctx context.Context, appDB *sql.DB, email sql.NullString, name string) (auth.UserID, error) {
	var user auth.UserID
	err := inTx(ctx, appDB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO persons (email, name) VALUES (?, ?)`, email, name)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		user = auth.UserID("per_" + strconv.FormatInt(id, 10))
		_, err = tx.ExecContext(ctx, `UPDATE persons SET auth_id = ? WHERE id = ?`, string(user), id)
		return err
	})
	return user, err
}

func displayName(email string) string {
	if i := strings.Index(email, "@"); i > 0 {
		return email[:i]
	}
	return email
}
