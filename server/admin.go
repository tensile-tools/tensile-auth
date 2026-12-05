package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authadmin"
	"tensile.tools/auth/authhttp"
)

// AdminPrefix is where the admin API is mounted. Every request under it
// needs a human with AssuranceMulti, whichever route serves it.
const AdminPrefix = "/admin/"

// inviteTTL is how long an admin invitation works.
const inviteTTL = 15 * time.Minute

// invitePrefix starts an admin invitation code.
const invitePrefix = "inv_"

// errNoInvite means the code names no unused, unexpired invitation.
var errNoInvite = errors.New("no live invitation")

// isAdmin reports whether u is an administrator.
func (db *database) isAdmin(ctx context.Context, u auth.UserID) (bool, error) {
	var n int
	var err error
	if db.kind == dbPostgres {
		err = db.pool.QueryRow(ctx, "SELECT count(*) FROM auth_server_admins WHERE user_id = $1", string(u)).Scan(&n)
	} else {
		err = db.sql.QueryRowContext(ctx, "SELECT count(*) FROM auth_server_admins WHERE user_id = ?", string(u)).Scan(&n)
	}
	return n > 0, err
}

// grantAdmin makes u an administrator; by says who or what did.
func (db *database) grantAdmin(ctx context.Context, u auth.UserID, by string, now time.Time) error {
	if u == "" || len(u) > 128 {
		return errors.New("a user ID is 1 to 128 bytes")
	}
	var err error
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(ctx, "INSERT INTO auth_server_admins (user_id, granted_at, granted_by) VALUES ($1, $2, $3) ON CONFLICT (user_id) DO NOTHING", string(u), now, by)
	} else {
		_, err = db.sql.ExecContext(ctx, "INSERT INTO auth_server_admins (user_id, granted_at, granted_by) VALUES (?, ?, ?) ON CONFLICT (user_id) DO NOTHING", string(u), now.UnixMicro(), by)
	}
	return err
}

// revokeAdmin removes u from the administrators.
func (db *database) revokeAdmin(ctx context.Context, u auth.UserID) (bool, error) {
	if db.kind == dbPostgres {
		tag, err := db.pool.Exec(ctx, "DELETE FROM auth_server_admins WHERE user_id = $1", string(u))
		return tag.RowsAffected() > 0, err
	}
	res, err := db.sql.ExecContext(ctx, "DELETE FROM auth_server_admins WHERE user_id = ?", string(u))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type adminRow struct {
	user, by string
	at       time.Time
}

func (db *database) listAdmins(ctx context.Context) ([]adminRow, error) {
	var out []adminRow
	if db.kind == dbPostgres {
		rows, err := db.pool.Query(ctx, "SELECT user_id, granted_by, granted_at FROM auth_server_admins ORDER BY granted_at, user_id")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var a adminRow
			if err := rows.Scan(&a.user, &a.by, &a.at); err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return out, rows.Err()
	}
	rows, err := db.sql.QueryContext(ctx, "SELECT user_id, granted_by, granted_at FROM auth_server_admins ORDER BY granted_at, user_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a adminRow
		var at int64
		if err := rows.Scan(&a.user, &a.by, &at); err != nil {
			return nil, err
		}
		a.at = time.UnixMicro(at).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// createInvite stores a single-use invitation that works for 15 minutes
// and returns its code, the only time the code exists in the clear.
func (db *database) createInvite(ctx context.Context, now time.Time) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	code := invitePrefix + base64.RawURLEncoding.EncodeToString(b[:])
	h := sha256.Sum256([]byte(code))
	var err error
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(ctx, "INSERT INTO auth_server_admin_invites (hash, created_at, expires_at) VALUES ($1, $2, $3)", h[:], now, now.Add(inviteTTL))
	} else {
		_, err = db.sql.ExecContext(ctx, "INSERT INTO auth_server_admin_invites (hash, created_at, expires_at) VALUES (?, ?, ?)", h[:], now.UnixMicro(), now.Add(inviteTTL).UnixMicro())
	}
	return code, err
}

// useInvite spends an invitation and makes u an administrator, in one
// transaction, so a code works once.
func (db *database) useInvite(ctx context.Context, code string, u auth.UserID, now time.Time) error {
	if !strings.HasPrefix(code, invitePrefix) || len(code) > 128 {
		return errNoInvite
	}
	h := sha256.Sum256([]byte(code))
	if db.kind == dbPostgres {
		return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, "UPDATE auth_server_admin_invites SET used_at = $2, used_by = $3 WHERE hash = $1 AND used_at IS NULL AND expires_at > $2", h[:], now, string(u))
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errNoInvite
			}
			_, err = tx.Exec(ctx, "INSERT INTO auth_server_admins (user_id, granted_at, granted_by) VALUES ($1, $2, 'invite') ON CONFLICT (user_id) DO NOTHING", string(u), now)
			return err
		})
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "UPDATE auth_server_admin_invites SET used_at = ?, used_by = ? WHERE hash = ? AND used_at IS NULL AND expires_at > ?", now.UnixMicro(), string(u), h[:], now.UnixMicro())
	if err == nil {
		var n int64
		if n, err = res.RowsAffected(); err == nil && n != 1 {
			err = errNoInvite
		}
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO auth_server_admins (user_id, granted_at, granted_by) VALUES (?, ?, 'invite') ON CONFLICT (user_id) DO NOTHING", string(u), now.UnixMicro())
	}
	if err != nil {
		return errors.Join(err, ignoreTxDone(tx.Rollback()))
	}
	return tx.Commit()
}

// mountAdmin mounts authadmin under /admin/ with an Authorizer that reads
// the administrators table, and the route that spends an invitation.
func mountAdmin(mux *authhttp.Mux, cfg *Config, svc *auth.Service, db *database, opts ...authadmin.Option) error {
	h, err := adminHandler(cfg, svc, db, opts...)
	if err != nil {
		return err
	}
	mux.Handle(AdminPrefix, authhttp.Need(auth.Need{Action: "server.admin", Human: true, Assurance: auth.AssuranceMulti}), h)
	mux.HandleFunc("POST /auth/admin/invites/accept", authhttp.Need(inviteNeed), acceptInvite(svc, db))
	return nil
}

// adminHandler returns authadmin behind the allowed networks.
func adminHandler(cfg *Config, svc *auth.Service, db *database, opts ...authadmin.Option) (http.Handler, error) {
	h, err := authadmin.New(svc, func(r *http.Request, p auth.Principal) error {
		ok, err := db.isAdmin(r.Context(), p.User)
		switch {
		case err != nil:
			return err
		case !ok:
			return authadmin.ErrNotAdmin
		}
		return nil
	}, opts...)
	if err != nil {
		return nil, err
	}
	var allowed []netip.Prefix
	for _, n := range cfg.Admin.AllowedNetworks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, fmt.Errorf("admin.allowed_networks: %w", err)
		}
		allowed = append(allowed, p)
	}
	inner := http.StripPrefix(strings.TrimSuffix(AdminPrefix, "/"), h)
	if len(allowed) == 0 {
		return inner, nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !clientIn(r, allowed) {
			http.NotFound(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	}), nil
}

// clientIn reports whether the request's client address, as the Mux's
// client key reads it, is in one of allowed.
func clientIn(r *http.Request, allowed []netip.Prefix) bool {
	a, err := netip.ParseAddr(auth.ClientFrom(r.Context()))
	if err != nil {
		return false
	}
	for _, p := range allowed {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// inviteNeed is what spending an invitation needs: a person who signed in
// with a passkey, or another second factor, in the last 15 minutes, so an
// administrator always has a factor that meets the admin API's need.
var inviteNeed = auth.Need{Action: "server.admin_invite", Human: true, Assurance: auth.AssuranceMulti, Within: inviteTTL}

// acceptInvite serves POST /auth/admin/invites/accept.
func acceptInvite(svc *auth.Service, db *database) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := auth.FromContext(r.Context())
		if !ok {
			authhttp.Error(w, r, auth.ErrUnauthenticated)
			return
		}
		var in struct {
			Code string `json:"code"`
		}
		if !decodeV1(w, r, &in) {
			return
		}
		now := svc.Runtime().Now()
		err := db.useInvite(r.Context(), in.Code, p.User, now)
		switch {
		case errors.Is(err, errNoInvite):
			authhttp.WriteProblem(w, r, auth.Problem{
				Status: http.StatusNotFound, Code: "not_found", Title: "This invitation doesn't work",
				Fix: "Ask for a new invitation: each works once, within 15 minutes.",
			})
			return
		case err != nil:
			authhttp.Error(w, r, err)
			return
		}
		ev := serverEvent("server.admin_granted", now, "invite")
		ev.User, ev.Session = p.User, p.Session
		recordServerEvent(r.Context(), db, ev)
		w.WriteHeader(http.StatusNoContent)
	}
}

// runAdmin runs admin grant USER, admin revoke USER, admin list, and
// admin invite.
func runAdmin(ctx context.Context, e Env, args []string) error {
	if len(args) == 0 {
		return errors.New("admin needs a command: grant USER, revoke USER, list, or invite")
	}
	sub, args := args[0], args[1:]
	var user string
	switch sub {
	case "grant", "revoke":
		if len(args) == 0 {
			return fmt.Errorf("admin %s needs a user ID", sub)
		}
		user, args = args[0], args[1:]
	case "list", "invite":
	default:
		return fmt.Errorf("admin: unknown command %q: use grant USER, revoke USER, list, or invite", sub)
	}
	cfg, err := loadConfig(e, args, modeServe)
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, cfg.DatabaseURL, e.wait())
	if err != nil {
		return err
	}
	defer db.close()
	if s, serr := db.schemas(ctx); serr != nil || s.match() != nil {
		return errors.Join(serr, errors.New("the database isn't migrated to this binary's schema: run tensile-auth-server migrate first"))
	}
	return adminCommand(ctx, e, db, cfg, sub, user)
}

// adminCommand runs one admin command on an open database.
func adminCommand(ctx context.Context, e Env, db *database, cfg *Config, sub, user string) error {
	now := time.Now()
	switch sub {
	case "grant":
		if err := db.grantAdmin(ctx, auth.UserID(user), "cli", now); err != nil {
			return err
		}
		ev := serverEvent("server.admin_granted", now, "cli")
		ev.User = auth.UserID(user)
		recordServerEvent(ctx, db, ev)
		fmt.Fprintf(e.Stdout, "%s is an administrator.\n", user)
	case "revoke":
		ok, err := db.revokeAdmin(ctx, auth.UserID(user))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s isn't an administrator", user)
		}
		ev := serverEvent("server.admin_revoked", now, "cli")
		ev.User = auth.UserID(user)
		recordServerEvent(ctx, db, ev)
		fmt.Fprintf(e.Stdout, "%s is no longer an administrator.\n", user)
	case "list":
		admins, err := db.listAdmins(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USER\tGRANTED BY\tGRANTED AT")
		for _, a := range admins {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", a.user, a.by, a.at.UTC().Format(time.RFC3339))
		}
		return tw.Flush()
	case "invite":
		code, err := db.createInvite(ctx, now)
		if err != nil {
			return err
		}
		recordServerEvent(ctx, db, serverEvent("server.admin_invited", now, ""))
		fmt.Fprintf(e.Stdout, "This link makes the person who opens it, signs in with a passkey, and accepts it an administrator. It works once, until %s:\n%s/admin/invite#%s\n",
			now.Add(inviteTTL).UTC().Format(time.RFC3339), strings.TrimSuffix(cfg.Origins[0], "/"), code)
	}
	return nil
}
