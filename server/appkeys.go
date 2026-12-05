package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/token"
)

// appKeyBrand is the brand of app keys: tsx_….
const appKeyBrand = "ts"

// appKey is a row of auth_server_app_keys.
type appKey struct {
	id, name  string
	createdAt time.Time
	revokedAt time.Time
}

// errNoAppKey means no live app key has the hash.
var errNoAppKey = errors.New("no live app key")

// errAlreadyRevoked means revokeAppKey changed no row: the key is revoked
// already, or doesn't exist.
var errAlreadyRevoked = errors.New("no live app key has the ID")

// createAppKey stores a new key and returns it, the only time it exists
// in the clear.
func (db *database) createAppKey(ctx context.Context, name string, now time.Time) (appKey, string, error) {
	if name == "" || len(name) > 128 {
		return appKey{}, "", errors.New("an app key's name must be 1 to 128 bytes")
	}
	raw, err := token.Generate(rand.Reader, appKeyBrand, token.KindAppKey)
	if err != nil {
		return appKey{}, "", err
	}
	var b [6]byte
	if _, rerr := rand.Read(b[:]); rerr != nil {
		return appKey{}, "", rerr
	}
	k := appKey{id: "key_" + hex.EncodeToString(b[:]), name: name, createdAt: now}
	h := token.Hash(raw)
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(ctx, "INSERT INTO auth_server_app_keys (id, name, hash, created_at) VALUES ($1, $2, $3, $4)", k.id, k.name, h[:], now)
	} else {
		_, err = db.sql.ExecContext(ctx, "INSERT INTO auth_server_app_keys (id, name, hash, created_at) VALUES (?, ?, ?, ?)", k.id, k.name, h[:], now.UnixMicro())
	}
	if err != nil {
		return appKey{}, "", fmt.Errorf("storing the app key: %w", err)
	}
	return k, raw, nil
}

// appKeyByToken returns the live key raw names. A malformed key never
// reaches the database.
func (db *database) appKeyByToken(ctx context.Context, raw string) (appKey, error) {
	if kind, err := token.Parse(raw, appKeyBrand); err != nil || kind != token.KindAppKey {
		return appKey{}, errNoAppKey
	}
	h := token.Hash(raw)
	var k appKey
	var err error
	if db.kind == dbPostgres {
		err = db.pool.QueryRow(ctx, "SELECT id, name, created_at FROM auth_server_app_keys WHERE hash = $1 AND revoked_at IS NULL", h[:]).
			Scan(&k.id, &k.name, &k.createdAt)
	} else {
		var created int64
		err = db.sql.QueryRowContext(ctx, "SELECT id, name, created_at FROM auth_server_app_keys WHERE hash = ? AND revoked_at IS NULL", h[:]).
			Scan(&k.id, &k.name, &created)
		k.createdAt = time.UnixMicro(created).UTC()
	}
	if isNoRows(err) {
		return appKey{}, errNoAppKey
	}
	return k, err
}

func (db *database) revokeAppKey(ctx context.Context, id string, now time.Time) error {
	var n int64
	if db.kind == dbPostgres {
		tag, err := db.pool.Exec(ctx, "UPDATE auth_server_app_keys SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL", id, now)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
	} else {
		res, err := db.sql.ExecContext(ctx, "UPDATE auth_server_app_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", now.UnixMicro(), id)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
	}
	if n == 0 {
		return fmt.Errorf("%w %q", errAlreadyRevoked, id)
	}
	return nil
}

func (db *database) listAppKeys(ctx context.Context) ([]appKey, error) {
	var out []appKey
	if db.kind == dbPostgres {
		rows, err := db.pool.Query(ctx, "SELECT id, name, created_at, revoked_at FROM auth_server_app_keys ORDER BY created_at")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var k appKey
			var revoked *time.Time
			if err := rows.Scan(&k.id, &k.name, &k.createdAt, &revoked); err != nil {
				return nil, err
			}
			if revoked != nil {
				k.revokedAt = *revoked
			}
			out = append(out, k)
		}
		return out, rows.Err()
	}
	rows, err := db.sql.QueryContext(ctx, "SELECT id, name, created_at, coalesce(revoked_at, 0) FROM auth_server_app_keys ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k appKey
		var created, revoked int64
		if err := rows.Scan(&k.id, &k.name, &created, &revoked); err != nil {
			return nil, err
		}
		k.createdAt = time.UnixMicro(created).UTC()
		if revoked != 0 {
			k.revokedAt = time.UnixMicro(revoked).UTC()
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// runAppKey runs app-key create NAME, app-key revoke ID, and app-key
// list. create prints the key once.
func runAppKey(ctx context.Context, e Env, args []string) error {
	if len(args) == 0 {
		return errors.New("app-key needs a command: create NAME, revoke ID, or list")
	}
	sub, args := args[0], args[1:]
	var arg string
	if sub == "create" || sub == "revoke" {
		if len(args) == 0 {
			return fmt.Errorf("app-key %s needs an argument", sub)
		}
		arg, args = args[0], args[1:]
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
	now := time.Now()
	switch sub {
	case "create":
		k, raw, err := db.createAppKey(ctx, arg, now)
		if err != nil {
			return err
		}
		recordServerEvent(ctx, db, serverEvent("server.app_key_created", now, k.id))
		fmt.Fprintf(e.Stdout, "Created app key %s (%s). It is shown once; store it as the app's TENSILE_AUTH_APP_KEY:\n%s\n", k.id, k.name, raw)
		return nil
	case "revoke":
		if err := db.revokeAppKey(ctx, arg, now); err != nil {
			return err
		}
		recordServerEvent(ctx, db, serverEvent("server.app_key_revoked", now, arg))
		fmt.Fprintf(e.Stdout, "Revoked app key %s.\n", arg)
		return nil
	case "list":
		keys, err := db.listAppKeys(ctx)
		if err != nil {
			return err
		}
		return printAppKeys(e.Stdout, keys)
	}
	return fmt.Errorf("unknown app-key command %q: use create, revoke, or list", sub)
}

func printAppKeys(w io.Writer, keys []appKey) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tCREATED\tREVOKED")
	for i := range keys {
		k := &keys[i]
		revoked := "-"
		if !k.revokedAt.IsZero() {
			revoked = k.revokedAt.Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", k.id, k.name, k.createdAt.UTC().Format(time.RFC3339), revoked)
	}
	return tw.Flush()
}

// recordServerEvent records a server change in the audit log. An app key
// change is one row, so the event follows its commit.
func recordServerEvent(ctx context.Context, db *database, ev auth.Event) {
	_ = db.withKeys(ctx, func(tx keyTx) error { return tx.record(ctx, ev) }) //nolint:errcheck // best effort; the change itself committed
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows)
}

// revokeLeakedAppKey is the leakscan revoker for app keys: it revokes
// the key raw names, if any, and reports whether raw is one of this
// server's keys, live or revoked before.
func (db *database) revokeLeakedAppKey(ctx context.Context, raw, source string) (bool, error) {
	if kind, perr := token.Parse(raw, appKeyBrand); perr != nil || kind != token.KindAppKey {
		return false, nil //nolint:nilerr // not an app key: not ours
	}
	h := token.Hash(raw)
	var id string
	var err error
	if db.kind == dbPostgres {
		err = db.pool.QueryRow(ctx, "SELECT id FROM auth_server_app_keys WHERE hash = $1", h[:]).Scan(&id)
	} else {
		err = db.sql.QueryRowContext(ctx, "SELECT id FROM auth_server_app_keys WHERE hash = ?", h[:]).Scan(&id)
	}
	switch {
	case isNoRows(err):
		return false, nil
	case err != nil:
		return false, err
	}
	now := time.Now()
	switch rerr := db.revokeAppKey(ctx, id, now); {
	case errors.Is(rerr, errAlreadyRevoked):
		return true, nil // revoked before: still ours, nothing left to do
	case rerr != nil:
		// The key may still be live: fail, so the provider retries.
		return false, rerr
	}
	ev := serverEvent("server.app_key_leaked", now, id)
	ev.Source = source
	recordServerEvent(ctx, db, ev)
	return true, nil
}
