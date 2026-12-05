package main

// db.go opens the app's own SQLite database. tensile-auth keeps its data
// in a second database that sqlitestore opens; both use the same driver.

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"

	// Registers the "sqlite3" database/sql driver, the one sqlitestore
	// uses.
	_ "github.com/ncruces/go-sqlite3/driver"

	"tensile.tools/auth/sqlitestore"
)

//go:embed migrations/*.sql
var migrations embed.FS

// openDB opens or creates the database at path and applies pending
// migrations. It uses sqlitestore.DSN, so the app's database gets the same
// settings as the auth store: WAL mode, a busy timeout, and foreign keys.
func openDB(ctx context.Context, path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", sqlitestore.DSN(path))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := migrate(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// migrate applies, in file name order, every embedded migration that the
// migrations table hasn't recorded.
func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS migrations (
		name TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')))`); err != nil {
		return fmt.Errorf("create the migrations table: %w", err)
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		if err := applyMigration(ctx, db, name); err != nil {
			return fmt.Errorf("apply %s: %w", name, err)
		}
	}
	return nil
}

// applyMigration runs one migration file in a transaction, unless it has
// run before.
func applyMigration(ctx context.Context, db *sql.DB, name string) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		var done int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM migrations WHERE name = ?`, name).Scan(&done); err != nil {
			return err
		}
		if done > 0 {
			return nil
		}
		script, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(script)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO migrations (name) VALUES (?)`, name)
		return err
	})
}

// inTx runs fn in a transaction, and commits it when fn succeeds.
func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if ferr := fn(tx); ferr != nil {
		return errors.Join(ferr, tx.Rollback())
	}
	return tx.Commit()
}

// queryList runs query and returns one value per row, filled in by scan.
func queryList[T any](ctx context.Context, db *sql.DB, scan func(*sql.Rows, *T) error, query string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
