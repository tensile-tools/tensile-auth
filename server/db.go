package server

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"tensile.tools/auth/internal/migrate"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/sqlitestore"
)

//go:embed migrations/postgres/*.sql migrations/sqlite/*.sql
var migrationFiles embed.FS

// serverVersionTable records the server's own migrations.
const serverVersionTable = "tensile_auth_server_schema_version"

// libraryVersionTable is where pgstore and sqlitestore record theirs.
const libraryVersionTable = "tensile_auth_schema_version"

// migrationLock serializes the server's own migrations across replicas.
// It differs from pgstore's lock, so the two sets never wait on each
// other inside one transaction.
const migrationLock int64 = 0x7465_6e73_7365_7276 // "tensserv"

// database is the server's connection to Postgres or SQLite.
type database struct {
	kind dbKind
	pool *pgxpool.Pool // Postgres
	sql  *sql.DB       // SQLite
}

// connectWait is how long openDatabase retries a Postgres that doesn't
// answer.
const connectWait = 30 * time.Second

// openDatabase connects and pings, retrying Postgres for up to wait. The
// errors never quote the URL, which can hold a password.
func openDatabase(ctx context.Context, url string, wait time.Duration) (*database, error) {
	kind, err := databaseKind(url)
	if err != nil {
		return nil, err
	}
	if kind == dbSQLite {
		path := strings.TrimPrefix(url, "sqlite://")
		db, oerr := sql.Open("sqlite3", sqlitestore.DSN(path))
		if oerr != nil {
			return nil, fmt.Errorf("database_url: opening the SQLite file: %w", oerr)
		}
		if perr := db.PingContext(ctx); perr != nil {
			return nil, errors.Join(fmt.Errorf("database_url: opening the SQLite file %s: %w", path, perr), db.Close())
		}
		return &database{kind: dbSQLite, sql: db}, nil
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("database_url isn't a valid Postgres URL")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database_url: %w", err)
	}
	deadline := time.Now().Add(wait)
	backoff := 100 * time.Millisecond
	for {
		pctx, cancel := context.WithTimeout(ctx, readyTimeout)
		err = pool.Ping(pctx)
		cancel()
		if err == nil {
			return &database{kind: dbPostgres, pool: pool}, nil
		}
		if time.Now().Add(backoff).After(deadline) || ctx.Err() != nil {
			pool.Close()
			return nil, fmt.Errorf("postgres doesn't answer after %v of retries: check database_url and that Postgres is running: %w", wait, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 2*time.Second)
	}
}

func (db *database) close() {
	if db.pool != nil {
		db.pool.Close()
	}
	if db.sql != nil {
		if err := db.sql.Close(); err != nil {
			return // nothing to do on the way out
		}
	}
}

func (db *database) ping(ctx context.Context) error {
	if db.kind == dbPostgres {
		return db.pool.Ping(ctx)
	}
	return db.sql.PingContext(ctx)
}

// schemas are the two sets of migrations: how many the binary has, and
// how many the database has applied.
type schemas struct {
	libraryWant, libraryHave int
	serverWant, serverHave   int
}

// pending reports whether either set has migrations to apply.
func (s schemas) pending() bool {
	return s.libraryHave < s.libraryWant || s.serverHave < s.serverWant
}

// newer returns an error when the database is ahead of the binary: an
// older binary never writes to a schema it doesn't know.
func (s schemas) newer() error {
	var errs []error
	if s.libraryHave > s.libraryWant {
		errs = append(errs, fmt.Errorf("the database's library schema is version %d, newer than this binary's %d: run a binary at least as new as the one that migrated it",
			s.libraryHave, s.libraryWant))
	}
	if s.serverHave > s.serverWant {
		errs = append(errs, fmt.Errorf("the database's server schema is version %d, newer than this binary's %d: run a binary at least as new as the one that migrated it",
			s.serverHave, s.serverWant))
	}
	return errors.Join(errs...)
}

// match returns an error unless both sets are exactly the binary's.
func (s schemas) match() error {
	if err := s.newer(); err != nil {
		return err
	}
	if s.pending() {
		return fmt.Errorf("migrations are pending: library %d of %d, server %d of %d", s.libraryHave, s.libraryWant, s.serverHave, s.serverWant)
	}
	return nil
}

// libraryMigrations and serverMigrations are the binary's two sets.
func (db *database) libraryMigrations() ([]migrate.File, error) {
	if db.kind == dbPostgres {
		return migrate.Load(pgstore.Migrations(), ".")
	}
	return migrate.Load(sqlitestore.Migrations(), ".")
}

func (db *database) serverMigrations() ([]migrate.File, error) {
	dir := "migrations/sqlite"
	if db.kind == dbPostgres {
		dir = "migrations/postgres"
	}
	return migrate.Load(migrationFiles, dir)
}

// schemas reads both versions. A missing version table is version 0.
func (db *database) schemas(ctx context.Context) (schemas, error) {
	lib, err := db.libraryMigrations()
	if err != nil {
		return schemas{}, err
	}
	srv, err := db.serverMigrations()
	if err != nil {
		return schemas{}, err
	}
	s := schemas{libraryWant: len(lib), serverWant: len(srv)}
	if s.libraryHave, err = db.version(ctx, libraryVersionTable); err != nil {
		return s, err
	}
	if s.serverHave, err = db.version(ctx, serverVersionTable); err != nil {
		return s, err
	}
	return s, nil
}

func (db *database) version(ctx context.Context, table string) (int, error) {
	var exists bool
	var v int
	if db.kind == dbPostgres {
		if err := db.pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", table).Scan(&exists); err != nil {
			return 0, fmt.Errorf("reading %s: %w", table, err)
		}
		if exists {
			if err := db.pool.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM "+table).Scan(&v); err != nil {
				return 0, fmt.Errorf("reading %s: %w", table, err)
			}
		}
		return v, nil
	}
	if err := db.sql.QueryRowContext(ctx, "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'table' AND name = ?", table).Scan(&exists); err != nil {
		return 0, fmt.Errorf("reading %s: %w", table, err)
	}
	if exists {
		if err := db.sql.QueryRowContext(ctx, "SELECT coalesce(max(version), 0) FROM "+table).Scan(&v); err != nil {
			return 0, fmt.Errorf("reading %s: %w", table, err)
		}
	}
	return v, nil
}

// migrate applies the pending migrations of both sets: the library's,
// then the server's. Each set runs in one transaction under a lock, so
// replicas that start at once migrate once.
func (db *database) migrate(ctx context.Context) error {
	s, err := db.schemas(ctx)
	if err != nil {
		return err
	}
	if nerr := s.newer(); nerr != nil {
		return nerr
	}
	files, err := db.serverMigrations()
	if err != nil {
		return err
	}
	if db.kind == dbPostgres {
		if err := pgstore.Migrate(ctx, db.pool); err != nil {
			return err
		}
		return db.migratePostgres(ctx, files)
	}
	if err := sqlitestore.Migrate(ctx, db.sql); err != nil {
		return err
	}
	return db.migrateSQLite(ctx, files)
}

func (db *database) migratePostgres(ctx context.Context, files []migrate.File) error {
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLock); err != nil {
			return fmt.Errorf("taking the migration lock: %w", err)
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS "+serverVersionTable+
			" (version integer PRIMARY KEY, applied_at timestamptz NOT NULL)"); err != nil {
			return fmt.Errorf("creating %s: %w", serverVersionTable, err)
		}
		var current int
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM "+serverVersionTable).Scan(&current); err != nil {
			return fmt.Errorf("reading %s: %w", serverVersionTable, err)
		}
		if current > len(files) {
			return fmt.Errorf("the database's server schema is version %d, newer than this binary's %d", current, len(files))
		}
		for _, f := range files[current:] {
			if _, err := tx.Exec(ctx, f.SQL); err != nil {
				return fmt.Errorf("applying server migration %s: %w", f.Name, err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO "+serverVersionTable+" (version, applied_at) VALUES ($1, now())", f.Version); err != nil {
				return fmt.Errorf("recording server migration %s: %w", f.Name, err)
			}
		}
		return nil
	})
}

// migrateSQLite runs in one transaction, which begins IMMEDIATE through
// sqlitestore.DSN, so no other writer interleaves.
func (db *database) migrateSQLite(ctx context.Context, files []migrate.File) (err error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning the server migrations: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, ignoreTxDone(tx.Rollback()))
		}
	}()
	if _, err = tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS "+serverVersionTable+
		" (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL) STRICT"); err != nil {
		return fmt.Errorf("creating %s: %w", serverVersionTable, err)
	}
	var current int
	if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(version), 0) FROM "+serverVersionTable).Scan(&current); err != nil {
		return fmt.Errorf("reading %s: %w", serverVersionTable, err)
	}
	if current > len(files) {
		return fmt.Errorf("the database's server schema is version %d, newer than this binary's %d", current, len(files))
	}
	for _, f := range files[current:] {
		if _, err = tx.ExecContext(ctx, f.SQL); err != nil {
			return fmt.Errorf("applying server migration %s: %w", f.Name, err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO "+serverVersionTable+" (version, applied_at) VALUES (?, ?)", f.Version, time.Now().UnixMicro()); err != nil {
			return fmt.Errorf("recording server migration %s: %w", f.Name, err)
		}
	}
	return tx.Commit()
}

func ignoreTxDone(err error) error {
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}

// prepareSchema applies the migrate mode at startup: auto migrates,
// check refuses pending migrations, and off checks only that the
// database isn't newer than the binary, which every mode refuses.
func (db *database) prepareSchema(ctx context.Context, mode string) error {
	s, err := db.schemas(ctx)
	if err != nil {
		return err
	}
	if nerr := s.newer(); nerr != nil {
		return nerr
	}
	switch mode {
	case "auto":
		return db.migrate(ctx)
	case "check":
		if s.pending() {
			return fmt.Errorf("migrate is check and migrations are pending (library %d of %d, server %d of %d): run tensile-auth-server migrate first",
				s.libraryHave, s.libraryWant, s.serverHave, s.serverWant)
		}
	}
	return nil
}
