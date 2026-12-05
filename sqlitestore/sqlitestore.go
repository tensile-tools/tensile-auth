// Package sqlitestore is an [auth.Store] backed by SQLite, for local and
// small installs. It uses the cgo-free ncruces/go-sqlite3 driver through
// database/sql.
//
// SQLite allows one writer at a time. Every write runs in a transaction
// that starts with BEGIN IMMEDIATE, so operations that check and then write
// are atomic, and concurrent writers wait up to the busy timeout instead of
// failing.
//
// Open a store with [Open], or pass a *sql.DB opened with [DSN] to [New]:
//
//	st, err := sqlitestore.Open(ctx, "auth.db")
//	if err != nil {
//		return err
//	}
//	defer st.Close()
//	svc, err := auth.New(st)
package sqlitestore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"time"

	// Registers the "sqlite3" database/sql driver.
	_ "github.com/ncruces/go-sqlite3/driver"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/migrate"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrations returns the SQL migrations, for apps that run them with their
// own migration tool instead of [Migrate].
func Migrations() fs.FS {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		panic(err) // the embedded directory always exists
	}
	return sub
}

// DSN returns the data source name to open path with: immediate
// transactions, a 5-second busy timeout, WAL mode, synchronous=NORMAL, and
// foreign keys on.
func DSN(path string) string {
	u := url.URL{Scheme: "file", OmitHost: true, Path: path}
	u.RawQuery = "_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	return u.String()
}

// testHookMidSwap, when set by a test, runs inside SwapToken's transaction
// after the current hash has been replaced and before the new hash is
// recorded. The crash test uses it to kill the process mid-rotation.
var testHookMidSwap func()

// Store is safe for concurrent use.
type Store struct {
	db  *sql.DB
	own bool
}

var _ auth.Store = (*Store)(nil)

// Open opens or creates the database at path, applies any pending
// migrations, and returns a store that owns the database. Call Close when
// you're done.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("sqlite3", DSN(path))
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: opening %s: %w", path, err)
	}
	if err = Migrate(ctx, db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	st, err := New(ctx, db)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	st.own = true
	return st, nil
}

// New returns a store that uses db, which must be opened with [DSN] and
// migrated with [Migrate] or [Migrations]. New checks that foreign keys are
// on. The caller keeps ownership of db.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return nil, fmt.Errorf("sqlitestore: checking foreign_keys: %w", err)
	}
	if fk != 1 {
		return nil, errors.New("sqlitestore: foreign keys are off; open the database with sqlitestore.DSN")
	}
	return &Store{db: db}, nil
}

// Close closes the database if the store opened it with [Open].
func (s *Store) Close() error {
	if !s.own {
		return nil
	}
	return s.db.Close()
}

// Migrate applies pending migrations in one transaction. It is safe to call
// on every start.
//
// Migrations run with foreign keys off, so a migration can rebuild a table
// as SQLite's ALTER TABLE documentation describes, and Migrate checks every
// foreign key with PRAGMA foreign_key_check before it commits.
func Migrate(ctx context.Context, db *sql.DB) (err error) {
	files, err := migrate.Load(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlitestore: getting a connection: %w", err)
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	// PRAGMA foreign_keys has no effect inside a transaction, so it is set
	// on the connection around it.
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		return fmt.Errorf("sqlitestore: turning off foreign keys: %w", err)
	}
	defer func() {
		if _, onErr := conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys = ON"); onErr != nil {
			// Never return a connection without foreign keys to the pool.
			err = errors.Join(err, fmt.Errorf("sqlitestore: turning on foreign keys: %w", onErr),
				conn.Raw(func(any) error { return driver.ErrBadConn }))
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlitestore: beginning transaction: %w", err)
	}
	if err := applyMigrations(ctx, tx, files); err != nil {
		return errors.Join(err, ignoreDone(tx.Rollback()))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlitestore: committing migrations: %w", err)
	}
	return nil
}

func applyMigrations(ctx context.Context, tx *sql.Tx, files []migrate.File) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS tensile_auth_schema_version (
		version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL) STRICT`); err != nil {
		return fmt.Errorf("sqlitestore: creating version table: %w", err)
	}
	var current int
	if err := tx.QueryRowContext(ctx,
		"SELECT coalesce(max(version), 0) FROM tensile_auth_schema_version").Scan(&current); err != nil {
		return fmt.Errorf("sqlitestore: reading schema version: %w", err)
	}
	if current > len(files) {
		return fmt.Errorf("sqlitestore: database schema version %d is newer than this library (%d)", current, len(files))
	}
	for _, f := range files[current:] {
		if _, err := tx.ExecContext(ctx, f.SQL); err != nil {
			return fmt.Errorf("sqlitestore: applying %s: %w", f.Name, err)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO tensile_auth_schema_version (version, applied_at) VALUES (?, ?)",
			f.Version, time.Now().UnixMicro()); err != nil {
			return fmt.Errorf("sqlitestore: recording %s: %w", f.Name, err)
		}
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("sqlitestore: checking foreign keys: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		var table string
		var rowid sql.NullInt64
		var parent string
		var fk int
		if err := rows.Scan(&table, &rowid, &parent, &fk); err != nil {
			return fmt.Errorf("sqlitestore: checking foreign keys: %w", err)
		}
		return fmt.Errorf("sqlitestore: migrations broke a foreign key from %s to %s", table, parent)
	}
	return rows.Err()
}

const sessionColumns = `s.id, s.kind, s.user_id, s.agent_id, s.parent_id, s.depth, s.scopes,
	s.created_at, s.authenticated_at, s.last_seen_at, s.idle_timeout_us, s.expires_at, s.revoked_at,
	s.current_hash, s.previous_hash, s.previous_valid_until, s.methods, s.previous_authenticated_at,
	s.previous_methods, s.name, s.client, s.key_thumbprint, s.device, s.user_agent, s.rotated_at, s.resource`

// InsertSession implements [auth.Store].
func (s *Store) InsertSession(ctx context.Context, r auth.SessionRecord, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := s.insertSession(ctx, tx, &r); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// insertSession checks that r's parent and agent are live and inserts r,
// inside tx.
func (s *Store) insertSession(ctx context.Context, tx *sql.Tx, r *auth.SessionRecord) error {
	if err := checkLive(ctx, tx, r); err != nil {
		return err
	}
	scopes, err := encodeScopes(r.Scopes)
	if err != nil {
		return err
	}
	methods, err := encodeJSON(methodsOrEmpty(r.Methods))
	if err != nil {
		return err
	}
	prevMethods, err := encodeJSON(methodsOrEmpty(r.PreviousMethods))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_sessions (
		id, kind, user_id, agent_id, parent_id, depth, scopes, created_at, authenticated_at,
		last_seen_at, idle_timeout_us, expires_at, revoked_at, current_hash, previous_hash,
		previous_valid_until, methods, previous_authenticated_at, previous_methods, name, client, key_thumbprint,
		device, user_agent, rotated_at, resource)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Kind, r.User, nullString(string(r.Agent)), nullString(string(r.Parent)), r.Depth, scopes,
		micros(r.CreatedAt), micros(r.AuthenticatedAt), micros(r.LastSeenAt), r.IdleTimeout.Microseconds(),
		micros(r.ExpiresAt), nullMicros(r.RevokedAt), r.CurrentHash[:], nullHash(r.PreviousHash),
		nullMicros(r.PreviousValidUntil), methods, nullMicros(r.PreviousAuthenticatedAt), prevMethods,
		r.Name, r.Client, r.KeyThumbprint, r.Device, r.UserAgent, nullMicros(r.RotatedAt), r.Resource)
	if err != nil {
		return fmt.Errorf("sqlitestore: inserting session: %w", err)
	}
	return s.insertHash(ctx, tx, r.CurrentHash, r.ID)
}

// checkLive returns ErrParentInactive or ErrAgentInactive unless r's parent
// and agent are live.
func checkLive(ctx context.Context, tx *sql.Tx, r *auth.SessionRecord) error {
	if r.Parent != "" {
		if err := exists(ctx, tx, auth.ErrParentInactive,
			"SELECT 1 FROM auth_sessions WHERE id = ? AND revoked_at IS NULL", r.Parent); err != nil {
			return err
		}
	}
	if r.Agent != "" {
		return exists(ctx, tx, auth.ErrAgentInactive,
			"SELECT 1 FROM auth_agents WHERE id = ? AND disabled_at IS NULL", r.Agent)
	}
	return nil
}

func (*Store) insertHash(ctx context.Context, tx *sql.Tx, h [32]byte, id auth.SessionID) error {
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO auth_token_hashes (hash, session_id) VALUES (?, ?)", h[:], id); err != nil {
		return fmt.Errorf("sqlitestore: inserting token hash: %w", err)
	}
	return nil
}

// SessionByHash implements [auth.Store].
func (s *Store) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+sessionColumns+`
		FROM auth_token_hashes h JOIN auth_sessions s ON s.id = h.session_id WHERE h.hash = ?`, h[:])
	r, err := scanSession(row)
	if err != nil {
		return auth.SessionRecord{}, 0, err
	}
	switch h {
	case r.CurrentHash:
		return r, auth.MatchCurrent, nil
	case r.PreviousHash:
		return r, auth.MatchPrevious, nil
	default:
		return r, auth.MatchRetired, nil
	}
}

// Touch implements [auth.Store].
func (s *Store) Touch(ctx context.Context, id auth.SessionID, seen time.Time) error {
	res, err := s.db.ExecContext(ctx,
		"UPDATE auth_sessions SET last_seen_at = max(last_seen_at, ?) WHERE id = ?", micros(seen), id)
	if err != nil {
		return fmt.Errorf("sqlitestore: touching session: %w", err)
	}
	return requireRow(res)
}

// SwapToken implements [auth.Store].
func (s *Store) SwapToken(ctx context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	var methods sql.NullString
	if sw.Methods != nil {
		m, err := encodeJSON(sw.Methods)
		if err != nil {
			return err
		}
		methods = sql.NullString{String: m, Valid: true}
	}
	next := sw.Next
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_sessions
			SET previous_hash = current_hash, previous_valid_until = ?, current_hash = ?,
				previous_authenticated_at = authenticated_at, previous_methods = methods,
				authenticated_at = coalesce(?, authenticated_at), methods = coalesce(?, methods),
				rotated_at = coalesce(?, rotated_at)
			WHERE id = ? AND current_hash = ?`,
			micros(sw.GraceUntil), next[:], nullMicros(sw.AuthenticatedAt), methods, nullMicros(sw.At), id, sw.Old[:])
		if err != nil {
			return fmt.Errorf("sqlitestore: swapping token: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return fmt.Errorf("sqlitestore: swapping token: %w", err)
			}
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_sessions WHERE id = ?", id); err != nil {
				return err
			}
			return auth.ErrRotateConflict
		}
		if testHookMidSwap != nil {
			testHookMidSwap()
		}
		if err := s.insertHash(ctx, tx, next, id); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

const revokeTree = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE id = ?1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = ?2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

const revokeByUser = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE user_id = ?1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = ?2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

const revokeByAgent = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE agent_id = ?1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = ?2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

// RevokeTree implements [auth.Store].
func (s *Store) RevokeTree(ctx context.Context, root auth.SessionID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var user string
		err := tx.QueryRowContext(ctx, "SELECT user_id FROM auth_sessions WHERE id = ?", root).Scan(&user)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlitestore: reading session: %w", err)
		}
		if ev.User == "" {
			ev.User = auth.UserID(user)
		}
		if ev.Count, err = execCount(ctx, tx, revokeTree, root, micros(ev.At)); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
	return ev.Count, err
}

// RevokeUser implements [auth.Store].
func (s *Store) RevokeUser(ctx context.Context, u auth.UserID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		if ev.Count, err = execCount(ctx, tx, revokeByUser, u, micros(ev.At)); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
	return ev.Count, err
}

// RevokeAgent implements [auth.Store].
func (s *Store) RevokeAgent(ctx context.Context, id auth.AgentID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var owner string
		err := tx.QueryRowContext(ctx, "SELECT owner_id FROM auth_agents WHERE id = ?", id).Scan(&owner)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlitestore: reading agent: %w", err)
		}
		if _, err = tx.ExecContext(ctx,
			"UPDATE auth_agents SET disabled_at = coalesce(disabled_at, ?) WHERE id = ?", micros(ev.At), id); err != nil {
			return fmt.Errorf("sqlitestore: disabling agent: %w", err)
		}
		if ev.User == "" {
			ev.User = auth.UserID(owner)
		}
		if ev.Count, err = execCount(ctx, tx, revokeByAgent, id, micros(ev.At)); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
	return ev.Count, err
}

// InsertAgent implements [auth.Store].
func (s *Store) InsertAgent(ctx context.Context, a auth.Agent, maxOwned int, ev auth.Event) error {
	scopes, err := encodeScopes(a.Scopes)
	if err != nil {
		return err
	}
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := checkOwned(ctx, tx, a.Owner, maxOwned); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_agents (id, owner_id, name, scopes, created_at, disabled_at)
			VALUES (?, ?, ?, ?, ?, ?)`, a.ID, a.Owner, a.Name, scopes, micros(a.CreatedAt), nullMicros(a.DisabledAt)); err != nil {
			return fmt.Errorf("sqlitestore: inserting agent: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// checkOwned returns auth.ErrQuotaExceeded when maxOwned is positive and u
// owns maxOwned or more enabled agents. The transaction began with BEGIN
// IMMEDIATE, so no other writer can change the count before it commits.
func checkOwned(ctx context.Context, tx *sql.Tx, u auth.UserID, maxOwned int) error {
	if maxOwned <= 0 {
		return nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM auth_agents
		WHERE owner_id = ? AND disabled_at IS NULL`, u).Scan(&n); err != nil {
		return fmt.Errorf("sqlitestore: counting agents: %w", err)
	}
	if n >= maxOwned {
		return auth.ErrQuotaExceeded
	}
	return nil
}

// Agent implements [auth.Store].
func (s *Store) Agent(ctx context.Context, id auth.AgentID) (auth.Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, "SELECT "+agentColumns+" FROM auth_agents WHERE id = ?", id))
}

const agentColumns = `id, owner_id, name, scopes, created_at, disabled_at, claimed_type, type_verified,
	claim_by, claimed_at`

func scanAgent(row scanner) (auth.Agent, error) {
	var (
		a                  auth.Agent
		scopes             string
		created            int64
		disabledAt         sql.NullInt64
		claimBy, claimedAt sql.NullInt64
	)
	err := row.Scan(&a.ID, &a.Owner, &a.Name, &scopes, &created, &disabledAt, &a.ClaimedType, &a.TypeVerified,
		&claimBy, &claimedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.Agent{}, auth.ErrNotFound
	case err != nil:
		return auth.Agent{}, fmt.Errorf("sqlitestore: reading agent: %w", err)
	}
	if a.Scopes, err = decodeScopes(scopes); err != nil {
		return auth.Agent{}, err
	}
	a.CreatedAt, a.DisabledAt = fromMicros(created), fromNullMicros(disabledAt)
	a.ClaimBy, a.ClaimedAt = fromNullMicros(claimBy), fromNullMicros(claimedAt)
	return a, nil
}

// ListSessions implements [auth.Store]. Results are ordered by creation time.
func (s *Store) ListSessions(ctx context.Context, u auth.UserID) ([]auth.SessionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+`
		FROM auth_sessions s WHERE s.user_id = ? ORDER BY s.created_at, s.id`, u)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing sessions: %w", err)
	}
	defer rows.Close()
	var out []auth.SessionRecord
	for rows.Next() {
		r, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing sessions: %w", err)
	}
	return out, nil
}

// DeleteExpired implements [auth.Store]. Deleting a session also deletes
// its token hashes and, through the parent key, its descendants, which
// never outlive it.
func (s *Store) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	var n int
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM auth_sessions WHERE expires_at < ?", micros(before)).Scan(&n); err != nil {
			return fmt.Errorf("sqlitestore: counting expired sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM auth_sessions WHERE expires_at < ?", micros(before)); err != nil {
			return fmt.Errorf("sqlitestore: deleting expired sessions: %w", err)
		}
		return nil
	})
	return n, err
}

// RecordEvent implements [auth.Store].
func (s *Store) RecordEvent(ctx context.Context, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error { return insertEvent(ctx, tx, &ev) })
}

// ListEvents implements [auth.Store].
func (s *Store) ListEvents(ctx context.Context, f auth.EventFilter) ([]auth.Event, error) {
	kinds, err := encodeJSON(f.Kinds)
	if err != nil {
		return nil, err
	}
	order := "ASC"
	if f.Descending {
		order = "DESC"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventColumns+`
		FROM auth_events WHERE seq > ?1 AND (?2 <= 0 OR seq < ?2)
			AND (?3 = '' OR user_id = ?3) AND (?4 = '' OR agent_id = ?4) AND (?5 = '' OR actor_user = ?5)
			AND (?6 IN ('null', '[]') OR kind IN (SELECT value FROM json_each(?6)))
		ORDER BY seq `+order+` LIMIT ?7`,
		f.AfterSeq, f.BeforeSeq, f.User, f.Agent, f.Actor, kinds, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing events: %w", err)
	}
	return collectEvents(rows)
}

// eventColumns are the columns collectEvents reads, in order.
const eventColumns = `seq, kind, at, user_id, agent_id, session_id, parent_id, count,
	factor, methods, action, reason, client, until_at, pos, hash, source, actor_user, actor_agent, actor_session,
	detail`

// collectEvents reads every row of rows and closes rows.
func collectEvents(rows *sql.Rows) ([]auth.Event, error) {
	defer rows.Close()
	var out []auth.Event
	for rows.Next() {
		var (
			e       auth.Event
			at      int64
			methods string
			until   sql.NullInt64
			pos     sql.NullInt64
			hash    []byte
		)
		if err := rows.Scan(&e.Seq, &e.Kind, &at, &e.User, &e.Agent, &e.Session, &e.Parent, &e.Count,
			&e.Factor, &methods, &e.Action, &e.Reason, &e.Client, &until, &pos, &hash, &e.Source,
			&e.Actor.User, &e.Actor.Agent, &e.Actor.Session, &e.Detail); err != nil {
			return nil, fmt.Errorf("sqlitestore: reading event: %w", err)
		}
		e.At = fromMicros(at)
		if until.Valid {
			e.Until = fromMicros(until.Int64)
		}
		if pos.Valid {
			if len(hash) != len(e.Hash) {
				return nil, fmt.Errorf("sqlitestore: event %d has a malformed chain hash", e.Seq)
			}
			e.Pos = pos.Int64
			copy(e.Hash[:], hash)
		}
		var err error
		if e.Methods, err = decodeMethods(methods); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: reading events: %w", err)
	}
	return out, nil
}

// SealEvents implements [auth.Store]. The transaction begins IMMEDIATE,
// which serializes it against every other writer.
func (s *Store) SealEvents(ctx context.Context, limit int,
	seal func(head auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error),
) (int, error) {
	n := 0
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var head auth.ChainHead
		var hash []byte
		err := tx.QueryRowContext(ctx,
			"SELECT pos, hash FROM auth_events WHERE pos IS NOT NULL ORDER BY pos DESC LIMIT 1").Scan(&head.Pos, &hash)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return fmt.Errorf("sqlitestore: reading the chain head: %w", err)
		default:
			copy(head.Hash[:], hash)
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT `+eventColumns+` FROM auth_events WHERE pos IS NULL ORDER BY seq LIMIT ?`, limit)
		if err != nil {
			return fmt.Errorf("sqlitestore: reading unsealed events: %w", err)
		}
		evs, err := collectEvents(rows)
		if err != nil || len(evs) == 0 {
			return err
		}
		links, err := seal(head, evs)
		if err != nil {
			return err
		}
		for _, l := range links {
			res, err := tx.ExecContext(ctx, "UPDATE auth_events SET pos = ?, hash = ? WHERE seq = ? AND pos IS NULL",
				l.Pos, l.Hash[:], l.Seq)
			if err != nil {
				return fmt.Errorf("sqlitestore: sealing event %d: %w", l.Seq, err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("sqlitestore: event %d was already sealed", l.Seq)
			}
		}
		n = len(links)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ChainEvents implements [auth.Store].
func (s *Store) ChainEvents(ctx context.Context, after int64, limit int) ([]auth.Event, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+eventColumns+` FROM auth_events WHERE pos > ? ORDER BY pos LIMIT ?`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: reading the audit chain: %w", err)
	}
	return collectEvents(rows)
}

func insertEvent(ctx context.Context, tx *sql.Tx, ev *auth.Event) error {
	methods, err := encodeJSON(methodsOrEmpty(ev.Methods))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_events
		(kind, at, user_id, agent_id, session_id, parent_id, count, factor, methods, action, reason, client,
			until_at, source, actor_user, actor_agent, actor_session, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, ev.Kind, micros(ev.At), ev.User, ev.Agent,
		ev.Session, ev.Parent, ev.Count, ev.Factor, methods, ev.Action, ev.Reason, ev.Client,
		nullMicros(ev.Until), ev.Source, ev.Actor.User, ev.Actor.Agent, ev.Actor.Session, ev.Detail); err != nil {
		return fmt.Errorf("sqlitestore: recording event: %w", err)
	}
	return nil
}

// ListUsers implements [auth.Store].
func (s *Store) ListUsers(ctx context.Context, f auth.UserFilter, now time.Time) ([]auth.UserSummary, error) {
	rows, err := s.db.QueryContext(ctx, `WITH u (id) AS (
			SELECT user_id FROM auth_sessions WHERE user_id > ?1
			UNION
			SELECT owner_id FROM auth_agents WHERE owner_id > ?1
			ORDER BY 1 LIMIT ?2)
		SELECT u.id,
			(SELECT count(*) FROM auth_sessions s
				WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > ?3),
			(SELECT count(*) FROM auth_agents a WHERE a.owner_id = u.id AND a.disabled_at IS NULL),
			(SELECT max(s.last_seen_at) FROM auth_sessions s WHERE s.user_id = u.id)
		FROM u ORDER BY u.id`, f.After, f.Limit, micros(now))
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing users: %w", err)
	}
	defer rows.Close()
	var out []auth.UserSummary
	for rows.Next() {
		var (
			u    auth.UserSummary
			seen sql.NullInt64
		)
		if err := rows.Scan(&u.User, &u.LiveSessions, &u.Agents, &seen); err != nil {
			return nil, fmt.Errorf("sqlitestore: reading user: %w", err)
		}
		u.LastSeenAt = fromNullMicros(seen)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing users: %w", err)
	}
	return out, nil
}

// ListAgents implements [auth.Store].
func (s *Store) ListAgents(ctx context.Context, f auth.AgentFilter) ([]auth.Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentColumns+`
		FROM auth_agents WHERE id > ?1 AND (?2 = '' OR owner_id = ?2) AND (NOT ?3 OR owner_id = '')
			AND (NOT ?5 OR disabled_at IS NOT NULL)
		ORDER BY id LIMIT ?4`,
		f.After, f.Owner, f.Unclaimed, f.Limit, f.Disabled)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing agents: %w", err)
	}
	defer rows.Close()
	var out []auth.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing agents: %w", err)
	}
	return out, nil
}

// Counts implements [auth.Store].
func (s *Store) Counts(ctx context.Context, now, since time.Time) (auth.Counts, error) {
	var c auth.Counts
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM (SELECT user_id FROM auth_sessions WHERE user_id <> ''
			UNION SELECT owner_id FROM auth_agents WHERE owner_id <> '')),
		(SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL AND expires_at > ?1),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NULL AND owner_id <> ''),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NULL AND owner_id = ''),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NOT NULL),
		(SELECT count(*) FROM auth_events WHERE at >= ?2)`, micros(now), micros(since)).Scan(
		&c.Users, &c.LiveSessions, &c.ActiveAgents, &c.UnclaimedAgents, &c.DisabledAgents, &c.EventsSince)
	if err != nil {
		return auth.Counts{}, fmt.Errorf("sqlitestore: counting: %w", err)
	}
	return c, nil
}

type scanner interface{ Scan(dest ...any) error }

func scanSession(row scanner) (auth.SessionRecord, error) {
	var (
		r                             auth.SessionRecord
		agent, parent                 sql.NullString
		scopes                        string
		created, authAt, seen, expire int64
		idle                          int64
		revoked, prevUntil, prevAuth  sql.NullInt64
		current, previous             []byte
		methods, prevMethods          string
		rotated                       sql.NullInt64
	)
	err := row.Scan(&r.ID, &r.Kind, &r.User, &agent, &parent, &r.Depth, &scopes,
		&created, &authAt, &seen, &idle, &expire, &revoked, &current, &previous, &prevUntil, &methods, &prevAuth,
		&prevMethods, &r.Name, &r.Client, &r.KeyThumbprint, &r.Device, &r.UserAgent, &rotated, &r.Resource)
	if rotated.Valid {
		r.RotatedAt = fromMicros(rotated.Int64)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.SessionRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.SessionRecord{}, fmt.Errorf("sqlitestore: reading session: %w", err)
	}
	if r.Scopes, err = decodeScopes(scopes); err != nil {
		return auth.SessionRecord{}, err
	}
	if r.Methods, err = decodeMethods(methods); err != nil {
		return auth.SessionRecord{}, err
	}
	if r.PreviousMethods, err = decodeMethods(prevMethods); err != nil {
		return auth.SessionRecord{}, err
	}
	r.PreviousAuthenticatedAt = fromNullMicros(prevAuth)
	if len(current) != len(r.CurrentHash) || (previous != nil && len(previous) != len(r.PreviousHash)) {
		return auth.SessionRecord{}, fmt.Errorf("sqlitestore: session %s has a malformed token hash", r.ID)
	}
	copy(r.CurrentHash[:], current)
	copy(r.PreviousHash[:], previous)
	r.Agent, r.Parent = auth.AgentID(agent.String), auth.SessionID(parent.String)
	r.CreatedAt, r.AuthenticatedAt, r.LastSeenAt = fromMicros(created), fromMicros(authAt), fromMicros(seen)
	r.IdleTimeout = time.Duration(idle) * time.Microsecond
	r.ExpiresAt, r.RevokedAt, r.PreviousValidUntil = fromMicros(expire), fromNullMicros(revoked), fromNullMicros(prevUntil)
	return r, nil
}

func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlitestore: beginning transaction: %w", err)
	}
	if err := fn(tx); err != nil {
		return errors.Join(err, ignoreDone(tx.Rollback()))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlitestore: committing: %w", err)
	}
	return nil
}

func ignoreDone(err error) error {
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}

// exists returns notFound when query matches no row.
func exists(ctx context.Context, tx *sql.Tx, notFound error, query string, args ...any) error {
	var one int
	err := tx.QueryRowContext(ctx, query, args...).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return notFound
	case err != nil:
		return fmt.Errorf("sqlitestore: checking row: %w", err)
	}
	return nil
}

func execCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: revoking sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: revoking sessions: %w", err)
	}
	return int(n), nil
}

func requireRow(res sql.Result) error {
	n, err := res.RowsAffected()
	switch {
	case err != nil:
		return fmt.Errorf("sqlitestore: reading result: %w", err)
	case n == 0:
		return auth.ErrNotFound
	}
	return nil
}

func encodeScopes(scopes []string) (string, error) {
	if scopes == nil {
		scopes = []string{}
	}
	b, err := json.Marshal(scopes)
	if err != nil {
		return "", fmt.Errorf("sqlitestore: encoding scopes: %w", err)
	}
	return string(b), nil
}

func decodeScopes(s string) ([]string, error) {
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("sqlitestore: decoding scopes: %w", err)
	}
	return out, nil
}

func encodeJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("sqlitestore: encoding: %w", err)
	}
	return string(b), nil
}

func methodsOrEmpty(m []auth.Method) []auth.Method {
	if m == nil {
		return []auth.Method{}
	}
	return m
}

// decodeMethods returns nil for an empty list, matching the other stores.
func decodeMethods(s string) ([]auth.Method, error) {
	var out []auth.Method
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("sqlitestore: decoding methods: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func micros(t time.Time) int64 { return t.UnixMicro() }

func nullMicros(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMicro(), Valid: true}
}

func fromMicros(v int64) time.Time { return time.UnixMicro(v).UTC() }

func fromNullMicros(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromMicros(v.Int64)
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func nullHash(h [32]byte) []byte {
	if h == ([32]byte{}) {
		return nil
	}
	return h[:]
}
