// Package pgstore is an [auth.Store] backed by PostgreSQL, using pgx v5.
//
// The app owns the connection pool and passes it in:
//
//	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
//	if err != nil {
//		return err
//	}
//	if err := pgstore.Migrate(ctx, pool); err != nil {
//		return err
//	}
//	svc, err := auth.New(pgstore.New(pool))
//
// # Concurrency
//
// Postgres runs at READ COMMITTED, so two rules keep delegation and
// revocation safe when they race:
//
//   - InsertSession locks the parent session and the agent FOR SHARE before
//     it inserts, so a concurrent revocation waits for the insert to commit.
//   - Revocation repeats its recursive UPDATE until a pass changes no rows,
//     because each statement sees the session tree as it was when the
//     statement started and can miss a child committed while it waited.
//
// Measured on Postgres 18, either rule alone still left live children under
// revoked parents; both together left none. Transactions that fail with a
// deadlock or serialization error are retried.
package pgstore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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

// DB is the subset of pgx used by the store. *pgxpool.Pool and *pgx.Conn
// implement it.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// testHookMidSwap, when set by a test, runs inside SwapToken's transaction
// after the current hash has been replaced and before the new hash is
// recorded. The crash test uses it to kill the process mid-rotation.
var testHookMidSwap func()

// Store is safe for concurrent use when db is.
type Store struct {
	db DB
}

var _ auth.Store = (*Store)(nil)

// New returns a store that uses db. The database must be migrated with
// [Migrate] or [Migrations].
func New(db DB) *Store { return &Store{db: db} }

// migrationLock is the advisory lock key that serializes Migrate across
// processes. The value is arbitrary but fixed.
const migrationLock int64 = 0x7465_6e73_6175_7468 // "tensauth"

// Migrate applies pending migrations in one transaction, holding an
// advisory lock so concurrent processes don't migrate twice. It is safe to
// call on every start.
func Migrate(ctx context.Context, db DB) error {
	files, err := migrate.Load(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	return inTx(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLock); err != nil {
			return fmt.Errorf("pgstore: taking migration lock: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS tensile_auth_schema_version (
			version integer PRIMARY KEY, applied_at timestamptz NOT NULL)`); err != nil {
			return fmt.Errorf("pgstore: creating version table: %w", err)
		}
		var current int
		if err := tx.QueryRow(ctx,
			"SELECT coalesce(max(version), 0) FROM tensile_auth_schema_version").Scan(&current); err != nil {
			return fmt.Errorf("pgstore: reading schema version: %w", err)
		}
		if current > len(files) {
			return fmt.Errorf("pgstore: database schema version %d is newer than this library (%d)", current, len(files))
		}
		for _, f := range files[current:] {
			if _, err := tx.Exec(ctx, f.SQL); err != nil {
				return fmt.Errorf("pgstore: applying %s: %w", f.Name, err)
			}
			if _, err := tx.Exec(ctx,
				"INSERT INTO tensile_auth_schema_version (version, applied_at) VALUES ($1, now())", f.Version); err != nil {
				return fmt.Errorf("pgstore: recording %s: %w", f.Name, err)
			}
		}
		return nil
	})
}

const sessionColumns = `s.id, s.kind, s.user_id, s.agent_id, s.parent_id, s.depth, s.scopes,
	s.created_at, s.authenticated_at, s.last_seen_at, s.idle_timeout_us, s.expires_at, s.revoked_at,
	s.current_hash, s.previous_hash, s.previous_valid_until, s.methods, s.previous_authenticated_at,
	s.previous_methods, s.name, s.client, s.key_thumbprint, s.device, s.user_agent, s.rotated_at, s.resource`

// InsertSession implements [auth.Store].
func (s *Store) InsertSession(ctx context.Context, r auth.SessionRecord, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if err := insertSession(ctx, tx, &r); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// insertSession locks r's parent and agent FOR SHARE, checks that they are
// live, and inserts r.
func insertSession(ctx context.Context, tx pgx.Tx, r *auth.SessionRecord) error {
	if r.Parent != "" {
		if err := exists(ctx, tx, auth.ErrParentInactive,
			"SELECT 1 FROM auth_sessions WHERE id = $1 AND revoked_at IS NULL FOR SHARE", string(r.Parent)); err != nil {
			return err
		}
	}
	if r.Agent != "" {
		if err := exists(ctx, tx, auth.ErrAgentInactive,
			"SELECT 1 FROM auth_agents WHERE id = $1 AND disabled_at IS NULL FOR SHARE", string(r.Agent)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO auth_sessions (
		id, kind, user_id, agent_id, parent_id, depth, scopes, created_at, authenticated_at,
		last_seen_at, idle_timeout_us, expires_at, revoked_at, current_hash, previous_hash,
		previous_valid_until, methods, previous_authenticated_at, previous_methods, name, client, key_thumbprint,
		device, user_agent, rotated_at, resource)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26)`,
		string(r.ID), int16(r.Kind), string(r.User), nullString(string(r.Agent)), nullString(string(r.Parent)),
		r.Depth, scopes(r.Scopes), r.CreatedAt, r.AuthenticatedAt, r.LastSeenAt, r.IdleTimeout.Microseconds(),
		r.ExpiresAt, nullTime(r.RevokedAt), r.CurrentHash[:], nullHash(r.PreviousHash), nullTime(r.PreviousValidUntil),
		methodStrings(r.Methods), nullTime(r.PreviousAuthenticatedAt), methodStrings(r.PreviousMethods),
		r.Name, r.Client, r.KeyThumbprint, r.Device, r.UserAgent, nullTime(r.RotatedAt), r.Resource); err != nil {
		return fmt.Errorf("pgstore: inserting session: %w", err)
	}
	return insertHash(ctx, tx, r.CurrentHash, r.ID)
}

func insertHash(ctx context.Context, tx pgx.Tx, h [32]byte, id auth.SessionID) error {
	if _, err := tx.Exec(ctx,
		"INSERT INTO auth_token_hashes (hash, session_id) VALUES ($1, $2)", h[:], string(id)); err != nil {
		return fmt.Errorf("pgstore: inserting token hash: %w", err)
	}
	return nil
}

// SessionByHash implements [auth.Store].
func (s *Store) SessionByHash(ctx context.Context, h [32]byte) (auth.SessionRecord, auth.HashMatch, error) {
	row := s.db.QueryRow(ctx, `SELECT `+sessionColumns+`
		FROM auth_token_hashes h JOIN auth_sessions s ON s.id = h.session_id WHERE h.hash = $1`, h[:])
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
	tag, err := s.db.Exec(ctx,
		"UPDATE auth_sessions SET last_seen_at = greatest(last_seen_at, $1) WHERE id = $2", seen, string(id))
	if err != nil {
		return fmt.Errorf("pgstore: touching session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrNotFound
	}
	return nil
}

// SwapToken implements [auth.Store].
func (s *Store) SwapToken(ctx context.Context, id auth.SessionID, sw auth.Swap, ev auth.Event) error {
	var methods []string
	if sw.Methods != nil {
		methods = methodStrings(sw.Methods)
	}
	next := sw.Next
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE auth_sessions
			SET previous_hash = current_hash, previous_valid_until = $1, current_hash = $2,
				previous_authenticated_at = authenticated_at, previous_methods = methods,
				authenticated_at = coalesce($5, authenticated_at), methods = coalesce($6, methods),
				rotated_at = coalesce($7, rotated_at)
			WHERE id = $3 AND current_hash = $4`,
			sw.GraceUntil, next[:], string(id), sw.Old[:], nullTime(sw.AuthenticatedAt), methods, nullTime(sw.At))
		if err != nil {
			return fmt.Errorf("pgstore: swapping token: %w", err)
		}
		if tag.RowsAffected() == 0 {
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_sessions WHERE id = $1", string(id)); err != nil {
				return err
			}
			return auth.ErrRotateConflict
		}
		if testHookMidSwap != nil {
			testHookMidSwap()
		}
		if err := insertHash(ctx, tx, next, id); err != nil {
			return err
		}
		if err := insertEvent(ctx, tx, &ev); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
	})
}

const revokeTree = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE id = $1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = $2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

const revokeByUser = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE user_id = $1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = $2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

const revokeByAgent = `WITH RECURSIVE tree(id) AS (
		SELECT id FROM auth_sessions WHERE agent_id = $1
		UNION SELECT s.id FROM auth_sessions s JOIN tree t ON s.parent_id = t.id)
	UPDATE auth_sessions SET revoked_at = $2 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`

// RevokeTree implements [auth.Store].
func (s *Store) RevokeTree(ctx context.Context, root auth.SessionID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		e := ev
		var user string
		err := tx.QueryRow(ctx, "SELECT user_id FROM auth_sessions WHERE id = $1", string(root)).Scan(&user)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("pgstore: reading session: %w", err)
		}
		if e.User == "" {
			e.User = auth.UserID(user)
		}
		if e.Count, err = revokeUntilStable(ctx, tx, revokeTree, string(root), e.At); err != nil {
			return err
		}
		ev = e
		if err := insertEvent(ctx, tx, &e); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
	})
	return ev.Count, err
}

// RevokeUser implements [auth.Store].
func (s *Store) RevokeUser(ctx context.Context, u auth.UserID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		e := ev
		var err error
		if e.Count, err = revokeUntilStable(ctx, tx, revokeByUser, string(u), e.At); err != nil {
			return err
		}
		ev = e
		if err := insertEvent(ctx, tx, &e); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
	})
	return ev.Count, err
}

// RevokeAgent implements [auth.Store]. Disabling the agent waits for any
// InsertSession that holds the agent FOR SHARE, so no new session for the
// agent can commit after this transaction's revocation pass.
func (s *Store) RevokeAgent(ctx context.Context, id auth.AgentID, ev auth.Event) (int, error) {
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		e := ev
		var owner string
		err := tx.QueryRow(ctx, `UPDATE auth_agents SET disabled_at = coalesce(disabled_at, $1)
			WHERE id = $2 RETURNING owner_id`, e.At, string(id)).Scan(&owner)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("pgstore: disabling agent: %w", err)
		}
		if e.User == "" {
			e.User = auth.UserID(owner)
		}
		if e.Count, err = revokeUntilStable(ctx, tx, revokeByAgent, string(id), e.At); err != nil {
			return err
		}
		ev = e
		if err := insertEvent(ctx, tx, &e); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
	})
	return ev.Count, err
}

// maxRevokePasses bounds revokeUntilStable. Each pass that changes rows
// revokes at least one more session, so real trees stop long before this.
const maxRevokePasses = 1000

// revokeUntilStable repeats a recursive revoke until a pass changes no
// rows. See the package documentation for why one pass is not enough.
func revokeUntilStable(ctx context.Context, tx pgx.Tx, query, key string, at time.Time) (int, error) {
	total := 0
	for range maxRevokePasses {
		tag, err := tx.Exec(ctx, query, key, at)
		if err != nil {
			return 0, fmt.Errorf("pgstore: revoking sessions: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return total, nil
		}
		total += int(tag.RowsAffected())
	}
	return 0, fmt.Errorf("pgstore: revocation still changing rows after %d passes", maxRevokePasses)
}

// InsertAgent implements [auth.Store].
func (s *Store) InsertAgent(ctx context.Context, a auth.Agent, maxOwned int, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if err := checkOwned(ctx, tx, a.Owner, maxOwned); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO auth_agents (id, owner_id, name, scopes, created_at, disabled_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, string(a.ID), string(a.Owner), a.Name, scopes(a.Scopes),
			a.CreatedAt, nullTime(a.DisabledAt)); err != nil {
			return fmt.Errorf("pgstore: inserting agent: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// checkOwned returns auth.ErrQuotaExceeded when maxOwned is positive and u
// owns maxOwned or more enabled agents. It takes a transaction-scoped
// advisory lock on u first, because READ COMMITTED would let two
// transactions count the same agents and both insert.
func checkOwned(ctx context.Context, tx pgx.Tx, u auth.UserID, maxOwned int) error {
	if maxOwned <= 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
		"tensile_auth_agents:"+string(u)); err != nil {
		return fmt.Errorf("pgstore: locking owner: %w", err)
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM auth_agents
		WHERE owner_id = $1 AND disabled_at IS NULL`, string(u)).Scan(&n); err != nil {
		return fmt.Errorf("pgstore: counting agents: %w", err)
	}
	if n >= maxOwned {
		return auth.ErrQuotaExceeded
	}
	return nil
}

// Agent implements [auth.Store].
func (s *Store) Agent(ctx context.Context, id auth.AgentID) (auth.Agent, error) {
	return scanAgent(s.db.QueryRow(ctx, "SELECT "+agentColumns+" FROM auth_agents WHERE id = $1", string(id)))
}

const agentColumns = `id, owner_id, name, scopes, created_at, disabled_at, claimed_type, type_verified,
	claim_by, claimed_at`

func scanAgent(row pgx.Row) (auth.Agent, error) {
	var (
		a                  auth.Agent
		aid, owner         string
		createdAt          time.Time
		disabledAt         *time.Time
		claimBy, claimedAt *time.Time
		scopesFromTable    []string
	)
	err := row.Scan(&aid, &owner, &a.Name, &scopesFromTable, &createdAt, &disabledAt, &a.ClaimedType,
		&a.TypeVerified, &claimBy, &claimedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.Agent{}, auth.ErrNotFound
	case err != nil:
		return auth.Agent{}, fmt.Errorf("pgstore: reading agent: %w", err)
	}
	a.ID, a.Owner, a.Scopes = auth.AgentID(aid), auth.UserID(owner), scopesFromTable
	a.CreatedAt, a.DisabledAt = createdAt, deref(disabledAt)
	a.ClaimBy, a.ClaimedAt = deref(claimBy), deref(claimedAt)
	return a, nil
}

// ListSessions implements [auth.Store]. Results are ordered by creation time.
func (s *Store) ListSessions(ctx context.Context, u auth.UserID) ([]auth.SessionRecord, error) {
	rows, err := s.db.Query(ctx, `SELECT `+sessionColumns+`
		FROM auth_sessions s WHERE s.user_id = $1 ORDER BY s.created_at, s.id`, string(u))
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing sessions: %w", err)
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
		return nil, fmt.Errorf("pgstore: listing sessions: %w", err)
	}
	return out, nil
}

// DeleteExpired implements [auth.Store]. Deleting a session also deletes
// its token hashes and, through the parent key, its descendants, which
// never outlive it.
func (s *Store) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	var n int
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			"SELECT count(*) FROM auth_sessions WHERE expires_at < $1", before).Scan(&n); err != nil {
			return fmt.Errorf("pgstore: counting expired sessions: %w", err)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM auth_sessions WHERE expires_at < $1", before); err != nil {
			return fmt.Errorf("pgstore: deleting expired sessions: %w", err)
		}
		return notifyChange(ctx, tx)
	})
	return n, err
}

// ListEvents implements [auth.Store].
func (s *Store) ListEvents(ctx context.Context, f auth.EventFilter) ([]auth.Event, error) {
	kinds := make([]string, 0, len(f.Kinds))
	for _, k := range f.Kinds {
		kinds = append(kinds, string(k))
	}
	order := "ASC"
	if f.Descending {
		order = "DESC"
	}
	rows, err := s.db.Query(ctx, `SELECT `+eventColumns+`
		FROM auth_events WHERE seq > $1 AND ($2 <= 0 OR seq < $2)
			AND ($3 = '' OR user_id = $3) AND ($4 = '' OR agent_id = $4) AND ($5 = '' OR actor_user = $5)
			AND (cardinality($6::text[]) = 0 OR kind = ANY($6))
		ORDER BY seq `+order+` LIMIT $7`,
		f.AfterSeq, f.BeforeSeq, string(f.User), string(f.Agent), string(f.Actor), kinds, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing events: %w", err)
	}
	return collectEvents(rows)
}

// eventColumns are the columns scanEvent reads, in order.
const eventColumns = `seq, kind, at, user_id, agent_id, session_id, parent_id, count,
	factor, methods, action, reason, client, until_at, pos, hash, source, actor_user, actor_agent, actor_session,
	detail`

// collectEvents reads every row of rows with scanEvent and closes rows.
func collectEvents(rows pgx.Rows) ([]auth.Event, error) {
	defer rows.Close()
	var out []auth.Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: reading events: %w", err)
	}
	return out, nil
}

func scanEvent(row pgx.Row) (auth.Event, error) {
	var (
		e                                auth.Event
		kind, user, agent, session, prnt string
		reason                           string
		methods                          []string
		until                            *time.Time
		pos                              *int64
		hash                             []byte
		actorUser, actorAgent, actorSes  string
	)
	if err := row.Scan(&e.Seq, &kind, &e.At, &user, &agent, &session, &prnt, &e.Count,
		&e.Factor, &methods, &e.Action, &reason, &e.Client, &until, &pos, &hash, &e.Source,
		&actorUser, &actorAgent, &actorSes, &e.Detail); err != nil {
		return auth.Event{}, fmt.Errorf("pgstore: reading event: %w", err)
	}
	e.Kind, e.User, e.Agent = auth.EventKind(kind), auth.UserID(user), auth.AgentID(agent)
	e.Session, e.Parent, e.Methods = auth.SessionID(session), auth.SessionID(prnt), toMethods(methods)
	e.Reason = auth.Reason(reason)
	e.Actor = auth.Actor{User: auth.UserID(actorUser), Agent: auth.AgentID(actorAgent), Session: auth.SessionID(actorSes)}
	if until != nil {
		e.Until = *until
	}
	if pos != nil {
		e.Pos = *pos
		if len(hash) != len(e.Hash) {
			return auth.Event{}, fmt.Errorf("pgstore: event %d has a malformed chain hash", e.Seq)
		}
		copy(e.Hash[:], hash)
	}
	return e, nil
}

// sealLock is the advisory lock key, with the schema, that serializes
// SealEvents.
const sealLock = 740_221_501

// SealEvents implements [auth.Store].
func (s *Store) SealEvents(ctx context.Context, limit int,
	seal func(head auth.ChainHead, evs []auth.Event) ([]auth.ChainLink, error),
) (int, error) {
	n := 0
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))", sealLock); err != nil {
			return fmt.Errorf("pgstore: locking the audit chain: %w", err)
		}
		var head auth.ChainHead
		var hash []byte
		err := tx.QueryRow(ctx, "SELECT pos, hash FROM auth_events WHERE pos IS NOT NULL ORDER BY pos DESC LIMIT 1").
			Scan(&head.Pos, &hash)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("pgstore: reading the chain head: %w", err)
		default:
			copy(head.Hash[:], hash)
		}
		rows, err := tx.Query(ctx, `SELECT `+eventColumns+` FROM auth_events WHERE pos IS NULL ORDER BY seq LIMIT $1`, limit)
		if err != nil {
			return fmt.Errorf("pgstore: reading unsealed events: %w", err)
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
			tag, err := tx.Exec(ctx, "UPDATE auth_events SET pos = $1, hash = $2 WHERE seq = $3 AND pos IS NULL",
				l.Pos, l.Hash[:], l.Seq)
			if err != nil {
				return fmt.Errorf("pgstore: sealing event %d: %w", l.Seq, err)
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("pgstore: event %d was already sealed", l.Seq)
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
	rows, err := s.db.Query(ctx, `SELECT `+eventColumns+` FROM auth_events WHERE pos > $1 ORDER BY pos LIMIT $2`,
		after, limit)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading the audit chain: %w", err)
	}
	return collectEvents(rows)
}

// ListUsers implements [auth.Store].
func (s *Store) ListUsers(ctx context.Context, f auth.UserFilter, now time.Time) ([]auth.UserSummary, error) {
	rows, err := s.db.Query(ctx, `WITH u (id) AS (
			SELECT user_id FROM auth_sessions WHERE user_id > $1
			UNION
			SELECT owner_id FROM auth_agents WHERE owner_id > $1
			ORDER BY 1 LIMIT $2)
		SELECT u.id,
			(SELECT count(*) FROM auth_sessions s
				WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > $3),
			(SELECT count(*) FROM auth_agents a WHERE a.owner_id = u.id AND a.disabled_at IS NULL),
			(SELECT max(s.last_seen_at) FROM auth_sessions s WHERE s.user_id = u.id)
		FROM u ORDER BY u.id`, string(f.After), f.Limit, now)
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing users: %w", err)
	}
	defer rows.Close()
	var out []auth.UserSummary
	for rows.Next() {
		var (
			id   string
			u    auth.UserSummary
			seen *time.Time
		)
		if err := rows.Scan(&id, &u.LiveSessions, &u.Agents, &seen); err != nil {
			return nil, fmt.Errorf("pgstore: reading user: %w", err)
		}
		u.User, u.LastSeenAt = auth.UserID(id), deref(seen)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: listing users: %w", err)
	}
	return out, nil
}

// ListAgents implements [auth.Store].
func (s *Store) ListAgents(ctx context.Context, f auth.AgentFilter) ([]auth.Agent, error) {
	rows, err := s.db.Query(ctx, `SELECT `+agentColumns+`
		FROM auth_agents WHERE id > $1 AND ($2 = '' OR owner_id = $2) AND (NOT $3 OR owner_id = '')
			AND (NOT $5 OR disabled_at IS NOT NULL)
		ORDER BY id LIMIT $4`,
		string(f.After), string(f.Owner), f.Unclaimed, f.Limit, f.Disabled)
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing agents: %w", err)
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
		return nil, fmt.Errorf("pgstore: listing agents: %w", err)
	}
	return out, nil
}

// Counts implements [auth.Store].
func (s *Store) Counts(ctx context.Context, now, since time.Time) (auth.Counts, error) {
	var c auth.Counts
	err := s.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM (SELECT user_id FROM auth_sessions WHERE user_id <> ''
			UNION SELECT owner_id FROM auth_agents WHERE owner_id <> '') u),
		(SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL AND expires_at > $1),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NULL AND owner_id <> ''),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NULL AND owner_id = ''),
		(SELECT count(*) FROM auth_agents WHERE disabled_at IS NOT NULL),
		(SELECT count(*) FROM auth_events WHERE at >= $2)`, now, since).Scan(
		&c.Users, &c.LiveSessions, &c.ActiveAgents, &c.UnclaimedAgents, &c.DisabledAgents, &c.EventsSince)
	if err != nil {
		return auth.Counts{}, fmt.Errorf("pgstore: counting: %w", err)
	}
	return c, nil
}

// ChangeChannel is the LISTEN/NOTIFY channel on which the store announces
// committed changes that can invalidate cached lookups: rotations,
// revocations, and deletions. Notifications are database-wide, so the
// payload is the schema that holds the store's tables, and [Watch] ignores
// notifications that name a different schema.
const ChangeChannel = "tensile_auth_changed"

// tableSchema returns the schema that holds auth_sessions, as resolved
// through the connection's search_path. Unlike current_schema(), it names
// the same schema for every connection that uses these tables, whatever
// else is on its search_path.
const tableSchema = "SELECT c.relnamespace::regnamespace::text FROM pg_class c WHERE c.oid = 'auth_sessions'::regclass"

// notifyChange queues a notification that Postgres delivers when, and only
// if, the transaction commits.
func notifyChange(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_notify($1, ("+tableSchema+"))", ChangeChannel); err != nil {
		return fmt.Errorf("pgstore: queueing change notification: %w", err)
	}
	return nil
}

// RecordEvent implements [auth.Store].
func (s *Store) RecordEvent(ctx context.Context, ev auth.Event) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error { return insertEvent(ctx, tx, &ev) })
}

func insertEvent(ctx context.Context, tx pgx.Tx, ev *auth.Event) error {
	if _, err := tx.Exec(ctx, `INSERT INTO auth_events
		(kind, at, user_id, agent_id, session_id, parent_id, count, factor, methods, action, reason, client,
			until_at, source, actor_user, actor_agent, actor_session, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`, string(ev.Kind), ev.At,
		string(ev.User), string(ev.Agent), string(ev.Session), string(ev.Parent), ev.Count, ev.Factor,
		methodStrings(ev.Methods), ev.Action, string(ev.Reason), ev.Client, nullTime(ev.Until), ev.Source,
		string(ev.Actor.User), string(ev.Actor.Agent), string(ev.Actor.Session), ev.Detail); err != nil {
		return fmt.Errorf("pgstore: recording event: %w", err)
	}
	return nil
}

func scanSession(row pgx.Row) (auth.SessionRecord, error) {
	var (
		r                    auth.SessionRecord
		id, user             string
		agent, parent        *string
		kind                 int16
		idle                 int64
		revoked, prevUntil   *time.Time
		prevAuth             *time.Time
		current, previous    []byte
		createdAt, authAt    time.Time
		lastSeenAt, expireAt time.Time
		methods, prevMethods []string
		rotated              *time.Time
	)
	err := row.Scan(&id, &kind, &user, &agent, &parent, &r.Depth, &r.Scopes,
		&createdAt, &authAt, &lastSeenAt, &idle, &expireAt, &revoked, &current, &previous, &prevUntil,
		&methods, &prevAuth, &prevMethods, &r.Name, &r.Client, &r.KeyThumbprint, &r.Device, &r.UserAgent, &rotated, &r.Resource)
	if rotated != nil {
		r.RotatedAt = rotated.UTC()
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.SessionRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.SessionRecord{}, fmt.Errorf("pgstore: reading session: %w", err)
	}
	if len(current) != len(r.CurrentHash) || (previous != nil && len(previous) != len(r.PreviousHash)) {
		return auth.SessionRecord{}, fmt.Errorf("pgstore: session %s has a malformed token hash", id)
	}
	switch kind {
	case 1:
		r.Kind = auth.SessionHuman
	case 2:
		r.Kind = auth.SessionAgent
	case 3:
		r.Kind = auth.SessionPAT
	case 4:
		r.Kind = auth.SessionOAuth
	case 5:
		r.Kind = auth.SessionRefresh
	default:
		return auth.SessionRecord{}, fmt.Errorf("pgstore: session %s has unknown kind %d", id, kind)
	}
	copy(r.CurrentHash[:], current)
	copy(r.PreviousHash[:], previous)
	r.ID, r.User = auth.SessionID(id), auth.UserID(user)
	r.Agent, r.Parent = auth.AgentID(derefString(agent)), auth.SessionID(derefString(parent))
	r.CreatedAt, r.AuthenticatedAt, r.LastSeenAt, r.ExpiresAt = createdAt, authAt, lastSeenAt, expireAt
	r.IdleTimeout = time.Duration(idle) * time.Microsecond
	r.RevokedAt, r.PreviousValidUntil = deref(revoked), deref(prevUntil)
	r.Methods, r.PreviousAuthenticatedAt = toMethods(methods), deref(prevAuth)
	r.PreviousMethods = toMethods(prevMethods)
	return r, nil
}

// maxAttempts is how many times inTx runs a transaction that fails with a
// deadlock or serialization failure.
const maxAttempts = 3

func inTx(ctx context.Context, db DB, fn func(pgx.Tx) error) error {
	var err error
	for range maxAttempts {
		err = pgx.BeginFunc(ctx, db, fn)
		if !retryable(err) {
			break
		}
	}
	return err
}

func retryable(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40P01", "40001": // deadlock_detected, serialization_failure
		return true
	default:
		return false
	}
}

// exists returns notFound when query matches no row.
func exists(ctx context.Context, tx pgx.Tx, notFound error, query string, args ...any) error {
	var one int
	err := tx.QueryRow(ctx, query, args...).Scan(&one)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return notFound
	case err != nil:
		return fmt.Errorf("pgstore: checking row: %w", err)
	}
	return nil
}

// methodStrings converts methods for a text[] column; nil becomes empty.
func methodStrings(m []auth.Method) []string {
	out := make([]string, len(m))
	for i, v := range m {
		out[i] = string(v)
	}
	return out
}

// toMethods converts a text[] column; an empty array becomes nil, matching
// the other stores.
func toMethods(s []string) []auth.Method {
	if len(s) == 0 {
		return nil
	}
	out := make([]auth.Method, len(s))
	for i, v := range s {
		out[i] = auth.Method(v)
	}
	return out
}

func scopes(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nullHash(h [32]byte) []byte {
	if h == ([32]byte{}) {
		return nil
	}
	return h[:]
}
