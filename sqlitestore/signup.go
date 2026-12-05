package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.SignupStore = (*Store)(nil)

// InsertSignup implements [auth.SignupStore]. The transaction starts with
// BEGIN IMMEDIATE, so the quota count and the insert can't interleave with
// another signup.
func (s *Store) InsertSignup(ctx context.Context, a auth.Agent, c auth.SignupClaim, rec auth.SessionRecord, maxUnclaimed int, ev auth.Event) error {
	scopes, err := encodeScopes(a.Scopes)
	if err != nil {
		return err
	}
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM auth_agents WHERE owner_id = ''").Scan(&n); err != nil {
			return fmt.Errorf("sqlitestore: counting unclaimed agents: %w", err)
		}
		if n >= maxUnclaimed {
			return auth.ErrQuotaExceeded
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_agents (id, owner_id, name, scopes, created_at,
			disabled_at, claimed_type, type_verified, claim_by, claim_code_hash, pickup_hash)
			VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.Name, scopes, micros(a.CreatedAt), nullMicros(a.DisabledAt), a.ClaimedType, a.TypeVerified,
			micros(a.ClaimBy), c.CodeHash[:], c.PickupHash[:]); err != nil {
			return fmt.Errorf("sqlitestore: inserting agent: %w", err)
		}
		if err := s.insertSession(ctx, tx, &rec); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// ClaimAgent implements [auth.SignupStore].
func (s *Store) ClaimAgent(ctx context.Context, code [32]byte, c auth.Claim, rec auth.SessionRecord, ev auth.Event) (auth.Agent, int, error) {
	var a auth.Agent
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		a, err = s.claim(ctx, tx, code, &c, &rec, &ev)
		return err
	})
	if err != nil {
		return auth.Agent{}, 0, err
	}
	return a, ev.Count, nil
}

func (s *Store) claim(ctx context.Context, tx *sql.Tx, code [32]byte, c *auth.Claim, rec *auth.SessionRecord, ev *auth.Event) (auth.Agent, error) {
	scopes, err := encodeScopes(c.Scopes)
	if err != nil {
		return auth.Agent{}, err
	}
	var (
		id     auth.AgentID
		pickup []byte
	)
	err = tx.QueryRowContext(ctx, `SELECT id, pickup_hash FROM auth_agents
		WHERE claim_code_hash = ? AND owner_id = '' AND disabled_at IS NULL AND claim_by > ?`,
		code[:], micros(c.At)).Scan(&id, &pickup)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.Agent{}, auth.ErrNotFound
	case err != nil:
		return auth.Agent{}, fmt.Errorf("sqlitestore: finding claim: %w", err)
	case len(pickup) != len(rec.CurrentHash):
		return auth.Agent{}, fmt.Errorf("sqlitestore: agent %s has a malformed pickup hash", id)
	}
	if qerr := checkOwned(ctx, tx, c.Owner, c.MaxOwned); qerr != nil {
		return auth.Agent{}, qerr
	}
	if _, err = tx.ExecContext(ctx, `UPDATE auth_agents SET owner_id = ?, scopes = ?, claimed_at = ?,
		claim_code_hash = NULL, pickup_hash = NULL WHERE id = ?`, c.Owner, scopes, micros(c.At), id); err != nil {
		return auth.Agent{}, fmt.Errorf("sqlitestore: claiming agent: %w", err)
	}
	if ev.Count, err = execCount(ctx, tx, revokeByAgent, id, micros(c.At)); err != nil {
		return auth.Agent{}, err
	}
	rec.Agent, ev.Agent = id, id
	copy(rec.CurrentHash[:], pickup)
	return s.finishClaim(ctx, tx, id, rec, ev)
}

// finishClaim inserts the claimed agent's new session and the event, and
// returns the agent.
func (s *Store) finishClaim(ctx context.Context, tx *sql.Tx, id auth.AgentID, rec *auth.SessionRecord, ev *auth.Event) (auth.Agent, error) {
	if err := s.insertSession(ctx, tx, rec); err != nil {
		return auth.Agent{}, err
	}
	if err := insertEvent(ctx, tx, ev); err != nil {
		return auth.Agent{}, err
	}
	return scanAgent(tx.QueryRowContext(ctx, "SELECT "+agentColumns+" FROM auth_agents WHERE id = ?", id))
}

// ExpireUnclaimed implements [auth.SignupStore]. It deletes the whole batch
// in one transaction.
func (s *Store) ExpireUnclaimed(ctx context.Context, now time.Time, limit int, ev auth.Event) ([]auth.Event, error) {
	var out []auth.Event
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		out = nil
		ids, err := dueAgents(ctx, tx, now, limit)
		if err != nil {
			return err
		}
		for _, id := range ids {
			e := ev
			e.Agent = id
			if err := tx.QueryRowContext(ctx,
				"SELECT count(*) FROM auth_sessions WHERE agent_id = ?", id).Scan(&e.Count); err != nil {
				return fmt.Errorf("sqlitestore: counting sessions: %w", err)
			}
			// Deleting a session deletes its token hashes and descendants.
			if _, err := tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE agent_id = ?", id); err != nil {
				return fmt.Errorf("sqlitestore: deleting sessions: %w", err)
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM auth_agents WHERE id = ?", id); err != nil {
				return fmt.Errorf("sqlitestore: deleting agent: %w", err)
			}
			if err := insertEvent(ctx, tx, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AgentByClaimCode implements [auth.SignupStore].
func (s *Store) AgentByClaimCode(ctx context.Context, code [32]byte) (auth.Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, "SELECT "+agentColumns+
		" FROM auth_agents WHERE claim_code_hash = ? AND owner_id = ''", code[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return auth.Agent{}, auth.ErrNotFound
	}
	return a, err
}

// DeleteSignup implements [auth.SignupStore].
func (s *Store) DeleteSignup(ctx context.Context, code [32]byte, ev auth.Event) (auth.Agent, int, error) {
	var a auth.Agent
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		a, err = scanAgent(tx.QueryRowContext(ctx, "SELECT "+agentColumns+
			" FROM auth_agents WHERE claim_code_hash = ? AND owner_id = ''", code[:]))
		switch {
		case errors.Is(err, sql.ErrNoRows), errors.Is(err, auth.ErrNotFound):
			return auth.ErrNotFound
		case err != nil:
			return err
		}
		ev.Agent = a.ID
		// Count first: SQLite doesn't count rows a cascade deletes.
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM auth_sessions WHERE agent_id = ?", a.ID).Scan(&ev.Count); err != nil {
			return fmt.Errorf("sqlitestore: counting sessions: %w", err)
		}
		// Deleting a session deletes its token hashes and descendants.
		if _, err := tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE agent_id = ?", a.ID); err != nil {
			return fmt.Errorf("sqlitestore: deleting sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM auth_agents WHERE id = ?", a.ID); err != nil {
			return fmt.Errorf("sqlitestore: deleting agent: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
	if err != nil {
		return auth.Agent{}, 0, err
	}
	return a, ev.Count, nil
}

func dueAgents(ctx context.Context, tx *sql.Tx, now time.Time, limit int) ([]auth.AgentID, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM auth_agents WHERE owner_id = '' AND claim_by <= ?
		ORDER BY claim_by, id LIMIT ?`, micros(now), limit)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: finding expired agents: %w", err)
	}
	defer rows.Close()
	var ids []auth.AgentID
	for rows.Next() {
		var id auth.AgentID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sqlitestore: reading agent: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: finding expired agents: %w", err)
	}
	return ids, nil
}
