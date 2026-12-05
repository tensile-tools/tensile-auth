package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
)

var _ auth.SignupStore = (*Store)(nil)

// signupLock is the advisory lock key that serializes the quota check in
// InsertSignup. The value is arbitrary but fixed.
const signupLock int64 = 0x7465_6e73_7369_676e // "tenssign"

// InsertSignup implements [auth.SignupStore]. It holds a transaction-level
// advisory lock while it counts and inserts, because READ COMMITTED would
// let concurrent signups each see room under the quota.
func (s *Store) InsertSignup(ctx context.Context, a auth.Agent, c auth.SignupClaim, rec auth.SessionRecord, maxUnclaimed int, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", signupLock); err != nil {
			return fmt.Errorf("pgstore: taking signup lock: %w", err)
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM auth_agents WHERE owner_id = ''").Scan(&n); err != nil {
			return fmt.Errorf("pgstore: counting unclaimed agents: %w", err)
		}
		if n >= maxUnclaimed {
			return auth.ErrQuotaExceeded
		}
		if _, err := tx.Exec(ctx, `INSERT INTO auth_agents (id, owner_id, name, scopes, created_at,
			disabled_at, claimed_type, type_verified, claim_by, claim_code_hash, pickup_hash)
			VALUES ($1, '', $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			string(a.ID), a.Name, scopes(a.Scopes), a.CreatedAt, nullTime(a.DisabledAt), a.ClaimedType,
			a.TypeVerified, a.ClaimBy, c.CodeHash[:], c.PickupHash[:]); err != nil {
			return fmt.Errorf("pgstore: inserting agent: %w", err)
		}
		if err := insertSession(ctx, tx, &rec); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// ClaimAgent implements [auth.SignupStore]. It locks the agent FOR UPDATE,
// so a concurrent claim with the same code waits, then sees the code gone.
func (s *Store) ClaimAgent(ctx context.Context, code [32]byte, c auth.Claim, rec auth.SessionRecord, ev auth.Event) (auth.Agent, int, error) {
	var a auth.Agent
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		r, e := rec, ev
		var err error
		if a, err = claim(ctx, tx, code, &c, &r, &e); err != nil {
			return err
		}
		ev = e
		return notifyChange(ctx, tx)
	})
	if err != nil {
		return auth.Agent{}, 0, err
	}
	return a, ev.Count, nil
}

func claim(ctx context.Context, tx pgx.Tx, code [32]byte, c *auth.Claim, rec *auth.SessionRecord, ev *auth.Event) (auth.Agent, error) {
	var (
		id     string
		pickup []byte
	)
	err := tx.QueryRow(ctx, `SELECT id, pickup_hash FROM auth_agents
		WHERE claim_code_hash = $1 AND owner_id = '' AND disabled_at IS NULL AND claim_by > $2 FOR UPDATE`,
		code[:], c.At).Scan(&id, &pickup)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.Agent{}, auth.ErrNotFound
	case err != nil:
		return auth.Agent{}, fmt.Errorf("pgstore: finding claim: %w", err)
	case len(pickup) != len(rec.CurrentHash):
		return auth.Agent{}, fmt.Errorf("pgstore: agent %s has a malformed pickup hash", id)
	}
	if qerr := checkOwned(ctx, tx, c.Owner, c.MaxOwned); qerr != nil {
		return auth.Agent{}, qerr
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_agents SET owner_id = $1, scopes = $2, claimed_at = $3,
		claim_code_hash = NULL, pickup_hash = NULL WHERE id = $4`,
		string(c.Owner), scopes(c.Scopes), c.At, id); err != nil {
		return auth.Agent{}, fmt.Errorf("pgstore: claiming agent: %w", err)
	}
	if ev.Count, err = revokeUntilStable(ctx, tx, revokeByAgent, id, c.At); err != nil {
		return auth.Agent{}, err
	}
	rec.Agent, ev.Agent = auth.AgentID(id), auth.AgentID(id)
	copy(rec.CurrentHash[:], pickup)
	return finishClaim(ctx, tx, rec, ev)
}

// finishClaim inserts the claimed agent's new session and the event, and
// returns the agent.
func finishClaim(ctx context.Context, tx pgx.Tx, rec *auth.SessionRecord, ev *auth.Event) (auth.Agent, error) {
	if err := insertSession(ctx, tx, rec); err != nil {
		return auth.Agent{}, err
	}
	if err := insertEvent(ctx, tx, ev); err != nil {
		return auth.Agent{}, err
	}
	return scanAgent(tx.QueryRow(ctx, "SELECT "+agentColumns+" FROM auth_agents WHERE id = $1", string(rec.Agent)))
}

// ExpireUnclaimed implements [auth.SignupStore]. It deletes the whole batch
// in one transaction. Agents that another transaction holds, such as one
// inserting a session for them, are skipped until the next sweep.
func (s *Store) ExpireUnclaimed(ctx context.Context, now time.Time, limit int, ev auth.Event) ([]auth.Event, error) {
	var out []auth.Event
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		ids, err := dueAgents(ctx, tx, now, limit)
		if err != nil || len(ids) == 0 {
			return err
		}
		for _, id := range ids {
			e := ev
			e.Agent = auth.AgentID(id)
			// Deleting a session deletes its token hashes and descendants.
			tag, err := tx.Exec(ctx, "DELETE FROM auth_sessions WHERE agent_id = $1", id)
			if err != nil {
				return fmt.Errorf("pgstore: deleting sessions: %w", err)
			}
			e.Count = int(tag.RowsAffected())
			if _, err := tx.Exec(ctx, "DELETE FROM auth_agents WHERE id = $1", id); err != nil {
				return fmt.Errorf("pgstore: deleting agent: %w", err)
			}
			if err := insertEvent(ctx, tx, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return notifyChange(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AgentByClaimCode implements [auth.SignupStore].
func (s *Store) AgentByClaimCode(ctx context.Context, code [32]byte) (auth.Agent, error) {
	a, err := scanAgent(s.db.QueryRow(ctx, "SELECT "+agentColumns+
		" FROM auth_agents WHERE claim_code_hash = $1 AND owner_id = ''", code[:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Agent{}, auth.ErrNotFound
	}
	return a, err
}

// DeleteSignup implements [auth.SignupStore].
func (s *Store) DeleteSignup(ctx context.Context, code [32]byte, ev auth.Event) (auth.Agent, int, error) {
	var a auth.Agent
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		a, err = scanAgent(tx.QueryRow(ctx, "SELECT "+agentColumns+
			" FROM auth_agents WHERE claim_code_hash = $1 AND owner_id = '' FOR UPDATE", code[:]))
		switch {
		case errors.Is(err, pgx.ErrNoRows), errors.Is(err, auth.ErrNotFound):
			return auth.ErrNotFound
		case err != nil:
			return err
		}
		ev.Agent = a.ID
		// Deleting a session deletes its token hashes and descendants.
		tag, err := tx.Exec(ctx, "DELETE FROM auth_sessions WHERE agent_id = $1", a.ID)
		if err != nil {
			return fmt.Errorf("pgstore: deleting sessions: %w", err)
		}
		ev.Count = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, "DELETE FROM auth_agents WHERE id = $1", a.ID); err != nil {
			return fmt.Errorf("pgstore: deleting agent: %w", err)
		}
		if err := insertEvent(ctx, tx, &ev); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
	})
	if err != nil {
		return auth.Agent{}, 0, err
	}
	return a, ev.Count, nil
}

func dueAgents(ctx context.Context, tx pgx.Tx, now time.Time, limit int) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM auth_agents WHERE owner_id = '' AND claim_by <= $1
		ORDER BY claim_by, id LIMIT $2 FOR UPDATE SKIP LOCKED`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("pgstore: finding expired agents: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("pgstore: finding expired agents: %w", err)
	}
	return ids, nil
}
