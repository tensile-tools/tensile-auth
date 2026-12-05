package pgstore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProofReplays is a replay cache for DPoP proof IDs (dpop.ReplayCache) in
// PostgreSQL, in the auth_proof_replays table that [Migrate] creates.
// Every server that shares the database shares it, so a proof is accepted
// once across all of them.
//
// Each proof the service accepts costs one write, so pass it to
// dpop.WithReplays only when you run several servers; a single server can
// keep the default in-memory cache. A row expires at the time the proof
// stops being accepted, compared with the database server's clock.
type ProofReplays struct {
	db    DB
	calls atomic.Uint64
}

// NewProofReplays returns a ProofReplays that uses db.
func NewProofReplays(db DB) *ProofReplays { return &ProofReplays{db: db} }

// Spend records key until the time passed and reports whether it is
// fresh, as dpop.ReplayCache describes. One statement decides it, so
// concurrent calls with one key have one winner.
func (r *ProofReplays) Spend(ctx context.Context, key [32]byte, until time.Time) (bool, error) {
	if r.calls.Add(1)%pruneEvery == 0 {
		if _, err := r.Prune(ctx); err != nil {
			return false, err
		}
	}
	var fresh bool
	err := r.db.QueryRow(ctx, `INSERT INTO auth_proof_replays AS p (key, expires_at) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET expires_at = excluded.expires_at WHERE p.expires_at <= now()
		RETURNING true`, key[:], until).Scan(&fresh)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("pgstore: recording proof: %w", err)
	}
	return fresh, nil
}

// Prune deletes up to 10,000 expired proof IDs and returns how many it
// deleted. Spend calls it every 1,000 proofs.
func (r *ProofReplays) Prune(ctx context.Context) (int, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM auth_proof_replays WHERE key IN (
		SELECT key FROM auth_proof_replays WHERE expires_at <= now() LIMIT 10000)`)
	if err != nil {
		return 0, fmt.Errorf("pgstore: pruning proof replays: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
