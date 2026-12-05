package pgstore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"tensile.tools/auth/ratelimit"
)

// pruneEvery is how many Allow calls pass between deletions of expired
// rate-limit rows.
const pruneEvery = 1000

// RateLimits is a [ratelimit.Backend] that keeps counters in PostgreSQL,
// in the auth_rate_limits table that [Migrate] creates. Every server that
// shares the database shares the counters, and the time comes from the
// database server, so they agree.
//
// It uses GCRA, like redislimit, in one statement per attempt. Use it when
// the deployment has PostgreSQL but no Redis or Valkey; each attempt costs
// one write.
type RateLimits struct {
	db    DB
	calls atomic.Uint64
}

var _ ratelimit.Backend = (*RateLimits)(nil)

// NewRateLimits returns a RateLimits that uses db.
func NewRateLimits(db DB) *RateLimits { return &RateLimits{db: db} }

// Allow implements [ratelimit.Backend]. It stores the attempt's arrival
// time only if the attempt is allowed, so throttled attempts don't push
// the wait further out.
func (r *RateLimits) Allow(ctx context.Context, key string, l ratelimit.Limit) (time.Duration, error) {
	if r.calls.Add(1)%pruneEvery == 0 {
		if _, err := r.Prune(ctx); err != nil {
			return 0, err
		}
	}
	interval := l.Interval().Microseconds()
	burst := interval * int64(l.Burst)
	var allowed bool
	err := r.db.QueryRow(ctx, `INSERT INTO auth_rate_limits AS r (key, tat)
		VALUES ($1, now() + $2::bigint * interval '1 microsecond')
		ON CONFLICT (key) DO UPDATE
			SET tat = GREATEST(r.tat, now()) + $2::bigint * interval '1 microsecond'
			WHERE GREATEST(r.tat, now()) + ($2::bigint - $3::bigint) * interval '1 microsecond' <= now()
		RETURNING true`, key, interval, burst).Scan(&allowed)
	switch {
	case err == nil:
		return 0, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return 0, fmt.Errorf("pgstore: rate limit: %w", err)
	}
	// The row exists and the attempt is too early: report the wait.
	var wait int64
	if err := r.db.QueryRow(ctx, `SELECT CEIL(EXTRACT(EPOCH FROM
			GREATEST(tat, now()) + ($2::bigint - $3::bigint) * interval '1 microsecond' - now()) * 1000000)::bigint
		FROM auth_rate_limits WHERE key = $1`, key, interval, burst).Scan(&wait); err != nil {
		return 0, fmt.Errorf("pgstore: rate limit wait: %w", err)
	}
	return max(time.Duration(wait)*time.Microsecond, time.Millisecond), nil
}

// Prune deletes up to 10,000 counters whose time has passed, which are the
// same as no counter, and returns how many it deleted. Allow calls it
// every 1,000 attempts.
func (r *RateLimits) Prune(ctx context.Context) (int, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM auth_rate_limits WHERE key IN (
		SELECT key FROM auth_rate_limits WHERE tat < now() LIMIT 10000)`)
	if err != nil {
		return 0, fmt.Errorf("pgstore: pruning rate limits: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
