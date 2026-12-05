package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	auth "tensile.tools/auth"
)

var _ auth.IdentityStore = (*Store)(nil)

// InsertIdentity implements [auth.IdentityStore]. A first identity takes
// the same per-user lock as a first passkey, so the two checks serialize.
func (s *Store) InsertIdentity(ctx context.Context, r auth.IdentityRecord, first bool, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if first {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
				"tensile_auth_credentials:"+string(r.User)); err != nil {
				return fmt.Errorf("pgstore: locking user: %w", err)
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM auth_identities WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_credentials WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_recovery_codes WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_totp WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_emails WHERE user_id = $1)`, string(r.User)).Scan(&taken); err != nil {
				return fmt.Errorf("pgstore: checking sign-in methods: %w", err)
			}
			if taken {
				return auth.ErrFactorExists
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO auth_identities (issuer, subject, user_id, created_at, last_used_at)
			VALUES ($1, $2, $3, $4, $5)`, r.Issuer, r.Subject, string(r.User), r.CreatedAt, r.LastUsedAt)
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr) && pgErr.Code == "23505": // unique_violation
			return auth.ErrFactorExists
		case err != nil:
			return fmt.Errorf("pgstore: inserting identity: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

const identityColumns = "issuer, subject, user_id, created_at, last_used_at"

// IdentityByKey implements [auth.IdentityStore].
func (s *Store) IdentityByKey(ctx context.Context, issuer, subject string) (auth.IdentityRecord, error) {
	r, err := scanIdentity(s.db.QueryRow(ctx,
		"SELECT "+identityColumns+" FROM auth_identities WHERE issuer = $1 AND subject = $2", issuer, subject))
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.IdentityRecord{}, auth.ErrNotFound
	}
	return r, err
}

// ListIdentities implements [auth.IdentityStore].
func (s *Store) ListIdentities(ctx context.Context, u auth.UserID) ([]auth.IdentityRecord, error) {
	rows, err := s.db.Query(ctx, "SELECT "+identityColumns+
		" FROM auth_identities WHERE user_id = $1 ORDER BY created_at, issuer, subject", string(u))
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing identities: %w", err)
	}
	defer rows.Close()
	var out []auth.IdentityRecord
	for rows.Next() {
		r, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: listing identities: %w", err)
	}
	return out, nil
}

// TouchIdentity implements [auth.IdentityStore].
func (s *Store) TouchIdentity(ctx context.Context, issuer, subject string, at time.Time) error {
	tag, err := s.db.Exec(ctx, `UPDATE auth_identities SET last_used_at = greatest(last_used_at, $1)
		WHERE issuer = $2 AND subject = $3`, at, issuer, subject)
	if err != nil {
		return fmt.Errorf("pgstore: touching identity: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrNotFound
	}
	return nil
}

// DeleteIdentity implements [auth.IdentityStore].
func (s *Store) DeleteIdentity(ctx context.Context, u auth.UserID, issuer, subject string, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_identities WHERE issuer = $1 AND subject = $2 AND user_id = $3",
			issuer, subject, string(u))
		if err != nil {
			return fmt.Errorf("pgstore: deleting identity: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}

func scanIdentity(row pgx.Row) (auth.IdentityRecord, error) {
	var (
		r    auth.IdentityRecord
		user string
	)
	if err := row.Scan(&r.Issuer, &r.Subject, &user, &r.CreatedAt, &r.LastUsedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.IdentityRecord{}, err
		}
		return auth.IdentityRecord{}, fmt.Errorf("pgstore: reading identity: %w", err)
	}
	r.User = auth.UserID(user)
	r.CreatedAt, r.LastUsedAt = r.CreatedAt.UTC(), r.LastUsedAt.UTC()
	return r, nil
}
