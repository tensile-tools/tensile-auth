package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.IdentityStore = (*Store)(nil)

// InsertIdentity implements [auth.IdentityStore].
func (s *Store) InsertIdentity(ctx context.Context, r auth.IdentityRecord, first bool, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if first {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM auth_identities WHERE user_id = ?) +
				(SELECT count(*) FROM auth_credentials WHERE user_id = ?) +
				(SELECT count(*) FROM auth_recovery_codes WHERE user_id = ?) +
				(SELECT count(*) FROM auth_totp WHERE user_id = ?) +
				(SELECT count(*) FROM auth_emails WHERE user_id = ?)`, r.User, r.User, r.User, r.User, r.User).Scan(&n); err != nil {
				return fmt.Errorf("sqlitestore: counting sign-in methods: %w", err)
			}
			if n > 0 {
				return auth.ErrFactorExists
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_identities (issuer, subject, user_id, created_at, last_used_at)
			VALUES (?, ?, ?, ?, ?)`, r.Issuer, r.Subject, r.User, micros(r.CreatedAt), micros(r.LastUsedAt))
		switch {
		case isUniqueViolation(err):
			return auth.ErrFactorExists
		case err != nil:
			return fmt.Errorf("sqlitestore: inserting identity: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

const identityColumns = "issuer, subject, user_id, created_at, last_used_at"

// IdentityByKey implements [auth.IdentityStore].
func (s *Store) IdentityByKey(ctx context.Context, issuer, subject string) (auth.IdentityRecord, error) {
	r, err := scanIdentity(s.db.QueryRowContext(ctx,
		"SELECT "+identityColumns+" FROM auth_identities WHERE issuer = ? AND subject = ?", issuer, subject))
	if errors.Is(err, sql.ErrNoRows) {
		return auth.IdentityRecord{}, auth.ErrNotFound
	}
	return r, err
}

// ListIdentities implements [auth.IdentityStore].
func (s *Store) ListIdentities(ctx context.Context, u auth.UserID) ([]auth.IdentityRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+identityColumns+
		" FROM auth_identities WHERE user_id = ? ORDER BY created_at, issuer, subject", u)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing identities: %w", err)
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
		return nil, fmt.Errorf("sqlitestore: listing identities: %w", err)
	}
	return out, nil
}

// TouchIdentity implements [auth.IdentityStore].
func (s *Store) TouchIdentity(ctx context.Context, issuer, subject string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE auth_identities SET last_used_at = max(last_used_at, ?)
		WHERE issuer = ? AND subject = ?`, micros(at), issuer, subject)
	if err != nil {
		return fmt.Errorf("sqlitestore: touching identity: %w", err)
	}
	return oneRow(res, "touching identity")
}

// DeleteIdentity implements [auth.IdentityStore].
func (s *Store) DeleteIdentity(ctx context.Context, u auth.UserID, issuer, subject string, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM auth_identities WHERE issuer = ? AND subject = ? AND user_id = ?",
			issuer, subject, u)
		if err != nil {
			return fmt.Errorf("sqlitestore: deleting identity: %w", err)
		}
		if err := oneRow(res, "deleting identity"); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// oneRow returns auth.ErrNotFound unless res affected a row.
func oneRow(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	switch {
	case err != nil:
		return fmt.Errorf("sqlitestore: %s: %w", op, err)
	case n == 0:
		return auth.ErrNotFound
	}
	return nil
}

func scanIdentity(row scanner) (auth.IdentityRecord, error) {
	var (
		r               auth.IdentityRecord
		user            string
		created, usedAt int64
	)
	if err := row.Scan(&r.Issuer, &r.Subject, &user, &created, &usedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.IdentityRecord{}, err
		}
		return auth.IdentityRecord{}, fmt.Errorf("sqlitestore: reading identity: %w", err)
	}
	r.User, r.CreatedAt, r.LastUsedAt = auth.UserID(user), fromMicros(created), fromMicros(usedAt)
	return r, nil
}
