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

var _ auth.EmailStore = (*Store)(nil)

const emailColumns = "email, address, user_id, created_at, verified_at"

func scanEmail(row pgx.Row) (auth.EmailRecord, error) {
	var (
		r        auth.EmailRecord
		user     string
		verified *time.Time
	)
	if err := row.Scan(&r.Key, &r.Address, &user, &r.CreatedAt, &verified); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.EmailRecord{}, auth.ErrNotFound
		}
		return auth.EmailRecord{}, fmt.Errorf("pgstore: reading address: %w", err)
	}
	r.User, r.CreatedAt = auth.UserID(user), r.CreatedAt.UTC()
	if verified != nil {
		r.VerifiedAt = verified.UTC()
	}
	return r, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// ClaimEmail implements [auth.EmailStore]. A first claim takes the same
// per-user lock as a first passkey and a first identity, so the checks
// serialize. The rows it reads are locked FOR UPDATE, so a concurrent
// claim or eviction waits, and a concurrent insert of the same key or
// user fails on the unique constraint.
func (s *Store) ClaimEmail(ctx context.Context, c auth.EmailClaim) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if c.First {
			if err := firstMethod(ctx, tx, string(c.Record.User)); err != nil {
				return err
			}
		}
		plan, err := planClaim(ctx, tx, &c)
		if err != nil {
			return err
		}
		return writeClaim(ctx, tx, &c, plan)
	})
}

// firstMethod takes the per-user lock and returns auth.ErrFactorExists
// when u has any sign-in method.
func firstMethod(ctx context.Context, tx pgx.Tx, u string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
		"tensile_auth_credentials:"+u); err != nil {
		return fmt.Errorf("pgstore: locking user: %w", err)
	}
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM auth_emails WHERE user_id = $1) OR
		EXISTS (SELECT 1 FROM auth_passwords WHERE user_id = $1) OR
		EXISTS (SELECT 1 FROM auth_identities WHERE user_id = $1) OR
		EXISTS (SELECT 1 FROM auth_credentials WHERE user_id = $1) OR
		EXISTS (SELECT 1 FROM auth_recovery_codes WHERE user_id = $1) OR
		EXISTS (SELECT 1 FROM auth_totp WHERE user_id = $1)`, u).Scan(&taken); err != nil {
		return fmt.Errorf("pgstore: checking sign-in methods: %w", err)
	}
	if taken {
		return auth.ErrFactorExists
	}
	return nil
}

// claimPlan is what a claim that passed its checks changes.
type claimPlan struct {
	evict   string // the unverified holder to evict, or empty
	replace string // the user's other address to delete, or empty
	update  bool   // the user holds the key already
}

// planClaim runs the holder and own-address checks of a claim, locking
// the rows it reads.
func planClaim(ctx context.Context, tx pgx.Tx, c *auth.EmailClaim) (claimPlan, error) {
	r := &c.Record
	var plan claimPlan
	held, err := scanEmail(tx.QueryRow(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE email = $1 FOR UPDATE", r.Key))
	switch {
	case errors.Is(err, auth.ErrNotFound):
	case err != nil:
		return plan, err
	case held.User == r.User:
		plan.update = true
	case held.Verified() || r.VerifiedAt.IsZero():
		return plan, auth.ErrFactorExists
	default:
		plan.evict = string(held.User)
	}
	own, err := scanEmail(tx.QueryRow(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE user_id = $1 FOR UPDATE", string(r.User)))
	switch {
	case errors.Is(err, auth.ErrNotFound), err == nil && own.Key == r.Key:
	case err != nil:
		return plan, err
	case !c.Replace:
		return plan, auth.ErrFactorExists
	default:
		plan.replace = own.Key
	}
	return plan, nil
}

// writeClaim applies a claim's plan, then its password and events.
func writeClaim(ctx context.Context, tx pgx.Tx, c *auth.EmailClaim, plan claimPlan) error {
	r := &c.Record
	if plan.evict != "" {
		if err := deleteEmailOf(ctx, tx, plan.evict); err != nil {
			return err
		}
		rel := c.Released
		rel.User = auth.UserID(plan.evict)
		if err := insertEvent(ctx, tx, &rel); err != nil {
			return err
		}
	}
	if plan.replace != "" {
		if _, err := tx.Exec(ctx, "DELETE FROM auth_emails WHERE email = $1", plan.replace); err != nil {
			return fmt.Errorf("pgstore: replacing address: %w", err)
		}
	}
	var err error
	if plan.update {
		_, err = tx.Exec(ctx, `UPDATE auth_emails SET address = $1, verified_at = coalesce(verified_at, $2)
			WHERE email = $3`, r.Address, nullTime(r.VerifiedAt), r.Key)
	} else {
		_, err = tx.Exec(ctx, "INSERT INTO auth_emails ("+emailColumns+") VALUES ($1, $2, $3, $4, $5)",
			r.Key, r.Address, string(r.User), r.CreatedAt, nullTime(r.VerifiedAt))
	}
	switch {
	case isUniqueViolation(err):
		return auth.ErrFactorExists
	case err != nil:
		return fmt.Errorf("pgstore: storing address: %w", err)
	}
	if c.Hash != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO auth_passwords (user_id, hash, version, changed_at)
			VALUES ($1, $2, 1, $3) ON CONFLICT (user_id) DO UPDATE
			SET hash = excluded.hash, version = auth_passwords.version + 1, changed_at = excluded.changed_at`,
			string(r.User), c.Hash, c.At); err != nil {
			return fmt.Errorf("pgstore: storing password: %w", err)
		}
	}
	for i := range c.Events {
		if err := insertEvent(ctx, tx, &c.Events[i]); err != nil {
			return err
		}
	}
	return nil
}

// deleteEmailOf deletes u's address and password in tx.
func deleteEmailOf(ctx context.Context, tx pgx.Tx, u string) error {
	for _, q := range []string{"DELETE FROM auth_emails WHERE user_id = $1", "DELETE FROM auth_passwords WHERE user_id = $1"} {
		if _, err := tx.Exec(ctx, q, u); err != nil {
			return fmt.Errorf("pgstore: deleting address: %w", err)
		}
	}
	return nil
}

// EmailByUser implements [auth.EmailStore].
func (s *Store) EmailByUser(ctx context.Context, u auth.UserID) (auth.EmailRecord, error) {
	return scanEmail(s.db.QueryRow(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE user_id = $1", string(u)))
}

// PasswordByEmail implements [auth.EmailStore].
func (s *Store) PasswordByEmail(ctx context.Context, key string) (auth.EmailRecord, auth.PasswordRecord, error) {
	var (
		r                 auth.EmailRecord
		pw                auth.PasswordRecord
		user              string
		verified, changed *time.Time
		hash              *string
		version           *int64
	)
	err := s.db.QueryRow(ctx, `SELECT e.email, e.address, e.user_id, e.created_at, e.verified_at,
		p.hash, p.version, p.changed_at
		FROM auth_emails e LEFT JOIN auth_passwords p ON p.user_id = e.user_id WHERE e.email = $1`, key).
		Scan(&r.Key, &r.Address, &user, &r.CreatedAt, &verified, &hash, &version, &changed)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.EmailRecord{}, auth.PasswordRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.EmailRecord{}, auth.PasswordRecord{}, fmt.Errorf("pgstore: reading address: %w", err)
	}
	r.User, r.CreatedAt = auth.UserID(user), r.CreatedAt.UTC()
	if verified != nil {
		r.VerifiedAt = verified.UTC()
	}
	if hash != nil && version != nil && changed != nil {
		pw = auth.PasswordRecord{User: r.User, Hash: *hash, Version: *version, ChangedAt: changed.UTC()}
	}
	return r, pw, nil
}

// Password implements [auth.EmailStore].
func (s *Store) Password(ctx context.Context, u auth.UserID) (auth.PasswordRecord, error) {
	pw := auth.PasswordRecord{User: u}
	err := s.db.QueryRow(ctx, "SELECT hash, version, changed_at FROM auth_passwords WHERE user_id = $1", string(u)).
		Scan(&pw.Hash, &pw.Version, &pw.ChangedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.PasswordRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.PasswordRecord{}, fmt.Errorf("pgstore: reading password: %w", err)
	}
	pw.ChangedAt = pw.ChangedAt.UTC()
	return pw, nil
}

// VerifyEmail implements [auth.EmailStore].
func (s *Store) VerifyEmail(ctx context.Context, u auth.UserID, key string, at time.Time, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		r, err := scanEmail(tx.QueryRow(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE email = $1 AND user_id = $2 FOR UPDATE",
			key, string(u)))
		switch {
		case err != nil:
			return err
		case r.Verified():
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE auth_emails SET verified_at = $1 WHERE email = $2", at, key); err != nil {
			return fmt.Errorf("pgstore: verifying address: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// SetPassword implements [auth.EmailStore]. It locks the user's address
// row FOR SHARE, so the address can't be deleted while the password is
// set.
func (s *Store) SetPassword(ctx context.Context, set auth.PasswordSet, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		r, err := scanEmail(tx.QueryRow(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE user_id = $1 FOR SHARE", string(set.User)))
		if err != nil {
			return err
		}
		if set.Key != "" && (r.Key != set.Key || !r.Verified()) {
			return auth.ErrNotFound
		}
		var tag pgconn.CommandTag
		if set.Want == 0 {
			tag, err = tx.Exec(ctx, `INSERT INTO auth_passwords (user_id, hash, version, changed_at)
				VALUES ($1, $2, 1, $3) ON CONFLICT (user_id) DO NOTHING`, string(set.User), set.Hash, set.At)
		} else {
			tag, err = tx.Exec(ctx, `UPDATE auth_passwords SET hash = $1, version = version + 1, changed_at = $2
				WHERE user_id = $3 AND version = $4`, set.Hash, set.At, string(set.User), set.Want)
		}
		switch {
		case err != nil:
			return fmt.Errorf("pgstore: setting password: %w", err)
		case tag.RowsAffected() == 0:
			return auth.ErrConflict
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// RehashPassword implements [auth.EmailStore].
func (s *Store) RehashPassword(ctx context.Context, u auth.UserID, old, hash string) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE auth_passwords SET hash = $1 WHERE user_id = $2 AND hash = $3", hash, string(u), old)
		if err != nil {
			return fmt.Errorf("pgstore: rehashing password: %w", err)
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_passwords WHERE user_id = $1", string(u)); err != nil {
			return err
		}
		return auth.ErrConflict
	})
}

// DeletePassword implements [auth.EmailStore].
func (s *Store) DeletePassword(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_passwords WHERE user_id = $1", string(u))
		switch {
		case err != nil:
			return fmt.Errorf("pgstore: deleting password: %w", err)
		case tag.RowsAffected() == 0:
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteEmail implements [auth.EmailStore].
func (s *Store) DeleteEmail(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_emails WHERE user_id = $1", string(u))
		switch {
		case err != nil:
			return fmt.Errorf("pgstore: deleting address: %w", err)
		case tag.RowsAffected() == 0:
			return auth.ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM auth_passwords WHERE user_id = $1", string(u)); err != nil {
			return fmt.Errorf("pgstore: deleting password: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}
