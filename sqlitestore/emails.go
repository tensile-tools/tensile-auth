package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.EmailStore = (*Store)(nil)

const emailColumns = "email, address, user_id, created_at, verified_at"

func scanEmail(row scanner) (auth.EmailRecord, error) {
	var (
		r        auth.EmailRecord
		user     string
		created  int64
		verified sql.NullInt64
	)
	if err := row.Scan(&r.Key, &r.Address, &user, &created, &verified); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.EmailRecord{}, auth.ErrNotFound
		}
		return auth.EmailRecord{}, fmt.Errorf("sqlitestore: reading address: %w", err)
	}
	r.User, r.CreatedAt, r.VerifiedAt = auth.UserID(user), fromMicros(created), fromNullMicros(verified)
	return r, nil
}

// emailOf returns u's address in tx, or auth.ErrNotFound.
func emailOf(ctx context.Context, tx *sql.Tx, u auth.UserID) (auth.EmailRecord, error) {
	return scanEmail(tx.QueryRowContext(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE user_id = ?", u))
}

// ClaimEmail implements [auth.EmailStore].
func (s *Store) ClaimEmail(ctx context.Context, c auth.EmailClaim) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if c.First {
			if err := firstMethod(ctx, tx, c.Record.User); err != nil {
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

// firstMethod returns auth.ErrFactorExists when u has any sign-in method.
func firstMethod(ctx context.Context, tx *sql.Tx, u auth.UserID) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM auth_emails WHERE user_id = ?1) +
		(SELECT count(*) FROM auth_passwords WHERE user_id = ?1) +
		(SELECT count(*) FROM auth_identities WHERE user_id = ?1) +
		(SELECT count(*) FROM auth_credentials WHERE user_id = ?1) +
		(SELECT count(*) FROM auth_recovery_codes WHERE user_id = ?1) +
		(SELECT count(*) FROM auth_totp WHERE user_id = ?1)`, u).Scan(&n); err != nil {
		return fmt.Errorf("sqlitestore: counting sign-in methods: %w", err)
	}
	if n > 0 {
		return auth.ErrFactorExists
	}
	return nil
}

// claimPlan is what a claim that passed its checks changes.
type claimPlan struct {
	evict   auth.UserID // the unverified holder to evict, or empty
	replace string      // the user's other address to delete, or empty
	update  bool        // the user holds the key already
}

// planClaim runs the holder and own-address checks of a claim.
func planClaim(ctx context.Context, tx *sql.Tx, c *auth.EmailClaim) (claimPlan, error) {
	r := &c.Record
	var plan claimPlan
	held, err := scanEmail(tx.QueryRowContext(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE email = ?", r.Key))
	switch {
	case errors.Is(err, auth.ErrNotFound):
	case err != nil:
		return plan, err
	case held.User == r.User:
		plan.update = true
	case held.Verified() || r.VerifiedAt.IsZero():
		return plan, auth.ErrFactorExists
	default:
		plan.evict = held.User
	}
	own, err := emailOf(ctx, tx, r.User)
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
func writeClaim(ctx context.Context, tx *sql.Tx, c *auth.EmailClaim, plan claimPlan) error {
	r := &c.Record
	if plan.evict != "" {
		if err := deleteEmailOf(ctx, tx, plan.evict); err != nil {
			return err
		}
		rel := c.Released
		rel.User = plan.evict
		if err := insertEvent(ctx, tx, &rel); err != nil {
			return err
		}
	}
	if plan.replace != "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM auth_emails WHERE email = ?", plan.replace); err != nil {
			return fmt.Errorf("sqlitestore: replacing address: %w", err)
		}
	}
	var err error
	if plan.update {
		_, err = tx.ExecContext(ctx, `UPDATE auth_emails SET address = ?, verified_at = coalesce(verified_at, ?)
			WHERE email = ?`, r.Address, nullMicros(r.VerifiedAt), r.Key)
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO auth_emails ("+emailColumns+") VALUES (?, ?, ?, ?, ?)",
			r.Key, r.Address, r.User, micros(r.CreatedAt), nullMicros(r.VerifiedAt))
	}
	switch {
	case isUniqueViolation(err):
		return auth.ErrFactorExists
	case err != nil:
		return fmt.Errorf("sqlitestore: storing address: %w", err)
	}
	if c.Hash != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_passwords (user_id, hash, version, changed_at)
			VALUES (?, ?, 1, ?) ON CONFLICT (user_id) DO UPDATE
			SET hash = excluded.hash, version = auth_passwords.version + 1, changed_at = excluded.changed_at`,
			r.User, c.Hash, micros(c.At)); err != nil {
			return fmt.Errorf("sqlitestore: storing password: %w", err)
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
func deleteEmailOf(ctx context.Context, tx *sql.Tx, u auth.UserID) error {
	for _, q := range []string{"DELETE FROM auth_emails WHERE user_id = ?", "DELETE FROM auth_passwords WHERE user_id = ?"} {
		if _, err := tx.ExecContext(ctx, q, u); err != nil {
			return fmt.Errorf("sqlitestore: deleting address: %w", err)
		}
	}
	return nil
}

// EmailByUser implements [auth.EmailStore].
func (s *Store) EmailByUser(ctx context.Context, u auth.UserID) (auth.EmailRecord, error) {
	return scanEmail(s.db.QueryRowContext(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE user_id = ?", u))
}

// PasswordByEmail implements [auth.EmailStore].
func (s *Store) PasswordByEmail(ctx context.Context, key string) (auth.EmailRecord, auth.PasswordRecord, error) {
	var (
		r                auth.EmailRecord
		pw               auth.PasswordRecord
		user             string
		created          int64
		verified         sql.NullInt64
		hash             sql.NullString
		version, changed sql.NullInt64
	)
	err := s.db.QueryRowContext(ctx, `SELECT e.email, e.address, e.user_id, e.created_at, e.verified_at,
		p.hash, p.version, p.changed_at
		FROM auth_emails e LEFT JOIN auth_passwords p ON p.user_id = e.user_id WHERE e.email = ?`, key).
		Scan(&r.Key, &r.Address, &user, &created, &verified, &hash, &version, &changed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.EmailRecord{}, auth.PasswordRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.EmailRecord{}, auth.PasswordRecord{}, fmt.Errorf("sqlitestore: reading address: %w", err)
	}
	r.User, r.CreatedAt, r.VerifiedAt = auth.UserID(user), fromMicros(created), fromNullMicros(verified)
	if hash.Valid {
		pw = auth.PasswordRecord{User: r.User, Hash: hash.String, Version: version.Int64, ChangedAt: fromNullMicros(changed)}
	}
	return r, pw, nil
}

// Password implements [auth.EmailStore].
func (s *Store) Password(ctx context.Context, u auth.UserID) (auth.PasswordRecord, error) {
	pw := auth.PasswordRecord{User: u}
	var changed int64
	err := s.db.QueryRowContext(ctx, "SELECT hash, version, changed_at FROM auth_passwords WHERE user_id = ?", u).
		Scan(&pw.Hash, &pw.Version, &changed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.PasswordRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.PasswordRecord{}, fmt.Errorf("sqlitestore: reading password: %w", err)
	}
	pw.ChangedAt = fromMicros(changed)
	return pw, nil
}

// VerifyEmail implements [auth.EmailStore].
func (s *Store) VerifyEmail(ctx context.Context, u auth.UserID, key string, at time.Time, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		r, err := scanEmail(tx.QueryRowContext(ctx, "SELECT "+emailColumns+" FROM auth_emails WHERE email = ? AND user_id = ?", key, u))
		switch {
		case err != nil:
			return err
		case r.Verified():
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE auth_emails SET verified_at = ? WHERE email = ?", micros(at), key); err != nil {
			return fmt.Errorf("sqlitestore: verifying address: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// SetPassword implements [auth.EmailStore].
func (s *Store) SetPassword(ctx context.Context, set auth.PasswordSet, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		r, err := emailOf(ctx, tx, set.User)
		if err != nil {
			return err
		}
		if set.Key != "" && (r.Key != set.Key || !r.Verified()) {
			return auth.ErrNotFound
		}
		var res sql.Result
		if set.Want == 0 {
			res, err = tx.ExecContext(ctx, `INSERT INTO auth_passwords (user_id, hash, version, changed_at)
				VALUES (?, ?, 1, ?) ON CONFLICT (user_id) DO NOTHING`, set.User, set.Hash, micros(set.At))
		} else {
			res, err = tx.ExecContext(ctx, `UPDATE auth_passwords SET hash = ?, version = version + 1, changed_at = ?
				WHERE user_id = ? AND version = ?`, set.Hash, micros(set.At), set.User, set.Want)
		}
		if err != nil {
			return fmt.Errorf("sqlitestore: setting password: %w", err)
		}
		switch err := oneRow(res, "setting password"); {
		case errors.Is(err, auth.ErrNotFound):
			return auth.ErrConflict
		case err != nil:
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// RehashPassword implements [auth.EmailStore].
func (s *Store) RehashPassword(ctx context.Context, u auth.UserID, old, hash string) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		var stored string
		err := tx.QueryRowContext(ctx, "SELECT hash FROM auth_passwords WHERE user_id = ?", u).Scan(&stored)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlitestore: reading password: %w", err)
		case stored != old:
			return auth.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, "UPDATE auth_passwords SET hash = ? WHERE user_id = ?", hash, u); err != nil {
			return fmt.Errorf("sqlitestore: rehashing password: %w", err)
		}
		return nil
	})
}

// DeletePassword implements [auth.EmailStore].
func (s *Store) DeletePassword(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM auth_passwords WHERE user_id = ?", u)
		if err != nil {
			return fmt.Errorf("sqlitestore: deleting password: %w", err)
		}
		if err := oneRow(res, "deleting password"); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteEmail implements [auth.EmailStore].
func (s *Store) DeleteEmail(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := emailOf(ctx, tx, u); err != nil {
			return err
		}
		if err := deleteEmailOf(ctx, tx, u); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}
