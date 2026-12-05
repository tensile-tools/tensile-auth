package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"

	auth "tensile.tools/auth"
)

var _ auth.FactorStore = (*Store)(nil)

// PutCeremony implements [auth.FactorStore].
func (s *Store) PutCeremony(ctx context.Context, c auth.Ceremony) error {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO auth_ceremonies (id, kind, user_id, binding, data, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`, c.ID[:], c.Kind, c.User, c.Binding, append([]byte{}, c.Data...), micros(c.ExpiresAt)); err != nil {
		if isUniqueViolation(err) {
			return auth.ErrConflict
		}
		return fmt.Errorf("sqlitestore: storing ceremony: %w", err)
	}
	return nil
}

// ConsumeCeremony implements [auth.FactorStore].
func (s *Store) ConsumeCeremony(ctx context.Context, id [32]byte, now time.Time, kinds ...string) (auth.Ceremony, error) {
	var (
		c       auth.Ceremony
		expires int64
	)
	if len(kinds) == 0 {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	args := []any{id[:]}
	for _, k := range kinds {
		args = append(args, k)
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(kinds)), ", ")
	err := s.db.QueryRowContext(ctx, `DELETE FROM auth_ceremonies WHERE id = ? AND kind IN (`+marks+`)
		RETURNING kind, user_id, binding, data, expires_at`, args...).Scan(&c.Kind, &c.User, &c.Binding, &c.Data, &expires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.Ceremony{}, auth.ErrNotFound
	case err != nil:
		return auth.Ceremony{}, fmt.Errorf("sqlitestore: consuming ceremony: %w", err)
	}
	c.ID, c.ExpiresAt = id, fromMicros(expires)
	if !now.Before(c.ExpiresAt) {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	return c, nil
}

// CeremonyByID implements [auth.FactorStore].
func (s *Store) CeremonyByID(ctx context.Context, id [32]byte, now time.Time) (auth.Ceremony, error) {
	var (
		c       auth.Ceremony
		expires int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT kind, user_id, binding, data, expires_at FROM auth_ceremonies
		WHERE id = ? AND expires_at > ?`, id[:], micros(now)).Scan(&c.Kind, &c.User, &c.Binding, &c.Data, &expires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.Ceremony{}, auth.ErrNotFound
	case err != nil:
		return auth.Ceremony{}, fmt.Errorf("sqlitestore: reading ceremony: %w", err)
	}
	c.ID, c.ExpiresAt = id, fromMicros(expires)
	return c, nil
}

// UserHandle implements [auth.FactorStore].
func (s *Store) UserHandle(ctx context.Context, u auth.UserID, fresh []byte) ([]byte, error) {
	var h []byte
	if fresh == nil {
		err := s.db.QueryRowContext(ctx, "SELECT handle FROM auth_user_handles WHERE user_id = ?", u).Scan(&h)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil, auth.ErrNotFound
		case err != nil:
			return nil, fmt.Errorf("sqlitestore: reading user handle: %w", err)
		}
		return h, nil
	}
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_user_handles (user_id, handle) VALUES (?, ?)
			ON CONFLICT (user_id) DO NOTHING`, u, fresh); err != nil {
			return fmt.Errorf("sqlitestore: storing user handle: %w", err)
		}
		if err := tx.QueryRowContext(ctx, "SELECT handle FROM auth_user_handles WHERE user_id = ?", u).Scan(&h); err != nil {
			return fmt.Errorf("sqlitestore: reading user handle: %w", err)
		}
		return nil
	})
	return h, err
}

// UserByHandle implements [auth.FactorStore].
func (s *Store) UserByHandle(ctx context.Context, h []byte) (auth.UserID, error) {
	var u string
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM auth_user_handles WHERE handle = ?", h).Scan(&u)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", auth.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("sqlitestore: finding user by handle: %w", err)
	}
	return auth.UserID(u), nil
}

// InsertCredential implements [auth.FactorStore].
func (s *Store) InsertCredential(ctx context.Context, c auth.CredentialRecord, first bool, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if first {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM auth_credentials WHERE user_id = ?1) +
				(SELECT count(*) FROM auth_recovery_codes WHERE user_id = ?1) +
				(SELECT count(*) FROM auth_totp WHERE user_id = ?1)`, c.User).Scan(&n); err != nil {
				return fmt.Errorf("sqlitestore: counting factors: %w", err)
			}
			if n > 0 {
				return auth.ErrFactorExists
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_credentials (id, user_id, name, sign_count, backup_eligible,
			backup_state, prf, created_at, last_used_at, clone_warned_at, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.User, c.Name, c.SignCount, c.BackupEligible, c.BackupState, c.PRF, micros(c.CreatedAt),
			micros(c.LastUsedAt), nullMicros(c.CloneWarnedAt), c.Data)
		switch {
		case isUniqueViolation(err):
			return auth.ErrFactorExists
		case err != nil:
			return fmt.Errorf("sqlitestore: inserting credential: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

//nolint:gosec // G101: a column list, not a credential
const credentialColumns = `id, user_id, name, sign_count, backup_eligible, backup_state, prf,
	created_at, last_used_at, clone_warned_at, data`

// CredentialByID implements [auth.FactorStore].
func (s *Store) CredentialByID(ctx context.Context, id []byte) (auth.CredentialRecord, error) {
	return scanCredential(s.db.QueryRowContext(ctx,
		"SELECT "+credentialColumns+" FROM auth_credentials WHERE id = ?", id))
}

// ListCredentials implements [auth.FactorStore].
func (s *Store) ListCredentials(ctx context.Context, u auth.UserID) ([]auth.CredentialRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+credentialColumns+" FROM auth_credentials WHERE user_id = ? ORDER BY created_at, id", u)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing credentials: %w", err)
	}
	defer rows.Close()
	var out []auth.CredentialRecord
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing credentials: %w", err)
	}
	return out, nil
}

// UpdateCredentialUse implements [auth.FactorStore].
func (s *Store) UpdateCredentialUse(ctx context.Context, id []byte, prevCount uint32, c auth.CredentialRecord,
	ev *auth.Event,
) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_credentials SET sign_count = ?, backup_state = ?,
			last_used_at = ?, clone_warned_at = coalesce(?, clone_warned_at), data = ?
			WHERE id = ? AND sign_count = ?`, c.SignCount, c.BackupState, micros(c.LastUsedAt),
			nullMicros(c.CloneWarnedAt), c.Data, id, prevCount)
		if err != nil {
			return fmt.Errorf("sqlitestore: updating credential: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return fmt.Errorf("sqlitestore: updating credential: %w", err)
			}
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_credentials WHERE id = ?", id); err != nil {
				return err
			}
			return auth.ErrConflict
		}
		if ev == nil {
			return nil
		}
		return insertEvent(ctx, tx, ev)
	})
}

// DeleteCredential implements [auth.FactorStore].
func (s *Store) DeleteCredential(ctx context.Context, u auth.UserID, id []byte, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM auth_credentials WHERE id = ? AND user_id = ?", id, u)
		if err != nil {
			return fmt.Errorf("sqlitestore: deleting credential: %w", err)
		}
		if err := requireRow(res); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// RenameCredential implements [auth.FactorStore].
func (s *Store) RenameCredential(ctx context.Context, u auth.UserID, id []byte, name string, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE auth_credentials SET name = ? WHERE id = ? AND user_id = ?", name, id, u)
		if err != nil {
			return fmt.Errorf("sqlitestore: renaming credential: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteUserFactors implements [auth.FactorStore].
func (s *Store) DeleteUserFactors(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			"DELETE FROM auth_credentials WHERE user_id = ?",
			"DELETE FROM auth_user_handles WHERE user_id = ?",
			"DELETE FROM auth_recovery_codes WHERE user_id = ?",
			"DELETE FROM auth_totp WHERE user_id = ?",
			"DELETE FROM auth_identities WHERE user_id = ?",
			"DELETE FROM auth_emails WHERE user_id = ?",
			"DELETE FROM auth_passwords WHERE user_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, q, u); err != nil {
				return fmt.Errorf("sqlitestore: deleting factors: %w", err)
			}
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteExpiredCeremonies implements [auth.FactorStore].
func (s *Store) DeleteExpiredCeremonies(ctx context.Context, before time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM auth_ceremonies WHERE expires_at < ?", micros(before))
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: deleting expired ceremonies: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: deleting expired ceremonies: %w", err)
	}
	return int(n), nil
}

func scanCredential(row scanner) (auth.CredentialRecord, error) {
	var (
		c                        auth.CredentialRecord
		user                     string
		created, used            int64
		warned                   sql.NullInt64
		backupE, backupS, hasPRF bool
	)
	err := row.Scan(&c.ID, &user, &c.Name, &c.SignCount, &backupE, &backupS, &hasPRF, &created, &used, &warned, &c.Data)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.CredentialRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.CredentialRecord{}, fmt.Errorf("sqlitestore: reading credential: %w", err)
	}
	c.User, c.BackupEligible, c.BackupState, c.PRF = auth.UserID(user), backupE, backupS, hasPRF
	c.CreatedAt, c.LastUsedAt, c.CloneWarnedAt = fromMicros(created), fromMicros(used), fromNullMicros(warned)
	return c, nil
}

// isUniqueViolation reports whether err is a SQLite primary key or unique
// constraint failure.
func isUniqueViolation(err error) bool {
	return errors.Is(err, sqlite3.CONSTRAINT_PRIMARYKEY) || errors.Is(err, sqlite3.CONSTRAINT_UNIQUE)
}

// ReplaceRecoveryCodes implements [auth.FactorStore].
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, u auth.UserID, hashes [][32]byte, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM auth_recovery_codes WHERE user_id = ?", u); err != nil {
			return fmt.Errorf("sqlitestore: deleting recovery codes: %w", err)
		}
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx,
				"INSERT INTO auth_recovery_codes (hash, user_id) VALUES (?, ?)", h[:], u); err != nil {
				return fmt.Errorf("sqlitestore: storing recovery code: %w", err)
			}
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// ConsumeRecoveryCode implements [auth.FactorStore].
func (s *Store) ConsumeRecoveryCode(ctx context.Context, h [32]byte, ev auth.Event) (auth.UserID, int, error) {
	var left int
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var user string
		err := tx.QueryRowContext(ctx, "DELETE FROM auth_recovery_codes WHERE hash = ? RETURNING user_id", h[:]).Scan(&user)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlitestore: consuming recovery code: %w", err)
		}
		ev.User = auth.UserID(user)
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM auth_recovery_codes WHERE user_id = ?", user).Scan(&left); err != nil {
			return fmt.Errorf("sqlitestore: counting recovery codes: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
	if err != nil {
		return "", 0, err
	}
	return ev.User, left, nil
}

// RecoveryCodeOwner implements [auth.FactorStore].
func (s *Store) RecoveryCodeOwner(ctx context.Context, h [32]byte) (auth.UserID, error) {
	var user string
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM auth_recovery_codes WHERE hash = ?", h[:]).Scan(&user)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", auth.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("sqlitestore: finding recovery code: %w", err)
	}
	return auth.UserID(user), nil
}

// CountRecoveryCodes implements [auth.FactorStore].
func (s *Store) CountRecoveryCodes(ctx context.Context, u auth.UserID) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM auth_recovery_codes WHERE user_id = ?", u).Scan(&n); err != nil {
		return 0, fmt.Errorf("sqlitestore: counting recovery codes: %w", err)
	}
	return n, nil
}

// PutTOTP implements [auth.FactorStore].
func (s *Store) PutTOTP(ctx context.Context, r auth.TOTPRecord) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO auth_totp
		(user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET sealed = excluded.sealed, last_step = excluded.last_step,
			failures = excluded.failures, created_at = excluded.created_at,
			confirmed_at = excluded.confirmed_at, disabled_at = excluded.disabled_at
		WHERE auth_totp.confirmed_at IS NULL OR auth_totp.disabled_at IS NOT NULL`,
		r.User, r.Sealed, r.LastStep, r.Failures, micros(r.CreatedAt), nullMicros(r.ConfirmedAt), nullMicros(r.DisabledAt))
	if err != nil {
		return fmt.Errorf("sqlitestore: storing TOTP factor: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err != nil {
			return fmt.Errorf("sqlitestore: storing TOTP factor: %w", err)
		}
		return auth.ErrFactorExists
	}
	return nil
}

// TOTP implements [auth.FactorStore].
func (s *Store) TOTP(ctx context.Context, u auth.UserID) (auth.TOTPRecord, error) {
	var (
		r                   auth.TOTPRecord
		created             int64
		confirmed, disabled sql.NullInt64
	)
	err := s.db.QueryRowContext(ctx, `SELECT sealed, last_step, failures, created_at, confirmed_at, disabled_at
		FROM auth_totp WHERE user_id = ?`, u).Scan(&r.Sealed, &r.LastStep, &r.Failures, &created, &confirmed, &disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.TOTPRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.TOTPRecord{}, fmt.Errorf("sqlitestore: reading TOTP factor: %w", err)
	}
	r.User, r.CreatedAt = u, fromMicros(created)
	r.ConfirmedAt, r.DisabledAt = fromNullMicros(confirmed), fromNullMicros(disabled)
	return r, nil
}

// AdvanceTOTP implements [auth.FactorStore].
func (s *Store) AdvanceTOTP(ctx context.Context, u auth.UserID, step int64, at time.Time, sealed []byte, ev *auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_totp SET last_step = ?, failures = 0,
			confirmed_at = coalesce(confirmed_at, ?), sealed = coalesce(?, sealed)
			WHERE user_id = ? AND last_step < ? AND disabled_at IS NULL`, step, micros(at), sealed, u, step)
		if err != nil {
			return fmt.Errorf("sqlitestore: advancing TOTP factor: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return fmt.Errorf("sqlitestore: advancing TOTP factor: %w", err)
			}
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_totp WHERE user_id = ?", u); err != nil {
				return err
			}
			return auth.ErrConflict
		}
		if ev == nil {
			return nil
		}
		return insertEvent(ctx, tx, ev)
	})
}

// FailTOTP implements [auth.FactorStore].
func (s *Store) FailTOTP(ctx context.Context, u auth.UserID, limit int, at time.Time, lockEv auth.Event) (failures int, locked bool, err error) {
	var disabled sql.NullInt64
	err = inTx(ctx, s.db, func(tx *sql.Tx) error {
		scanErr := tx.QueryRowContext(ctx, `UPDATE auth_totp SET failures = failures + 1,
			disabled_at = CASE WHEN disabled_at IS NULL AND failures + 1 >= ? THEN ? ELSE disabled_at END
			WHERE user_id = ? RETURNING failures, disabled_at`, limit, micros(at), u).Scan(&failures, &disabled)
		switch {
		case errors.Is(scanErr, sql.ErrNoRows):
			return auth.ErrNotFound
		case scanErr != nil:
			return fmt.Errorf("sqlitestore: counting TOTP failure: %w", scanErr)
		}
		if failures == limit {
			return insertEvent(ctx, tx, &lockEv)
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return failures, disabled.Valid, nil
}

// DeleteTOTP implements [auth.FactorStore].
func (s *Store) DeleteTOTP(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM auth_totp WHERE user_id = ?", u)
		if err != nil {
			return fmt.Errorf("sqlitestore: deleting TOTP factor: %w", err)
		}
		if err := requireRow(res); err != nil {
			return err
		}
		return insertEvent(ctx, tx, &ev)
	})
}
