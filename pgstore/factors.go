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

var _ auth.FactorStore = (*Store)(nil)

// PutCeremony implements [auth.FactorStore].
func (s *Store) PutCeremony(ctx context.Context, c auth.Ceremony) error {
	if _, err := s.db.Exec(ctx, `INSERT INTO auth_ceremonies (id, kind, user_id, binding, data, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, c.ID[:], c.Kind, string(c.User), c.Binding, append([]byte{}, c.Data...), c.ExpiresAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
			return auth.ErrConflict
		}
		return fmt.Errorf("pgstore: storing ceremony: %w", err)
	}
	return nil
}

// ConsumeCeremony implements [auth.FactorStore].
func (s *Store) ConsumeCeremony(ctx context.Context, id [32]byte, now time.Time, kinds ...string) (auth.Ceremony, error) {
	var (
		c    auth.Ceremony
		user string
	)
	err := s.db.QueryRow(ctx, `DELETE FROM auth_ceremonies WHERE id = $1 AND kind = ANY($2)
		RETURNING kind, user_id, binding, data, expires_at`, id[:], kinds).Scan(&c.Kind, &user, &c.Binding, &c.Data, &c.ExpiresAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.Ceremony{}, auth.ErrNotFound
	case err != nil:
		return auth.Ceremony{}, fmt.Errorf("pgstore: consuming ceremony: %w", err)
	}
	c.ID, c.User = id, auth.UserID(user)
	if !now.Before(c.ExpiresAt) {
		return auth.Ceremony{}, auth.ErrNotFound
	}
	return c, nil
}

// CeremonyByID implements [auth.FactorStore].
func (s *Store) CeremonyByID(ctx context.Context, id [32]byte, now time.Time) (auth.Ceremony, error) {
	var (
		c    auth.Ceremony
		user string
	)
	err := s.db.QueryRow(ctx, `SELECT kind, user_id, binding, data, expires_at FROM auth_ceremonies
		WHERE id = $1 AND expires_at > $2`, id[:], now).Scan(&c.Kind, &user, &c.Binding, &c.Data, &c.ExpiresAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.Ceremony{}, auth.ErrNotFound
	case err != nil:
		return auth.Ceremony{}, fmt.Errorf("pgstore: reading ceremony: %w", err)
	}
	c.ID, c.User = id, auth.UserID(user)
	return c, nil
}

// UserHandle implements [auth.FactorStore].
func (s *Store) UserHandle(ctx context.Context, u auth.UserID, fresh []byte) ([]byte, error) {
	var h []byte
	if fresh == nil {
		err := s.db.QueryRow(ctx, "SELECT handle FROM auth_user_handles WHERE user_id = $1", string(u)).Scan(&h)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, auth.ErrNotFound
		case err != nil:
			return nil, fmt.Errorf("pgstore: reading user handle: %w", err)
		}
		return h, nil
	}
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO auth_user_handles (user_id, handle) VALUES ($1, $2)
			ON CONFLICT (user_id) DO NOTHING`, string(u), fresh); err != nil {
			return fmt.Errorf("pgstore: storing user handle: %w", err)
		}
		if err := tx.QueryRow(ctx, "SELECT handle FROM auth_user_handles WHERE user_id = $1", string(u)).Scan(&h); err != nil {
			return fmt.Errorf("pgstore: reading user handle: %w", err)
		}
		return nil
	})
	return h, err
}

// UserByHandle implements [auth.FactorStore].
func (s *Store) UserByHandle(ctx context.Context, h []byte) (auth.UserID, error) {
	var u string
	err := s.db.QueryRow(ctx, "SELECT user_id FROM auth_user_handles WHERE handle = $1", h).Scan(&u)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", auth.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("pgstore: finding user by handle: %w", err)
	}
	return auth.UserID(u), nil
}

// InsertCredential implements [auth.FactorStore]. When first is true it
// takes a transaction-scoped advisory lock on the user, so two concurrent
// first registrations can't both see zero credentials.
func (s *Store) InsertCredential(ctx context.Context, c auth.CredentialRecord, first bool, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if first {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
				"tensile_auth_credentials:"+string(c.User)); err != nil {
				return fmt.Errorf("pgstore: locking user: %w", err)
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM auth_credentials WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_recovery_codes WHERE user_id = $1) OR
				EXISTS (SELECT 1 FROM auth_totp WHERE user_id = $1)`, string(c.User)).Scan(&taken); err != nil {
				return fmt.Errorf("pgstore: checking factors: %w", err)
			}
			if taken {
				return auth.ErrFactorExists
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO auth_credentials (id, user_id, name, sign_count, backup_eligible,
			backup_state, prf, created_at, last_used_at, clone_warned_at, data)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			c.ID, string(c.User), c.Name, int64(c.SignCount), c.BackupEligible, c.BackupState, c.PRF, c.CreatedAt,
			c.LastUsedAt, nullTime(c.CloneWarnedAt), c.Data)
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr) && pgErr.Code == "23505": // unique_violation
			return auth.ErrFactorExists
		case err != nil:
			return fmt.Errorf("pgstore: inserting credential: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

//nolint:gosec // G101: a column list, not a credential
const credentialColumns = `id, user_id, name, sign_count, backup_eligible, backup_state, prf,
	created_at, last_used_at, clone_warned_at, data`

// CredentialByID implements [auth.FactorStore].
func (s *Store) CredentialByID(ctx context.Context, id []byte) (auth.CredentialRecord, error) {
	return scanCredential(s.db.QueryRow(ctx, "SELECT "+credentialColumns+" FROM auth_credentials WHERE id = $1", id))
}

// ListCredentials implements [auth.FactorStore].
func (s *Store) ListCredentials(ctx context.Context, u auth.UserID) ([]auth.CredentialRecord, error) {
	rows, err := s.db.Query(ctx,
		"SELECT "+credentialColumns+" FROM auth_credentials WHERE user_id = $1 ORDER BY created_at, id", string(u))
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing credentials: %w", err)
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
		return nil, fmt.Errorf("pgstore: listing credentials: %w", err)
	}
	return out, nil
}

// UpdateCredentialUse implements [auth.FactorStore].
func (s *Store) UpdateCredentialUse(ctx context.Context, id []byte, prevCount uint32, c auth.CredentialRecord,
	ev *auth.Event,
) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE auth_credentials SET sign_count = $1, backup_state = $2,
			last_used_at = $3, clone_warned_at = coalesce($4, clone_warned_at), data = $5
			WHERE id = $6 AND sign_count = $7`, int64(c.SignCount), c.BackupState, c.LastUsedAt,
			nullTime(c.CloneWarnedAt), c.Data, id, int64(prevCount))
		if err != nil {
			return fmt.Errorf("pgstore: updating credential: %w", err)
		}
		if tag.RowsAffected() == 0 {
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_credentials WHERE id = $1", id); err != nil {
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
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_credentials WHERE id = $1 AND user_id = $2", id, string(u))
		if err != nil {
			return fmt.Errorf("pgstore: deleting credential: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// RenameCredential implements [auth.FactorStore].
func (s *Store) RenameCredential(ctx context.Context, u auth.UserID, id []byte, name string, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE auth_credentials SET name = $1 WHERE id = $2 AND user_id = $3", name, id, string(u))
		if err != nil {
			return fmt.Errorf("pgstore: renaming credential: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteUserFactors implements [auth.FactorStore].
func (s *Store) DeleteUserFactors(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		for _, q := range []string{
			"DELETE FROM auth_credentials WHERE user_id = $1",
			"DELETE FROM auth_user_handles WHERE user_id = $1",
			"DELETE FROM auth_recovery_codes WHERE user_id = $1",
			"DELETE FROM auth_totp WHERE user_id = $1",
			"DELETE FROM auth_identities WHERE user_id = $1",
			"DELETE FROM auth_emails WHERE user_id = $1",
			"DELETE FROM auth_passwords WHERE user_id = $1",
		} {
			if _, err := tx.Exec(ctx, q, string(u)); err != nil {
				return fmt.Errorf("pgstore: deleting factors: %w", err)
			}
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// DeleteExpiredCeremonies implements [auth.FactorStore].
func (s *Store) DeleteExpiredCeremonies(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.db.Exec(ctx, "DELETE FROM auth_ceremonies WHERE expires_at < $1", before)
	if err != nil {
		return 0, fmt.Errorf("pgstore: deleting expired ceremonies: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func scanCredential(row pgx.Row) (auth.CredentialRecord, error) {
	var (
		c      auth.CredentialRecord
		user   string
		count  int64
		warned *time.Time
	)
	err := row.Scan(&c.ID, &user, &c.Name, &count, &c.BackupEligible, &c.BackupState, &c.PRF,
		&c.CreatedAt, &c.LastUsedAt, &warned, &c.Data)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.CredentialRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.CredentialRecord{}, fmt.Errorf("pgstore: reading credential: %w", err)
	}
	if count < 0 || count > int64(^uint32(0)) {
		return auth.CredentialRecord{}, fmt.Errorf("pgstore: credential has sign count %d out of range", count)
	}
	c.User, c.SignCount, c.CloneWarnedAt = auth.UserID(user), uint32(count), deref(warned)
	return c, nil
}

// ReplaceRecoveryCodes implements [auth.FactorStore].
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, u auth.UserID, hashes [][32]byte, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM auth_recovery_codes WHERE user_id = $1", string(u)); err != nil {
			return fmt.Errorf("pgstore: deleting recovery codes: %w", err)
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx,
				"INSERT INTO auth_recovery_codes (hash, user_id) VALUES ($1, $2)", h[:], string(u)); err != nil {
				return fmt.Errorf("pgstore: storing recovery code: %w", err)
			}
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// ConsumeRecoveryCode implements [auth.FactorStore].
func (s *Store) ConsumeRecoveryCode(ctx context.Context, h [32]byte, ev auth.Event) (auth.UserID, int, error) {
	var (
		user string
		left int
	)
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		e := ev
		err := tx.QueryRow(ctx, "DELETE FROM auth_recovery_codes WHERE hash = $1 RETURNING user_id", h[:]).Scan(&user)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("pgstore: consuming recovery code: %w", err)
		}
		e.User = auth.UserID(user)
		if err := tx.QueryRow(ctx,
			"SELECT count(*) FROM auth_recovery_codes WHERE user_id = $1", user).Scan(&left); err != nil {
			return fmt.Errorf("pgstore: counting recovery codes: %w", err)
		}
		return insertEvent(ctx, tx, &e)
	})
	if err != nil {
		return "", 0, err
	}
	return auth.UserID(user), left, nil
}

// RecoveryCodeOwner implements [auth.FactorStore].
func (s *Store) RecoveryCodeOwner(ctx context.Context, h [32]byte) (auth.UserID, error) {
	var user string
	err := s.db.QueryRow(ctx, "SELECT user_id FROM auth_recovery_codes WHERE hash = $1", h[:]).Scan(&user)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", auth.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("pgstore: finding recovery code: %w", err)
	}
	return auth.UserID(user), nil
}

// CountRecoveryCodes implements [auth.FactorStore].
func (s *Store) CountRecoveryCodes(ctx context.Context, u auth.UserID) (int, error) {
	var n int
	if err := s.db.QueryRow(ctx, "SELECT count(*) FROM auth_recovery_codes WHERE user_id = $1", string(u)).Scan(&n); err != nil {
		return 0, fmt.Errorf("pgstore: counting recovery codes: %w", err)
	}
	return n, nil
}

// PutTOTP implements [auth.FactorStore].
func (s *Store) PutTOTP(ctx context.Context, r auth.TOTPRecord) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO auth_totp
		(user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (user_id) DO UPDATE SET sealed = excluded.sealed, last_step = excluded.last_step,
			failures = excluded.failures, created_at = excluded.created_at,
			confirmed_at = excluded.confirmed_at, disabled_at = excluded.disabled_at
		WHERE auth_totp.confirmed_at IS NULL OR auth_totp.disabled_at IS NOT NULL`,
		string(r.User), r.Sealed, r.LastStep, r.Failures, r.CreatedAt, nullTime(r.ConfirmedAt), nullTime(r.DisabledAt))
	if err != nil {
		return fmt.Errorf("pgstore: storing TOTP factor: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrFactorExists
	}
	return nil
}

// TOTP implements [auth.FactorStore].
func (s *Store) TOTP(ctx context.Context, u auth.UserID) (auth.TOTPRecord, error) {
	var (
		r                   auth.TOTPRecord
		confirmed, disabled *time.Time
	)
	err := s.db.QueryRow(ctx, `SELECT sealed, last_step, failures, created_at, confirmed_at, disabled_at
		FROM auth_totp WHERE user_id = $1`, string(u)).Scan(&r.Sealed, &r.LastStep, &r.Failures, &r.CreatedAt,
		&confirmed, &disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.TOTPRecord{}, auth.ErrNotFound
	case err != nil:
		return auth.TOTPRecord{}, fmt.Errorf("pgstore: reading TOTP factor: %w", err)
	}
	r.User, r.ConfirmedAt, r.DisabledAt = u, deref(confirmed), deref(disabled)
	return r, nil
}

// AdvanceTOTP implements [auth.FactorStore].
func (s *Store) AdvanceTOTP(ctx context.Context, u auth.UserID, step int64, at time.Time, sealed []byte, ev *auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE auth_totp SET last_step = $1, failures = 0,
			confirmed_at = coalesce(confirmed_at, $2), sealed = coalesce($3, sealed)
			WHERE user_id = $4 AND last_step < $1 AND disabled_at IS NULL`, step, at, sealed, string(u))
		if err != nil {
			return fmt.Errorf("pgstore: advancing TOTP factor: %w", err)
		}
		if tag.RowsAffected() == 0 {
			if err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_totp WHERE user_id = $1", string(u)); err != nil {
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
	var disabled *time.Time
	err = inTx(ctx, s.db, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx, `UPDATE auth_totp SET failures = failures + 1,
			disabled_at = CASE WHEN disabled_at IS NULL AND failures + 1 >= $1 THEN $2 ELSE disabled_at END
			WHERE user_id = $3 RETURNING failures, disabled_at`, limit, at, string(u)).Scan(&failures, &disabled)
		switch {
		case errors.Is(scanErr, pgx.ErrNoRows):
			return auth.ErrNotFound
		case scanErr != nil:
			return fmt.Errorf("pgstore: counting TOTP failure: %w", scanErr)
		}
		if failures == limit {
			e := lockEv
			return insertEvent(ctx, tx, &e)
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return failures, disabled != nil, nil
}

// DeleteTOTP implements [auth.FactorStore].
func (s *Store) DeleteTOTP(ctx context.Context, u auth.UserID, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_totp WHERE user_id = $1", string(u))
		if err != nil {
			return fmt.Errorf("pgstore: deleting TOTP factor: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return auth.ErrNotFound
		}
		return insertEvent(ctx, tx, &ev)
	})
}
