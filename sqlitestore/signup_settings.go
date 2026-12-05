package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	auth "tensile.tools/auth"
)

var _ auth.SignupSettingsStore = (*Store)(nil)

// SignupOverride implements [auth.SignupSettingsStore].
func (s *Store) SignupOverride(ctx context.Context) (auth.SignupOverride, int64, error) {
	var (
		raw     string
		version int64
	)
	err := s.db.QueryRowContext(ctx, "SELECT override, version FROM auth_signup_settings WHERE id = 1").Scan(&raw, &version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.SignupOverride{}, 0, nil
	case err != nil:
		return auth.SignupOverride{}, 0, fmt.Errorf("sqlitestore: reading the signup override: %w", err)
	}
	var o auth.SignupOverride
	if err := json.Unmarshal([]byte(raw), &o); err != nil {
		return auth.SignupOverride{}, 0, fmt.Errorf("sqlitestore: decoding the signup override: %w", err)
	}
	return o, version, nil
}

// PutSignupOverride implements [auth.SignupSettingsStore].
func (s *Store) PutSignupOverride(ctx context.Context, o auth.SignupOverride, version int64, ev auth.Event) (int64, error) {
	raw, err := json.Marshal(o)
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: encoding the signup override: %w", err)
	}
	next := version + 1
	txErr := inTx(ctx, s.db, func(tx *sql.Tx) error {
		// Version 0 means no override is stored yet: insert, and fail if a
		// row exists. Any other version must match the stored row.
		query := `UPDATE auth_signup_settings SET version = ?1, override = ?2, updated_at = ?3
			WHERE id = 1 AND version = ?4`
		if version == 0 {
			query = `INSERT INTO auth_signup_settings (id, version, override, updated_at)
				SELECT 1, ?1, ?2, ?3 WHERE ?4 = 0 ON CONFLICT (id) DO NOTHING`
		}
		res, err := tx.ExecContext(ctx, query, next, string(raw), micros(ev.At), version)
		if err != nil {
			return fmt.Errorf("sqlitestore: storing the signup override: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return auth.ErrConflict
		}
		ev.Count = int(next)
		return insertEvent(ctx, tx, &ev)
	})
	if txErr != nil {
		return 0, txErr
	}
	return next, nil
}
